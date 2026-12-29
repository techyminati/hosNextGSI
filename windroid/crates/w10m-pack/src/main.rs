use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use w10m_pack::index::{Codec, Content, Pack};
use w10m_pack::{pack, unpack, Context, Result};

const USAGE: &str = "\
w10m-pack pack DIR FILE [--codec cm|lzma] [--block MB] [--table BITS] [--threads N] [--time SECONDS]
                        [--attributes TSV] [--sample N] [--mix-machines] [--skip PATH,PATH..]
                        [--dump FILE]
    Packs a directory. TSV has lines of a path on drive C:, a tab and Windows' attributes in hex.
w10m-pack unpack FILE DIR [--at OFFSET --size BYTES] [--threads N] [--memory MB] [--update] [--repair] [--progress]
    Unpacks into a new directory. The pack may be a part of the file, as an asset is of an APK.
    Goes on where it was interrupted. --progress writes lines for a program to read.
    --update: a directory with another image becomes this one, and what Windows has made or changed there stays.
    --repair: what Windows has made or changed there goes, and only what is missing is unpacked.
w10m-pack verify FILE DIR [--at OFFSET --size BYTES] [--threads N]
    Compares the files in a directory with the pack's checksums.
w10m-pack info FILE [--at OFFSET --size BYTES] [--files]";

struct Args {
    plain: Vec<String>,
    named: BTreeMap<String, String>,
}

impl Args {
    fn read() -> Result<Args> {
        let mut a = Args { plain: vec![], named: BTreeMap::new() };
        let mut i = std::env::args().skip(1);
        while let Some(x) = i.next() {
            match x.strip_prefix("--") {
                Some(n @ ("update" | "repair" | "progress" | "files" | "mix-machines")) => {
                    a.named.insert(n.into(), String::new());
                }
                Some(n @ ("codec" | "block" | "table" | "threads" | "time" | "attributes" | "sample" | "at" | "size" | "memory" | "dump" | "skip")) => {
                    a.named.insert(n.into(), i.next().ok_or(format!("--{n} needs a value"))?);
                }
                Some(n) => return Err(format!("unknown option --{n}")),
                None => a.plain.push(x),
            }
        }
        Ok(a)
    }
    fn number(&self, name: &str) -> Result<Option<u64>> {
        self.named.get(name).map(|v| v.parse().context(|| format!("--{name} {v}"))).transpose()
    }
    fn has(&self, name: &str) -> bool {
        self.named.contains_key(name)
    }
    fn open(&self, path: &str) -> Result<Pack> {
        Pack::open(File::open(path).context(|| path.into())?, self.number("at")?.unwrap_or(0), self.number("size")?)
    }
}

fn run() -> Result<()> {
    let a = Args::read()?;
    let plain: Vec<&str> = a.plain.iter().map(|s| s.as_str()).collect();
    let threads = a.number("threads")?.unwrap_or(0) as usize;
    match plain[..] {
        ["pack", dir, file] => {
            let mut attributes = BTreeMap::new();
            if let Some(p) = a.named.get("attributes") {
                for l in std::fs::read_to_string(p).context(|| p.clone())?.lines().filter(|l| !l.is_empty()) {
                    let (path, bits) = l.split_once('\t').ok_or(format!("{p}: no tab in {l:?}"))?;
                    attributes.insert(format!("c/{}", path.replace('\\', "/")).to_lowercase(), u32::from_str_radix(bits.trim_start_matches("0x"), 16).context(|| l.into())?);
                }
            }
            let o = pack::Options {
                codec: match a.named.get("codec").map(|s| s.as_str()) {
                    None | Some("cm") => Codec::Cm,
                    Some("lzma") => Codec::Lzma,
                    Some(c) => return Err(format!("unknown codec {c}")),
                },
                block: (a.number("block")?.unwrap_or(48) as usize).clamp(1, 1024) << 20,
                table: a.number("table")?.unwrap_or(26).clamp(18, 30) as u8,
                threads: if threads == 0 { 4 } else { threads },
                time: a.number("time")?.unwrap_or(1506902400), // 2017-10-02, a day after the build
                attributes,
                sample: a.number("sample")?.unwrap_or(1),
                mix_machines: a.has("mix-machines"),
                skip: a.named.get("skip").map_or(vec![], |s| s.split(',').map(Into::into).collect()),
                dump: a.named.get("dump").map(Into::into),
            };
            let t = std::time::Instant::now();
            let r = pack::pack(Path::new(dir), Path::new(file), &o)?;
            println!("{} files, {} bytes; {} different contents, {} bytes, in {} blocks", r.files, r.bytes, r.objects, r.unique, r.blocks);
            println!("{} bytes, {:.2}% of the files, {:.1} s, id {}", r.packed, r.packed as f64 * 100.0 / r.bytes as f64, t.elapsed().as_secs_f64(), r.id);
        }
        ["unpack", file, dir] => {
            let o = unpack::Options { threads, memory: a.number("memory")?.map(|m| m << 20), update: a.has("update"), repair: a.has("repair") };
            let lines = a.has("progress");
            let t = std::time::Instant::now();
            let p = a.open(file)?;
            let r = unpack::unpack(&p, Path::new(dir), &o, &|s| {
                // Stops when nobody listens any more: the app has ended.
                !lines || writeln!(std::io::stdout(), "p {} {} {} {}", s.done, s.total, s.work.name(), s.stage).is_ok()
            })?;
            let d = if lines { "d " } else { "" };
            r.notes.iter().for_each(|n| println!("{d}{n}"));
            println!("{d}{}: {} files, {} bytes, {} removed, {} blocks, {} threads, {:.1} s", r.work.name(), r.files, r.bytes, r.removed, r.blocks, r.threads, t.elapsed().as_secs_f64());
        }
        ["verify", file, dir] => {
            let n = unpack::verify(&a.open(file)?, Path::new(dir), threads)?;
            println!("{n} files are as they should be");
        }
        ["info", file] => {
            let p = a.open(file)?;
            println!("id {}, {} entries, {} contents", p.id, p.index.entries.len(), p.index.objects.len());
            for (i, b) in p.index.blocks.iter().enumerate() {
                println!("{i:3} {:?} {:10} -> {:10} {:5} contents", b.codec, b.size, b.packed, b.count);
            }
            if a.has("files") {
                for e in &p.index.entries {
                    // The block, or how many parts a package has.
                    let place = match &e.content {
                        Content::Directory => "directory".into(),
                        Content::Object(i) => p.index.blocks.partition_point(|b| b.first + b.count <= *i).to_string(),
                        Content::Package { parts, .. } => format!("{} parts", parts.len()),
                    };
                    println!("{:08x} {:10} {place:>10} {}", e.crc, e.size, e.path);
                }
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // The app shows the last line that begins with e.
            println!("e {}", e.replace('\n', " | "));
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
