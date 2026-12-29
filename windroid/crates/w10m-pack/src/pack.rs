//! Makes a pack from a directory.

use crate::appx;
use crate::index::{Block, Codec, Content, Entry, Form, Index, Object, Part, Walk};
use crate::{cm, lzma, pe, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::hash_map::Entry as Slot;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

pub struct Options {
    /// `Codec::Cm` for the smallest pack, `Codec::Lzma` for one that unpacks in seconds.
    pub codec: Codec,
    /// Most bytes in a block, before compression. The unpacker needs as much memory for each thread.
    pub block: usize,
    /// log2 of the bytes that the strong codec uses for its statistics, in every thread too.
    pub table: u8,
    pub threads: usize,
    /// Seconds since 1970, for all files.
    pub time: u64,
    pub attributes: BTreeMap<String, u32>,
    /// Only every n-th group of objects with the same name, to measure quickly.
    pub sample: u64,
    /// ARM64 and ARM32 programs beside each other, not apart.
    pub mix_machines: bool,
    /// Paths that are left out.
    pub skip: Vec<String>,
    /// Writes the different contents there one after another, to try other compressors on them.
    pub dump: Option<PathBuf>,
}

/// Where the bytes of an object are.
#[derive(Clone)]
enum Source {
    File(PathBuf),
    Member { file: PathBuf, start: usize, packed: usize, size: usize, deflated: bool },
    Memory(Vec<u8>),
}

impl Source {
    fn read(&self) -> Result<Vec<u8>> {
        match self {
            Source::File(p) => std::fs::read(p).context(|| p.display().to_string()),
            Source::Member { file, start, packed, size, deflated } => {
                let f = File::open(file).context(|| file.display().to_string())?;
                let mut b = vec![0; *packed];
                f.read_exact_at(&mut b, *start as u64).context(|| file.display().to_string())?;
                if *deflated { inflate(&b, *size).ok_or(format!("{}: a damaged stream", file.display())) } else { Ok(b) }
            }
            Source::Memory(b) => Ok(b.clone()),
        }
    }
}

fn inflate(data: &[u8], size: usize) -> Option<Vec<u8>> {
    let out = miniz_oxide::inflate::decompress_to_vec_with_limit(data, size).ok()?;
    (out.len() == size).then_some(out)
}

/// What an object is like, which decides about its place in the pack. In the order in which they come.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
enum Class {
    Program,
    Resources,
    Text,
    Other,
    /// Compressed already.
    Dense,
}

struct Found {
    source: Source,
    size: u64,
    form: Form,
    class: Class,
    key: (Class, String, u16, String),
    lzma: lzma::Settings,
}

fn is_text(d: &[u8]) -> bool {
    let head = &d[..d.len().min(8192)];
    !head.is_empty() && head.iter().filter(|&&c| c >= 0x20 && c != 0x7f || matches!(c, 9 | 10 | 13)).count() * 100 >= head.len() * 99 && head.iter().filter(|&&c| c < 0x80).count() * 100 >= head.len() * 80
}

fn is_dense(d: &[u8]) -> bool {
    const MARKS: [&[u8]; 9] = [b"\x89PNG", b"\xFF\xD8\xFF", b"MSCF", b"\x1F\x8B\x08", b"PK\x03\x04", b"\x30\x26\xB2\x75\x8E\x66\xCF\x11", b"ID3", b"OggS", b"wOFF"];
    MARKS.iter().any(|m| d.starts_with(m)) || (d.len() > 12 && &d[4..8] == b"ftyp")
}

fn describe(source: Source, d: &[u8], path: &str) -> Found {
    let name = path.rsplit('/').next().unwrap().to_lowercase();
    let extension = name.rsplit_once('.').map_or("", |x| x.1).to_string();
    let program = pe::headers(d).is_some_and(|n| n <= d.len() && pe::headers(&d[..n]) == Some(n));
    let machine = if program { pe::machine(d).unwrap_or(0) } else { 0 };
    let code = program && pe::parts(d, d.len()).iter().any(|p| matches!(p.kind, pe::Kind::Arm64 | pe::Kind::Thumb));
    let (class, form) = if program {
        (if code { Class::Program } else { Class::Resources }, Form::Program)
    } else if is_dense(d) {
        (Class::Dense, Form::Other)
    } else if is_text(d) {
        (Class::Text, Form::Text)
    } else {
        (Class::Other, Form::Other)
    };
    let lzma = match (class, machine) {
        (Class::Program, 0xaa64) => lzma::Settings { lc: 2, lp: 2, pb: 2 },
        (Class::Program, _) => lzma::Settings { lc: 3, lp: 1, pb: 2 },
        (Class::Text, _) => lzma::Settings { lc: 4, lp: 0, pb: 0 },
        _ => lzma::Settings { lc: 3, lp: 0, pb: 2 },
    };
    let group = if program { name } else { format!("{extension} {name}") };
    Found { source, size: d.len() as u64, form, class, key: (class, group, machine, path.to_lowercase()), lzma }
}

fn walk(root: &Path, at: &str, skip: &[String], out: &mut Vec<(String, bool)>) -> Result<()> {
    let dir = root.join(at);
    let mut names = Vec::new();
    for e in std::fs::read_dir(&dir).context(|| dir.display().to_string())? {
        let e = e.context(|| dir.display().to_string())?;
        let name = e.file_name().into_string().map_err(|n| format!("{n:?} is not UTF-8"))?;
        names.push((name, e.file_type().context(|| dir.display().to_string())?));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, kind) in names {
        if name == ".DS_Store" {
            continue;
        }
        let path = if at.is_empty() { name } else { format!("{at}/{name}") };
        if skip.contains(&path) {
            continue;
        }
        if kind.is_symlink() {
            return Err(format!("{path}: links are not supported"));
        }
        out.push((path.clone(), kind.is_dir()));
        if kind.is_dir() {
            walk(root, &path, skip, out)?;
        }
    }
    Ok(())
}

/// Runs `f` for 0..n on some threads and returns the results in order.
fn parallel<T: Send>(n: usize, threads: usize, f: impl Fn(usize) -> Result<T> + Sync) -> Result<Vec<T>> {
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<T>>> = Mutex::new((0..n).map(|_| None).collect());
    let failed: Mutex<Option<String>> = Mutex::new(None);
    std::thread::scope(|s| {
        for _ in 0..threads.max(1).min(n) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n || failed.lock().unwrap().is_some() {
                    return;
                }
                match f(i) {
                    Ok(v) => done.lock().unwrap()[i] = Some(v),
                    Err(e) => *failed.lock().unwrap() = Some(e),
                }
            });
        }
    });
    if let Some(e) = failed.into_inner().unwrap() {
        return Err(e);
    }
    Ok(done.into_inner().unwrap().into_iter().map(|v| v.unwrap()).collect())
}

/// What one file consists of, before its contents have numbers.
struct Scanned {
    size: u64,
    crc: u32,
    /// Contents by hash. More than one: a package, whose first is its frame.
    objects: Vec<([u8; 32], Option<Found>)>,
    parts: Vec<Part>,
}

/// `seen` has for each content the first file with it, by `number`: the pack must not depend on which thread
/// is faster. `unknown` counts the bytes of streams that another tool compressed. They stay as they are.
fn scan(root: &Path, path: &str, number: usize, seen: &Mutex<HashMap<[u8; 32], usize>>, unknown: &AtomicU64) -> Result<Scanned> {
    let file = root.join(path);
    let d = std::fs::read(&file).context(|| file.display().to_string())?;
    let mut objects = Vec::new();
    let mut add = |source: Source, d: &[u8], name: &str| {
        let h: [u8; 32] = Sha256::digest(d).into();
        let new = match seen.lock().unwrap().entry(h) {
            Slot::Vacant(e) => {
                e.insert(number);
                true
            }
            Slot::Occupied(mut e) if number < *e.get() => {
                e.insert(number);
                true
            }
            Slot::Occupied(_) => false,
        };
        objects.push((h, new.then(|| describe(source, d, name))));
        objects.len() - 1
    };
    let mut parts = Vec::new();
    match appx::members(&d).filter(|m| !m.is_empty()) {
        None => {
            add(Source::File(file.clone()), &d, path);
        }
        Some(members) => {
            // First the frame: everything that is not a file in the package.
            let mut frame = Vec::new();
            let mut at = 0;
            let mut pieces = Vec::new();
            for m in &members {
                let stream = &d[m.start..m.start + m.packed];
                let raw = if m.deflated { inflate(stream, m.size).and_then(|r| Some((appx::how(&r, stream)?, r))) } else { Some((0, stream.to_vec())) };
                let Some((how, raw)) = raw else {
                    unknown.fetch_add(m.packed as u64, Ordering::Relaxed);
                    continue;
                };
                frame.extend_from_slice(&d[at..m.start]);
                pieces.push(((m.start - at) as u64, m, how, raw));
                at = m.start + m.packed;
            }
            frame.extend_from_slice(&d[at..]);
            add(Source::Memory(frame.clone()), &frame, &format!("{path}.frame"));
            for (before, m, how, raw) in pieces {
                if before > 0 {
                    parts.push(Part::Frame(before));
                }
                let source = Source::Member { file: file.clone(), start: m.start, packed: m.packed, size: m.size, deflated: m.deflated };
                let i = add(source, &raw, &format!("{path}/{}", m.name));
                parts.push(if m.deflated { Part::Deflated(i, how) } else { Part::Object(i) });
            }
            if at < d.len() {
                parts.push(Part::Frame((d.len() - at) as u64));
            }
        }
    }
    Ok(Scanned { size: d.len() as u64, crc: crc32fast::hash(&d), objects, parts })
}

pub struct Report {
    pub files: usize,
    pub bytes: u64,
    pub objects: usize,
    pub unique: u64,
    pub packed: u64,
    pub blocks: usize,
    pub id: String,
}

pub fn pack(root: &Path, out: &Path, o: &Options) -> Result<Report> {
    let clock = std::time::Instant::now();
    let mut paths = Vec::new();
    walk(root, "", &o.skip, &mut paths)?;
    // Checked before the long work: a table that names other paths than ours would otherwise have no effect at all.
    if o.sample == 1 && !o.attributes.is_empty() {
        let known: std::collections::HashSet<String> = paths.iter().map(|(p, _)| p.to_lowercase()).collect();
        if let Some(p) = o.attributes.keys().find(|p| !known.contains(*p)) {
            return Err(format!("attributes are given for {p}, which is not there"));
        }
    }
    let files: Vec<usize> = (0..paths.len()).filter(|&i| !paths[i].1).collect();
    let seen = Mutex::new(HashMap::new());
    let unknown = AtomicU64::new(0);
    let scanned = parallel(files.len(), o.threads, |i| scan(root, &paths[files[i]].0, i, &seen, &unknown))?;

    // Contents, sorted so that similar ones are together.
    let mut found: Vec<([u8; 32], Found)> = Vec::new();
    let mut known = HashSet::new();
    let mut scans: HashMap<usize, (u64, u32, Vec<[u8; 32]>, Vec<Part>)> = HashMap::new();
    for (k, s) in files.iter().zip(scanned) {
        let mut hashes = Vec::new();
        for (h, f) in s.objects {
            hashes.push(h);
            if let (Some(f), true) = (f, known.insert(h)) {
                found.push((h, f));
            }
        }
        scans.insert(*k, (s.size, s.crc, hashes, s.parts));
    }
    let mut classes: BTreeMap<Class, (usize, u64)> = BTreeMap::new();
    for f in &found {
        let c = classes.entry(f.1.class).or_default();
        c.0 += 1;
        c.1 += f.1.size;
    }
    if !o.mix_machines {
        found.sort_by(|a, b| (a.1.class, a.1.key.2, &a.1.key).cmp(&(b.1.class, b.1.key.2, &b.1.key)));
    } else {
        found.sort_by(|a, b| a.1.key.cmp(&b.1.key));
    }
    if o.sample > 1 {
        found.retain(|f| (f.1.key.1.bytes().fold(0u64, |a, b| a.wrapping_mul(0x100000001B3) ^ b as u64) >> 7) % o.sample == 0);
    }
    let number: HashMap<[u8; 32], usize> = found.iter().enumerate().map(|(i, f)| (f.0, i)).collect();
    let objects: Vec<Object> = found.iter().map(|f| Object { size: f.1.size, form: f.1.form }).collect();
    let unique: u64 = objects.iter().map(|x| x.size).sum();
    eprintln!("{} files, {classes:?}; {} bytes of unknown streams; looked at in {:.1} s", files.len(), unknown.into_inner(), clock.elapsed().as_secs_f64());
    eprintln!("{} contents, {unique} bytes", found.len());

    if let Some(p) = &o.dump {
        let mut f = std::io::BufWriter::new(File::create(p).context(|| p.display().to_string())?);
        for (_, x) in &found {
            f.write_all(&x.source.read()?).context(|| p.display().to_string())?;
        }
        f.flush().context(|| p.display().to_string())?;
    }

    // Blocks. Different settings of LZMA do not share one, nor does what is compressed already.
    let group = |f: &Found| if o.codec == Codec::Lzma { (f.class, f.lzma.lc) } else { (if f.class == Class::Dense { f.class } else { Class::Program }, 0) };
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut size = 0;
    for (i, (_, f)) in found.iter().enumerate() {
        let fits = size + f.size as usize <= o.block;
        match ranges.last_mut() {
            Some(r) if fits && group(&found[r.0].1) == group(f) => r.1 = i + 1,
            _ => {
                ranges.push((i, i + 1));
                size = 0;
            }
        }
        size += f.size as usize;
    }
    let part = out.with_extension("partial");
    let mut file = File::create(&part).context(|| part.display().to_string())?;
    let count = ranges.len();
    let done = parallel(count, o.threads, |i| {
        let (first, end) = ranges[i];
        let t = std::time::Instant::now();
        let mut data = Vec::with_capacity(found[first..end].iter().map(|f| f.1.size as usize).sum());
        for (_, f) in &found[first..end] {
            let d = f.source.read()?;
            if d.len() as u64 != f.size {
                return Err("a file has changed".into());
            }
            data.extend_from_slice(&d);
        }
        let sha: [u8; 32] = Sha256::digest(&data).into();
        let (codec, packed) = compress(&mut data, &objects[first..end], &found[first].1, o)?;
        eprintln!("block {:3}/{count}: {codec:?} {:9} -> {:9} {:5.1}% {:6.1} s  {:?} {}", i + 1, data.len(), packed.len(), packed.len() as f64 * 100.0 / data.len().max(1) as f64, t.elapsed().as_secs_f64(), found[first].1.class, found[first].1.key.1);
        Ok((codec, packed, sha))
    })?;
    let mut index = Index { time: o.time, objects, ..Default::default() };
    let mut at = 0u64;
    for ((codec, packed, sha), (first, end)) in done.into_iter().zip(&ranges) {
        file.write_all(&packed).context(|| part.display().to_string())?;
        let size = index.objects[*first..*end].iter().map(|x| x.size).sum();
        index.blocks.push(Block { codec, at, packed: packed.len() as u64, size, sha, first: *first, count: end - first });
        at += packed.len() as u64;
    }
    for (i, (path, directory)) in paths.iter().enumerate() {
        let attributes = o.attributes.get(&path.to_lowercase()).copied().unwrap_or(0);
        if *directory {
            index.entries.push(Entry { path: path.clone(), content: Content::Directory, size: 0, crc: 0, attributes });
            continue;
        }
        let (size, crc, hashes, parts) = &scans[&i];
        // In a sample some contents are missing, and with them the files.
        let Some(ids) = hashes.iter().map(|h| number.get(h).copied()).collect::<Option<Vec<usize>>>() else { continue };
        let content = if parts.is_empty() {
            Content::Object(ids[0])
        } else {
            let parts = parts.iter().map(|p| match p {
                Part::Frame(n) => Part::Frame(*n),
                Part::Object(i) => Part::Object(ids[*i]),
                Part::Deflated(i, how) => Part::Deflated(ids[*i], *how),
            });
            Content::Package { frame: ids[0], parts: parts.collect() }
        };
        index.entries.push(Entry { path: path.clone(), content, size: *size, crc: *crc, attributes });
    }
    let tail = index.finish(at)?;
    eprintln!("index: {} bytes", tail.len());
    file.write_all(&tail).context(|| part.display().to_string())?;
    file.sync_all().context(|| part.display().to_string())?;
    let packed = at + tail.len() as u64;
    let check = crate::index::Pack::open(File::open(&part).context(|| part.display().to_string())?, 0, None)?;
    if check.index != index {
        return Err("the index does not read back as it was written".into());
    }
    std::fs::rename(&part, out).context(|| out.display().to_string())?;
    let bytes = index.entries.iter().map(|e| e.size).sum();
    Ok(Report { files: files.len(), bytes, objects: index.objects.len(), unique, packed, blocks: index.blocks.len(), id: check.id })
}

fn compress(data: &mut Vec<u8>, objects: &[Object], first: &Found, o: &Options) -> Result<(Codec, Vec<u8>)> {
    let dense = first.class == Class::Dense;
    let original = dense.then(|| data.clone());
    let mut at = 0;
    for x in objects {
        if x.form == Form::Program {
            pe::rewrite(&mut data[at..at + x.size as usize], false);
        }
        at += x.size as usize;
    }
    if o.codec == Codec::Cm {
        let mut plan = Walk::new(objects);
        let mut packed = vec![o.table];
        packed.extend_from_slice(&cm::compress(data, o.table as u32, |b: &[u8]| cm::Plan::next(&mut plan, b), |_, _| ()));
        // It is slow; what it hardly makes smaller is left as it is.
        if !dense || packed.len() as f64 <= data.len() as f64 * 0.985 {
            return Ok((Codec::Cm, packed));
        }
    }
    let packed = lzma::compress(data, first.lzma)?;
    if let Some(original) = original {
        if packed.len() as f64 > data.len() as f64 * 0.998 {
            return Ok((Codec::Store, original));
        }
    }
    Ok((Codec::Lzma, packed))
}
