//! Restores the files of a pack.
//!
//! Everything is written into `DIR.part`, which becomes `DIR` when it is complete; for a drive that is there already,
//! see `change`. A journal in there says which blocks and packages are done, so that an interrupted run goes on where
//! it was. Blocks are restored by several threads, as many as the memory allows. Contents that packages are made of
//! wait in files of their own until the last package that needs them is there.

use crate::index::{Codec, Content, Entry, Index, Pack, Part};
use crate::{appx, change, Context, Result};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

pub struct Options {
    /// 0: as many as there are processors and memory for.
    pub threads: usize,
    /// Most bytes to use; else 60% of what is available.
    pub memory: Option<u64>,
    /// A directory with another image becomes this one, and what Windows has made or changed there stays.
    pub update: bool,
    /// What Windows has made or changed in the directory goes: it becomes as it was unpacked.
    pub repair: bool,
}

/// What is being done.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Work {
    Nothing,
    Unpack,
    Repair,
    Update,
}

impl Work {
    pub fn name(self) -> &'static str {
        match self {
            Work::Nothing => "nothing",
            Work::Unpack => "unpack",
            Work::Repair => "repair",
            Work::Update => "update",
        }
    }
}

pub struct Status {
    pub done: u64,
    pub total: u64,
    pub work: Work,
    pub stage: &'static str,
}

/// Told how far it is now and then; it stops when the answer is false.
pub type Heard<'a> = &'a (dyn Fn(Status) -> bool + Sync);

pub struct Report {
    pub work: Work,
    /// That were written, and their size.
    pub files: usize,
    pub bytes: u64,
    /// Files and directories that are gone.
    pub removed: usize,
    /// Blocks of the pack that were needed.
    pub blocks: usize,
    pub threads: usize,
    /// What somebody who looks into it may want to know.
    pub notes: Vec<String>,
}

/// In the unpacked directory: which image it is.
pub const MARK: &str = ".w10m-image";
/// Beside it: the index of its pack. An update sees from it what Windows has changed.
pub const INDEX: &str = ".w10m-index";
pub(crate) const JOURNAL: &str = ".journal";
const STORE: &str = ".store";

/// The image a directory was made from.
pub fn installed(dir: &Path) -> Option<String> {
    Some(fs::read_to_string(dir.join(MARK)).ok()?.trim().to_string())
}

pub(crate) struct Bar<'a> {
    pub heard: Heard<'a>,
    pub work: Work,
    done: AtomicU64,
    total: u64,
    stage: Mutex<(std::time::Instant, &'static str)>,
    stop: AtomicBool,
}

impl<'a> Bar<'a> {
    pub fn new(heard: Heard<'a>, work: Work, stage: &'static str, done: u64, total: u64) -> Bar<'a> {
        let b = Bar { heard, work, done: AtomicU64::new(done), total, stage: Mutex::new((std::time::Instant::now(), stage)), stop: AtomicBool::new(false) };
        b.stage(stage);
        b
    }
    pub fn check(&self) -> Result<()> {
        if self.stop.load(Ordering::Relaxed) { Err("stopped".into()) } else { Ok(()) }
    }
    pub fn add(&self, n: u64) {
        let done = self.done.fetch_add(n, Ordering::Relaxed) + n;
        if let Ok(mut s) = self.stage.try_lock() {
            if s.0.elapsed() >= Duration::from_millis(200) {
                s.0 = std::time::Instant::now();
                if !(self.heard)(Status { done, total: self.total, work: self.work, stage: s.1 }) {
                    self.stop.store(true, Ordering::Relaxed);
                }
            }
        }
    }
    pub fn stage(&self, name: &'static str) {
        let mut s = self.stage.lock().unwrap();
        *s = (std::time::Instant::now(), name);
        if !(self.heard)(Status { done: self.done.load(Ordering::Relaxed), total: self.total, work: self.work, stage: name }) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }
}

/// Work is counted in bytes that the strong codec would restore in the same time.
fn cost(codec: Codec, size: u64) -> u64 {
    match codec {
        Codec::Cm => size,
        Codec::Lzma => size / 40,
        Codec::Store => size / 200,
    }
}

struct Journal {
    file: Mutex<File>,
    done: HashSet<String>,
}

impl Journal {
    fn open(dir: &Path, id: &str) -> Result<Journal> {
        let path = dir.join(JOURNAL);
        let old = fs::read_to_string(&path).unwrap_or_default();
        let mut lines = old.split_inclusive('\n').filter_map(|l| l.strip_suffix('\n'));
        let mut done = HashSet::new();
        if lines.next() == Some(id) {
            done.extend(lines.map(String::from));
        } else {
            // Another image, or nothing yet. Only a directory of ours is cleared.
            if dir.exists() && !path.exists() && fs::read_dir(dir).context(|| dir.display().to_string())?.next().is_some() {
                return Err(format!("{} is in the way", dir.display()));
            }
            if dir.exists() {
                fs::remove_dir_all(dir).context(|| dir.display().to_string())?;
            }
            fs::create_dir_all(dir).context(|| dir.display().to_string())?;
            fs::write(&path, format!("{id}\n")).context(|| path.display().to_string())?;
        }
        let file = OpenOptions::new().append(true).open(&path).context(|| path.display().to_string())?;
        Ok(Journal { file: Mutex::new(file), done })
    }

    /// Notes that something is complete, after everything written so far has reached the disk.
    fn note(&self, what: &str) -> Result<()> {
        let mut f = self.file.lock().unwrap();
        sync(&f)?;
        f.write_all(format!("{what}\n").as_bytes()).context(|| "the journal".into())
    }
}

/// Everything that was written to the file system that has this file.
pub(crate) fn sync(f: &File) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        use std::os::fd::AsRawFd;
        if libc::syscall(libc::SYS_syncfs, f.as_raw_fd()) != 0 {
            return Err(format!("syncfs: {}", std::io::Error::last_os_error()));
        }
    }
    let _ = f;
    Ok(())
}

fn available_memory() -> u64 {
    let read = || -> Option<u64> {
        let info = fs::read_to_string("/proc/meminfo").ok()?;
        let line = info.lines().find(|l| l.starts_with("MemAvailable:"))?;
        Some(line.split_whitespace().nth(1)?.parse::<u64>().ok()? * 1024)
    };
    read().unwrap_or(4 << 30)
}

fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(path.as_ptr(), &mut s) == 0).then(|| s.f_bavail as u64 * s.f_frsize as u64)
    }
}

/// Runs `f` for all of `work` on some threads, the first ones first.
pub(crate) fn parallel<T: Sync>(work: &[T], threads: usize, f: impl Fn(&T) -> Result<()> + Sync) -> Result<()> {
    let next = AtomicUsize::new(0);
    let failed: Mutex<Option<String>> = Mutex::new(None);
    std::thread::scope(|s| {
        for _ in 0..threads.min(work.len()) {
            s.spawn(|| {
                while let Some(w) = work.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if failed.lock().unwrap().is_some() {
                        return;
                    }
                    if let Err(e) = f(w) {
                        failed.lock().unwrap().get_or_insert(e);
                    }
                }
            });
        }
    });
    failed.into_inner().unwrap().map_or(Ok(()), Err)
}

pub(crate) fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = File::create(path).context(|| path.display().to_string())?;
    f.write_all(data).context(|| path.display().to_string())
}

/// Time and attributes, and nothing else that Windows keeps beside a file: the kernel has that in extended attributes
/// with these names.
pub(crate) fn dress(path: &Path, attributes: u32, time: Option<SystemTime>) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let a = attributes.to_le_bytes();
        let r = unsafe {
            libc::removexattr(c.as_ptr(), c"user.nt.security".as_ptr());
            if attributes != 0 {
                libc::setxattr(c.as_ptr(), c"user.nt.attributes".as_ptr(), a.as_ptr() as *const _, a.len(), 0)
            } else {
                libc::removexattr(c.as_ptr(), c"user.nt.attributes".as_ptr());
                0
            }
        };
        if r != 0 {
            return Err(format!("{}: setxattr: {}", path.display(), std::io::Error::last_os_error()));
        }
    }
    let _ = attributes;
    let Some(time) = time else { return Ok(()) };
    let f = File::open(path).context(|| path.display().to_string())?;
    f.set_modified(time).context(|| path.display().to_string())
}

/// Whether `dress` has nothing to do.
pub(crate) fn dressed(path: &Path, attributes: u32, time: SystemTime) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut a = 0u32;
        unsafe {
            if libc::getxattr(c.as_ptr(), c"user.nt.security".as_ptr(), std::ptr::null_mut(), 0) >= 0 {
                return false;
            }
            libc::getxattr(c.as_ptr(), c"user.nt.attributes".as_ptr(), &mut a as *mut u32 as *mut _, 4);
        }
        if u32::from_le(a) != attributes {
            return false;
        }
    }
    let _ = attributes;
    fs::symlink_metadata(path).and_then(|m| m.modified()).is_ok_and(|t| t == time)
}

pub(crate) fn time_of(index: &Index) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(index.time)
}

pub(crate) fn part_of(dir: &Path) -> PathBuf {
    PathBuf::from(format!("{}.part", dir.display()))
}

/// What `DIR` is to be: complete, as the pack has it (`Options::repair`), or with what Windows has made of it.
pub fn unpack(pack: &Pack, dir: &Path, o: &Options, heard: Heard) -> Result<Report> {
    change::finish(dir, if o.repair { Work::Repair } else { Work::Update }, heard)?;
    match installed(dir) {
        Some(id) if id == pack.id && !o.repair => {
            // An update of which only the tidying was left.
            let part = part_of(dir);
            if part.join(JOURNAL).exists() {
                fs::remove_dir_all(&part).context(|| part.display().to_string())?;
            }
            Ok(Report { work: Work::Nothing, files: 0, bytes: 0, removed: 0, blocks: 0, threads: 0, notes: vec![] })
        }
        Some(id) if id == pack.id || o.update => change::change(pack, dir, o, heard),
        None if fs::symlink_metadata(dir).is_err() => fresh(pack, dir, o, heard),
        _ => Err(format!("{} exists already", dir.display())),
    }
}

fn fresh(pack: &Pack, dir: &Path, o: &Options, heard: Heard) -> Result<Report> {
    let index = &pack.index;
    let part = part_of(dir);
    let wanted: Vec<Want> = (0..index.entries.len())
        .filter(|&k| index.entries[k].content != Content::Directory)
        .map(|entry| Want { entry, to: part.join(&index.entries[entry].path), from: None })
        .collect();
    let time = time_of(index);
    let report = restore(pack, &part, &pack.id, &wanted, time, Work::Unpack, o, heard)?;
    // Directories last and inner ones first: each file changes the time of its directory.
    for e in index.entries.iter().rev().filter(|e| e.content == Content::Directory) {
        fs::create_dir_all(part.join(&e.path)).context(|| e.path.clone())?;
    }
    for e in index.entries.iter().rev().filter(|e| e.content == Content::Directory) {
        dress(&part.join(&e.path), e.attributes, Some(time))?;
    }
    write_file(&part.join(INDEX), &pack.raw)?;
    write_file(&part.join(MARK), format!("{}\n", pack.id).as_bytes())?;
    sync(&File::open(&part).context(|| part.display().to_string())?)?;
    fs::rename(&part, dir).context(|| dir.display().to_string())?;
    if let Ok(d) = File::open(dir.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))) {
        let _ = d.sync_all();
    }
    let _ = fs::remove_file(dir.join(JOURNAL));
    Ok(report)
}

/// A file to restore.
pub(crate) struct Want {
    /// In the index.
    pub entry: usize,
    pub to: PathBuf,
    /// One with the same content.
    pub from: Option<PathBuf>,
}

/// Restores files, with `part` for the work. An earlier run for the same `purpose` is gone on with. At the end only the
/// journal is left there beside the files.
#[allow(clippy::too_many_arguments)]
pub(crate) fn restore(pack: &Pack, part: &Path, purpose: &str, wanted: &[Want], time: SystemTime, work: Work, o: &Options, heard: Heard) -> Result<Report> {
    let index = &pack.index;
    let entry = |w: &Want| &index.entries[w.entry];
    let journal = Journal::open(part, purpose)?;
    let store = part.join(STORE);
    fs::create_dir_all(&store).context(|| store.display().to_string())?;

    // Who needs an object: files, and packages, for which it is put into the store of its block.
    let mut plain: HashMap<usize, Vec<&Want>> = HashMap::new();
    let mut in_store: HashMap<usize, (usize, u64)> = HashMap::new(); // object -> block, position
    let mut waiting: Vec<HashSet<usize>> = vec![HashSet::new(); index.blocks.len()]; // block -> packages
    let mut packages: Vec<&Want> = Vec::new();
    let block_of = |i: usize| index.blocks.partition_point(|b| b.first + b.count <= i);
    let mut needed = vec![false; index.blocks.len()];
    for w in wanted.iter().filter(|w| w.from.is_none()) {
        match &entry(w).content {
            Content::Directory => {}
            Content::Object(i) => {
                plain.entry(*i).or_default().push(w);
                needed[block_of(*i)] = true;
            }
            Content::Package { frame, parts } => {
                packages.push(w);
                for i in std::iter::once(frame).chain(parts.iter().filter_map(|p| if let Part::Object(i) | Part::Deflated(i, _) = p { Some(i) } else { None })) {
                    let b = block_of(*i);
                    waiting[b].insert(w.entry);
                    in_store.insert(*i, (b, 0));
                    needed[b] = true;
                }
            }
        }
    }
    let mut stored = vec![0u64; index.blocks.len()];
    for (i, x) in index.objects.iter().enumerate() {
        if let Some(s) = in_store.get_mut(&i) {
            s.1 = stored[s.0];
            stored[s.0] += x.size;
        }
    }

    let blocks: Vec<usize> = (0..index.blocks.len()).filter(|&i| needed[i]).collect();
    let block_done = |i: usize| journal.done.contains(&format!("b {i}"));
    let package_done = |k: usize| journal.done.contains(&format!("p {k}"));
    let package_cost = |w: &Want| entry(w).size / 10;
    let block_cost = |i: usize| cost(index.blocks[i].codec, index.blocks[i].size);
    let total = blocks.iter().map(|&i| block_cost(i)).sum::<u64>() + packages.iter().map(|w| package_cost(w)).sum::<u64>();
    let already = blocks.iter().filter(|&&i| block_done(i)).map(|&i| block_cost(i)).sum::<u64>()
        + packages.iter().filter(|w| package_done(w.entry)).map(|w| package_cost(w)).sum::<u64>();

    // Space for everything that is still to be written, and some for what the phone does meanwhile.
    let need = blocks.iter().filter(|&&i| !block_done(i)).map(|&i| stored[i]).sum::<u64>()
        + wanted.iter().map(entry).filter(|e| matches!(e.content, Content::Object(i) if !block_done(block_of(i)))).map(|e| e.size.next_multiple_of(4096)).sum::<u64>();
    if let Some(free) = free_space(part) {
        let need = need + (100 << 20);
        if free < need {
            return Err(format!("not enough space: {} MB are free, {} MB are needed", free >> 20, need >> 20));
        }
    }

    let bar = Bar::new(heard, work, "files", already, total);
    for d in wanted.iter().filter_map(|w| w.to.parent()).collect::<HashSet<_>>() {
        fs::create_dir_all(d).context(|| d.display().to_string())?;
    }
    for w in wanted {
        if let Some(from) = &w.from {
            let data = fs::read(from).context(|| from.display().to_string())?;
            if data.len() as u64 != entry(w).size || crc32fast::hash(&data) != entry(w).crc {
                return Err(format!("{} changes while it is read", from.display()));
            }
            write_file(&w.to, &data)?;
        }
    }
    let mut left: Vec<usize> = blocks.iter().copied().filter(|&i| !block_done(i)).collect();
    left.sort_by_key(|&i| std::cmp::Reverse(block_cost(i)));
    let processors = std::thread::available_parallelism().map_or(4, |n| n.get());
    let most = left.iter().map(|&i| pack.memory(&index.blocks[i])).max().unwrap_or(1);
    let memory = o.memory.unwrap_or_else(|| available_memory() / 10 * 6);
    let threads = if o.threads > 0 { o.threads } else { ((memory / most) as usize).clamp(1, processors) };
    parallel(&left, threads, |&i| {
        bar.check()?;
        let b = &index.blocks[i];
        let mut told = 0;
        let data = pack.block(b, |n| {
            let n = cost(b.codec, n as u64);
            bar.add(n - told);
            told = n;
        })?;
        let mut keep = if stored[i] > 0 {
            let p = store.join(i.to_string());
            Some((BufWriter::with_capacity(1 << 20, File::create(&p).context(|| p.display().to_string())?), p))
        } else {
            None
        };
        let mut at = 0;
        for k in b.first..b.first + b.count {
            let d = &data[at..at + index.objects[k].size as usize];
            at += d.len();
            for w in plain.get(&k).into_iter().flatten() {
                write_file(&w.to, d)?;
            }
            if let (Some((f, p)), true) = (&mut keep, in_store.contains_key(&k)) {
                f.write_all(d).context(|| p.display().to_string())?;
            }
        }
        if let Some((mut f, p)) = keep {
            f.flush().context(|| p.display().to_string())?;
        }
        journal.note(&format!("b {i}"))?;
        bar.add(block_cost(i) - told);
        bar.check()
    })?;

    bar.stage("packages");
    let waiting: Vec<Mutex<HashSet<usize>>> = waiting.into_iter().map(Mutex::new).collect();
    let release = |k: usize| {
        for (b, w) in waiting.iter().enumerate() {
            let mut w = w.lock().unwrap();
            if w.remove(&k) && w.is_empty() {
                let _ = fs::remove_file(store.join(b.to_string()));
            }
        }
    };
    packages.iter().filter(|w| package_done(w.entry)).for_each(|w| release(w.entry));
    packages.retain(|w| !package_done(w.entry));
    packages.sort_by_key(|w| std::cmp::Reverse(entry(w).size));
    parallel(&packages, processors.min(8), |&w| {
        bar.check()?;
        let e = entry(w);
        let Content::Package { frame, parts } = &e.content else { unreachable!() };
        let mut open: HashMap<usize, File> = HashMap::new();
        let mut read = |i: usize| -> Result<Vec<u8>> {
            let (b, at) = in_store[&i];
            if let std::collections::hash_map::Entry::Vacant(v) = open.entry(b) {
                v.insert(File::open(store.join(b.to_string())).context(|| format!("store {b}"))?);
            }
            let mut d = vec![0; index.objects[i].size as usize];
            open[&b].read_exact_at(&mut d, at).context(|| format!("store {b}"))?;
            Ok(d)
        };
        let mut out = Sum { to: BufWriter::with_capacity(1 << 18, File::create(&w.to).context(|| e.path.clone())?), crc: crc32fast::Hasher::new(), size: 0 };
        let frame = read(*frame)?;
        let mut rest = &frame[..];
        for p in parts {
            match p {
                Part::Frame(n) => {
                    let (a, b) = rest.split_at_checked(*n as usize).ok_or(format!("{}: its frame is too short", e.path))?;
                    rest = b;
                    out.write_all(a)
                }
                Part::Object(i) => out.write_all(&read(*i)?),
                Part::Deflated(i, how) => appx::deflate(&read(*i)?, *how, &mut out),
            }
            .context(|| e.path.clone())?;
        }
        out.flush().context(|| e.path.clone())?;
        if out.size != e.size || out.crc.finalize() != e.crc {
            return Err(format!("{} did not come out as it was", e.path));
        }
        journal.note(&format!("p {}", w.entry))?;
        release(w.entry);
        bar.add(package_cost(w));
        Ok(())
    })?;

    bar.stage("finishing");
    let all: Vec<&Want> = wanted.iter().collect();
    parallel(&all, processors.min(8), |w| dress(&w.to, entry(w).attributes, Some(time)))?;
    fs::remove_dir_all(&store).context(|| store.display().to_string())?;
    bar.check()?;
    Ok(Report { work, files: wanted.len(), bytes: wanted.iter().map(|w| entry(w).size).sum(), removed: 0, blocks: blocks.len(), threads: threads.min(left.len()), notes: vec![] })
}

struct Sum<W> {
    to: W,
    crc: crc32fast::Hasher,
    size: u64,
}

impl<W: Write> Write for Sum<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.to.write_all(b)?;
        self.crc.update(b);
        self.size += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.to.flush()
    }
}

/// Compares the files with the checksums; the names of those that differ are in the error.
pub fn verify(pack: &Pack, dir: &Path, threads: usize) -> Result<usize> {
    let bad = Mutex::new(Vec::new());
    let files: Vec<&Entry> = pack.index.entries.iter().filter(|e| e.content != Content::Directory).collect();
    let threads = if threads > 0 { threads } else { std::thread::available_parallelism().map_or(4, |n| n.get()).min(8) };
    parallel(&files, threads, |e| {
        let same = fs::read(dir.join(&e.path)).is_ok_and(|d| d.len() as u64 == e.size && crc32fast::hash(&d) == e.crc);
        if !same {
            bad.lock().unwrap().push(e.path.clone());
        }
        Ok(())
    })?;
    let bad = bad.into_inner().unwrap();
    if bad.is_empty() { Ok(files.len()) } else { Err(format!("{} files are missing or differ: {}", bad.len(), bad.iter().take(20).cloned().collect::<Vec<_>>().join(", "))) }
}
