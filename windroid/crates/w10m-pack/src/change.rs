//! Changes a drive that is there: back to what the pack has, or to another image with what Windows has made of it.
//!
//! Nothing is touched before all new files are complete in `DIR.part`. Then a list of what is to be done is written there,
//! and done; whoever is interrupted in that finds the list at the next start and does it again. Each step on it may be
//! done twice.

use crate::index::{Content, Entry, Index, Pack};
use crate::unpack::{dress, dressed, parallel, part_of, restore, sync, time_of, write_file, Bar, Heard, Options, Report, Want, Work, INDEX, JOURNAL, MARK};
use crate::{drive, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

const LIST: &str = ".commit";
const NEW: &str = "new";

/// Paths are below the directory.
enum Step {
    /// Only what is no directory, and only a directory: what takes its place later is not removed the second time.
    RemoveFile(PathBuf),
    RemoveTree(PathBuf),
    RemoveEmpty(PathBuf),
    Make(PathBuf),
    /// A file from `DIR.part`.
    Put(String, PathBuf),
    /// Attributes, and the time in seconds.
    Dress(u32, Option<u64>, PathBuf),
}

impl Step {
    fn write(&self, out: &mut Vec<u8>) {
        let (what, path) = match self {
            Step::RemoveFile(p) => ("f".into(), p),
            Step::RemoveTree(p) => ("t".into(), p),
            Step::RemoveEmpty(p) => ("e".into(), p),
            Step::Make(p) => ("m".into(), p),
            Step::Put(name, p) => (format!("p{name}"), p),
            Step::Dress(a, t, p) => (format!("d{a} {}", t.map_or(String::new(), |t| t.to_string())), p),
        };
        out.extend_from_slice(what.as_bytes());
        out.push(0);
        out.extend_from_slice(path.as_os_str().as_bytes());
        out.push(0);
    }

    fn read(list: &[u8]) -> Result<Vec<Step>> {
        let mut fields = list.split(|&b| b == 0);
        let mut all = Vec::new();
        loop {
            let (Some(what), Some(path)) = (fields.next(), fields.next()) else { return Ok(all) };
            let path = PathBuf::from(OsStr::from_bytes(path));
            let what = std::str::from_utf8(what).unwrap_or("");
            all.push(match what.split_at_checked(1) {
                Some(("f", _)) => Step::RemoveFile(path),
                Some(("t", _)) => Step::RemoveTree(path),
                Some(("e", _)) => Step::RemoveEmpty(path),
                Some(("m", _)) => Step::Make(path),
                Some(("p", name)) => Step::Put(name.into(), path),
                Some(("d", more)) => {
                    let (a, t) = more.split_once(' ').unwrap_or((more, ""));
                    Step::Dress(a.parse().context(|| what.into())?, t.parse().ok(), path)
                }
                _ => return Err(format!("{LIST}: unknown step {what:?}")),
            });
        }
    }

    fn take(&self, dir: &Path, part: &Path) -> Result<()> {
        let gone = |r: std::io::Result<()>| match r {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        let is_dir = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
        let (path, done) = match self {
            Step::RemoveFile(p) => (p, if is_dir(&dir.join(p)) { Ok(()) } else { gone(fs::remove_file(dir.join(p))) }),
            Step::RemoveTree(p) => (p, if is_dir(&dir.join(p)) { fs::remove_dir_all(dir.join(p)) } else { Ok(()) }),
            Step::RemoveEmpty(p) => {
                let _ = fs::remove_dir(dir.join(p));
                (p, Ok(()))
            }
            Step::Make(p) => (p, fs::create_dir_all(dir.join(p))),
            Step::Put(name, p) => {
                let (from, to) = (part.join(name), dir.join(p));
                (p, if from.exists() { to.parent().map_or(Ok(()), fs::create_dir_all).and_then(|_| fs::rename(from, to)) } else { Ok(()) })
            }
            Step::Dress(a, t, p) => {
                let time = t.map(|t| SystemTime::UNIX_EPOCH + Duration::from_secs(t));
                let path = dir.join(p);
                if time.is_some_and(|t| dressed(&path, *a, t)) || !path.exists() {
                    return Ok(());
                }
                return dress(&path, *a, time);
            }
        };
        done.context(|| path.display().to_string())
    }
}

/// Does what an earlier run has left on its list. Nothing else is needed for it, not even the pack.
pub fn finish(dir: &Path, work: Work, heard: Heard) -> Result<()> {
    let part = part_of(dir);
    let list = part.join(LIST);
    let steps = match fs::read(&list) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        r => Step::read(&r.context(|| list.display().to_string())?)?,
    };
    let bar = Bar::new(heard, work, "replacing", 0, steps.len() as u64);
    for s in &steps {
        bar.check()?;
        s.take(dir, &part)?;
        bar.add(1);
    }
    let f = File::open(dir).context(|| dir.display().to_string())?;
    sync(&f)?;
    // The blocks it speaks of are not there any more.
    write_file(&part.join(JOURNAL), b"")?;
    fs::remove_file(&list).context(|| list.display().to_string())?;
    fs::remove_dir_all(&part).context(|| part.display().to_string())
}

fn begin(dir: &Path, steps: &[Step], work: Work, heard: Heard) -> Result<()> {
    let part = part_of(dir);
    let mut all = Vec::new();
    steps.iter().for_each(|s| s.write(&mut all));
    let next = part.join("list");
    let mut f = File::create(&next).context(|| next.display().to_string())?;
    f.write_all(&all).context(|| next.display().to_string())?;
    // The new files, too.
    sync(&f)?;
    f.sync_all().context(|| next.display().to_string())?;
    fs::rename(&next, part.join(LIST)).context(|| next.display().to_string())?;
    sync(&f)?;
    finish(dir, work, heard)
}

fn matches(path: &Path, e: &Entry) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() == e.size) && fs::read(path).is_ok_and(|d| d.len() as u64 == e.size && crc32fast::hash(&d) == e.crc)
}

fn is_file(e: &Entry) -> bool {
    e.content != Content::Directory
}

#[derive(Default)]
struct Plan {
    before: Vec<Step>,
    /// Entries of the new image, where they go, and a file with the same content.
    put: Vec<(usize, PathBuf, Option<PathBuf>)>,
    after: Vec<Step>,
    notes: Vec<String>,
}

pub(crate) fn change(pack: &Pack, dir: &Path, o: &Options, heard: Heard) -> Result<Report> {
    let old = fs::read(dir.join(INDEX)).ok().filter(|raw| Some(Index::id(raw)) == crate::unpack::installed(dir));
    // Without the index of what is there, nobody can say what Windows has changed.
    let old = if o.repair { None } else { old.map(|raw| Index::read(&raw)).transpose()? };
    let work = if old.is_some() { Work::Update } else { Work::Repair };
    let mut plan = match &old {
        Some(old) => update(pack, old, dir)?,
        None => repair(pack, dir, heard)?,
    };

    let part = part_of(dir);
    let mut purpose = Sha256::new();
    for (entry, path, from) in &plan.put {
        purpose.update(format!("{entry} {} {}\n", path.display(), from.is_some()));
    }
    let purpose = format!("{} {} {}", pack.id, work.name(), purpose.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>());
    let wanted: Vec<Want> = plan.put.iter().map(|(entry, _, from)| Want { entry: *entry, to: part.join(NEW).join(entry.to_string()), from: from.clone() }).collect();
    // Programs that keep something made from a file look at its time to see whether it is still the same.
    let time = if work == Work::Update { SystemTime::now() } else { time_of(&pack.index) };
    let mut report = restore(pack, &part, &purpose, &wanted, time, work, o, heard)?;

    let mut steps = std::mem::take(&mut plan.before);
    report.removed = steps.iter().filter(|s| matches!(s, Step::RemoveFile(_) | Step::RemoveTree(_))).count();
    steps.extend(plan.put.iter().map(|(entry, to, _)| Step::Put(format!("{NEW}/{entry}"), to.clone())));
    if work == Work::Update {
        if let Some(journal) = rebase(pack, dir, &part, &mut plan)? {
            write_file(&part.join("journal"), &journal)?;
            steps.push(Step::Put("journal".into(), drive::JOURNAL.into()));
        }
    }
    steps.append(&mut plan.after);
    write_file(&part.join("index"), &pack.raw)?;
    write_file(&part.join("mark"), format!("{}\n", pack.id).as_bytes())?;
    steps.push(Step::Put("index".into(), INDEX.into()));
    steps.push(Step::Put("mark".into(), MARK.into()));
    begin(dir, &steps, work, heard)?;
    report.notes = plan.notes;
    Ok(report)
}

/// All of the drive as the pack has it. What is beside the pack's directories is not looked at: the kernel keeps copies
/// of programs there, and knows itself when one is out of date.
fn repair(pack: &Pack, dir: &Path, heard: Heard) -> Result<Plan> {
    let entries = &pack.index.entries;
    let mut plan = Plan::default();
    let files: HashMap<&str, usize> = entries.iter().enumerate().filter(|(_, e)| is_file(e)).map(|(k, e)| (&e.path[..], k)).collect();
    let mut dirs: HashSet<&str> = entries.iter().filter(|e| !is_file(e)).map(|e| &e.path[..]).collect();
    for e in entries {
        let mut p = &e.path[..];
        while let Some((d, _)) = p.rsplit_once('/') {
            if !dirs.insert(d) && !is_file(e) {
                break;
            }
            p = d;
        }
    }
    let mut there: Vec<usize> = Vec::new();
    let mut left: Vec<PathBuf> = vec![PathBuf::new()];
    while let Some(at) = left.pop() {
        for e in fs::read_dir(dir.join(&at)).context(|| at.display().to_string())? {
            let e = e.context(|| at.display().to_string())?;
            let path = at.join(e.file_name());
            let kind = e.file_type().context(|| path.display().to_string())?;
            let name = path.to_str().unwrap_or("");
            match (kind.is_dir(), files.get(name)) {
                (true, _) if dirs.contains(name) => left.push(path),
                (false, Some(&k)) if kind.is_file() => there.push(k),
                _ if at.as_os_str().is_empty() => {}
                (true, _) => plan.before.push(Step::RemoveTree(path)),
                (false, _) => plan.before.push(Step::RemoveFile(path)),
            }
        }
    }
    // Everything is read. Times say nothing: programs can set them.
    let bar = Bar::new(heard, Work::Repair, "checking", 0, there.iter().map(|&k| entries[k].size).sum());
    let whole = Mutex::new(vec![false; entries.len()]);
    there.sort_by_key(|&k| std::cmp::Reverse(entries[k].size));
    parallel(&there, std::thread::available_parallelism().map_or(4, |n| n.get()).min(8), |&k| {
        bar.check()?;
        if matches(&dir.join(&entries[k].path), &entries[k]) {
            whole.lock().unwrap()[k] = true;
        }
        bar.add(entries[k].size);
        Ok(())
    })?;
    bar.check()?;
    let whole = whole.into_inner().unwrap();
    let mut same: HashMap<usize, &str> = HashMap::new();
    for (k, e) in entries.iter().enumerate() {
        if let (true, Content::Object(i)) = (whole[k], &e.content) {
            same.insert(*i, &e.path);
        }
    }
    for (k, e) in entries.iter().enumerate().filter(|(_, e)| is_file(e)) {
        if whole[k] {
            plan.after.push(Step::Dress(e.attributes, Some(pack.index.time), (&e.path).into()));
        } else {
            let from = if let Content::Object(i) = &e.content { same.get(i).map(|p| dir.join(p)) } else { None };
            plan.put.push((k, (&e.path).into(), from));
        }
    }
    for e in entries.iter().filter(|e| !is_file(e)) {
        plan.before.push(Step::Make((&e.path).into()));
    }
    // Inner ones first, and all after the files: each change in a directory changes its time.
    for e in entries.iter().rev().filter(|e| !is_file(e)) {
        plan.after.push(Step::Dress(e.attributes, Some(pack.index.time), (&e.path).into()));
    }
    Ok(plan)
}

/// Where a file is or would be: Windows may have written the names above it, and its own, in other letters.
fn place(dir: &Path, path: &str) -> PathBuf {
    let mut at = PathBuf::new();
    for part in path.split('/') {
        let exact = at.join(part);
        if fs::symlink_metadata(dir.join(&exact)).is_ok() {
            at = exact;
            continue;
        }
        let low = part.to_lowercase();
        let other = fs::read_dir(dir.join(&at)).ok().and_then(|l| l.flatten().map(|e| e.file_name()).find(|n| n.to_str().is_some_and(|n| n.to_lowercase() == low)));
        at = other.map_or(exact, |n| at.join(n));
    }
    at
}

/// Whether there is anything in a directory that the old image did not have there.
fn has_own(dir: &Path, at: &Path, old: &HashMap<String, &Entry>) -> bool {
    fs::read_dir(dir.join(at)).is_ok_and(|mut l| {
        l.any(|e| {
            let Ok(e) = e else { return true };
            let path = at.join(e.file_name());
            !path.to_str().is_some_and(|p| old.contains_key(&p.to_lowercase())) || (e.path().is_dir() && has_own(dir, &path, old))
        })
    })
}

/// The directories of apps that the new image does not have any more: those with a manifest, in small letters. Windows puts
/// files of its own into them, and takes an app for present as long as its manifest is there.
fn apps_gone(before: &HashMap<String, &Entry>, new: &HashSet<String>) -> Vec<String> {
    let manifests = before.iter().filter(|(_, e)| is_file(e)).filter_map(|(p, _)| p.strip_suffix("/appxmanifest.xml"));
    let mut gone: Vec<String> = manifests.filter(|d| before.contains_key(*d) && !new.contains(*d) && !drive::is_users(d)).map(String::from).collect();
    gone.sort();
    gone
}

/// From the image that the drive was made of to another one. What is the same in both is not looked at. A file that
/// Windows has not changed becomes the new one. What Windows has made is in neither image, and stays; only the directory
/// of an app that is not in the new image goes with all that is in it.
fn update(pack: &Pack, old: &Index, dir: &Path) -> Result<Plan> {
    let mut plan = Plan::default();
    let journal = fs::read(dir.join(drive::JOURNAL)).ok();
    let kept = journal.as_ref().map_or(HashSet::new(), |j| drive::kept(j));
    let name = |e: &Entry| e.path.to_lowercase();
    let before: HashMap<String, &Entry> = old.entries.iter().map(|e| (name(e), e)).collect();
    let new: HashSet<String> = pack.index.entries.iter().map(name).collect();
    for (k, e) in pack.index.entries.iter().enumerate() {
        let was = before.get(&name(e)).copied();
        if was.is_some_and(|w| is_file(w) == is_file(e) && (w.size, w.crc, w.attributes) == (e.size, e.crc, e.attributes)) || kept.contains(&name(e)) {
            continue;
        }
        let at = place(dir, &e.path);
        let there = fs::symlink_metadata(dir.join(&at)).ok();
        let same = |w: &Entry| is_file(w) && matches(&dir.join(&at), w);
        // Made or changed by Windows.
        let own = match &there {
            Some(m) if m.is_dir() => is_file(e) && has_own(dir, &at, &before),
            Some(_) => !same(e) && !was.is_some_and(same),
            None => false,
        };
        if own && drive::is_users(&e.path) {
            plan.notes.push(format!("stays as Windows has made it: {}", at.display()));
            continue;
        }
        if own {
            plan.notes.push(format!("replaced, although Windows had changed it: {}", at.display()));
        }
        match there {
            Some(m) if m.is_dir() && is_file(e) => plan.before.push(Step::RemoveTree(at.clone())),
            Some(m) if !m.is_dir() && !is_file(e) => plan.before.push(Step::RemoveFile(at.clone())),
            _ => {}
        }
        if !is_file(e) {
            plan.before.push(Step::Make(at.clone()));
        } else if !same(e) {
            plan.put.push((k, at, None));
            continue;
        }
        if was.map_or(0, |w| w.attributes) != e.attributes {
            plan.after.push(Step::Dress(e.attributes, None, at));
        }
    }
    let apps = apps_gone(&before, &new);
    for a in &apps {
        plan.before.push(Step::RemoveTree(place(dir, &before[a].path)));
    }
    let in_app = |path: &str| apps.iter().any(|a| path.strip_prefix(&a[..]).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')));
    for w in old.entries.iter().rev().filter(|w| !new.contains(&name(w)) && !kept.contains(&name(w)) && !in_app(&name(w))) {
        let at = place(dir, &w.path);
        if !is_file(w) {
            plan.after.push(Step::RemoveEmpty(at));
        } else if matches(&dir.join(&at), w) {
            plan.before.push(Step::RemoveFile(at));
        } else if dir.join(&at).exists() {
            plan.notes.push(format!("not in the new image, but stays as Windows has changed it: {}", at.display()));
        }
    }
    Ok(plan)
}

/// The registry's journal for the new hives, if it has to change.
fn rebase(pack: &Pack, dir: &Path, part: &Path, plan: &mut Plan) -> Result<Option<Vec<u8>>> {
    let Ok(journal) = fs::read(dir.join(drive::JOURNAL)) else { return Ok(None) };
    let mut hives = Vec::new();
    for (file, at) in drive::HIVES {
        let Some((k, to, _)) = plan.put.iter().find(|p| pack.index.entries[p.0].path.eq_ignore_ascii_case(file)) else { continue };
        if let Ok(old) = fs::read(dir.join(to)) {
            let new = part.join(NEW).join(k.to_string());
            hives.push((at, old, fs::read(&new).context(|| new.display().to_string())?));
        }
    }
    let (new, left_out) = drive::rebase(&journal, &hives)?;
    if new == journal {
        return Ok(None);
    }
    plan.notes.push(format!("registry: {} hives are new, {left_out} records of the journal are left out, {} bytes became {}", hives.len(), journal.len(), new.len()));
    Ok(Some(new))
}
