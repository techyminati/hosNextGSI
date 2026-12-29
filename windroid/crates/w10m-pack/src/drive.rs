//! What an update has to know about the drive it changes: the registry.
//!
//! The kernel never writes to a hive. What Windows changes is in a journal, a list of operations on keys and values that
//! the kernel does again on top of the hives at each start (kernel/src/registry.cpp). So an update can put new hives below
//! it, but two things need care:
//!
//! * Windows also writes values that it has just read, all triggers of the services for example. Such a record is no change
//!   of anything, and must not hide what the new image says about the value.
//! * The passwords and keys in the journal are encrypted with keys that the image's accounts were made with. Those stay
//!   the drive's own: SAM, SECURITY and the boot key, which SYSTEM has in the class names of four keys.

use crate::regf::{self, Key, Value};
use crate::{Context, Result};
use std::collections::{HashMap, HashSet};

const CONFIG: &str = "c/Windows/System32/config/";
pub const JOURNAL: &str = "c/Windows/System32/config/POCKETNT.JOURNAL";
/// The hives that are there from the start: file, and where the kernel mounts it. The accounts' are not among them.
pub const HIVES: [(&str, &str); 5] = [
    ("c/Windows/System32/config/SYSTEM", "\\REGISTRY\\MACHINE\\SYSTEM"),
    ("c/Windows/System32/config/SOFTWARE", "\\REGISTRY\\MACHINE\\SOFTWARE"),
    ("c/Windows/System32/config/DRIVERS", "\\REGISTRY\\MACHINE\\DRIVERS"),
    ("c/Windows/System32/config/DEFAULT", "\\REGISTRY\\USER\\.DEFAULT"),
    ("c/EFIESP/efi/Microsoft/Boot/BCD", "\\REGISTRY\\MACHINE\\BCD00000000"),
];
const SYSTEM: &str = "\\REGISTRY\\MACHINE\\SYSTEM";
const SERVICES: &str = "\\REGISTRY\\MACHINE\\SYSTEM\\CONTROLSET001\\SERVICES\\";
const LSA: &str = "ControlSet001\\Control\\Lsa\\";
/// What is under a user's directories stays as it is, also where the new image has something else.
const USERS: [&str; 2] = ["c/data/", "c/users/"];

// The journal's operations.
const CREATE_KEY: u32 = 1;
const DELETE_KEY: u32 = 2;
const SET_VALUE: u32 = 3;
const DELETE_VALUE: u32 = 4;
const RENAME_KEY: u32 = 5;
const LOAD_HIVE: u32 = 7;
/// Counts only in the session it is from.
const VOLATILE: u32 = 0x100;

pub fn is_users(path: &str) -> bool {
    let path = path.to_lowercase();
    USERS.iter().any(|u| path.starts_with(u))
}

fn upper(name: &str) -> String {
    String::from_utf16_lossy(&regf::sort_key(name))
}

struct Record<'a> {
    whole: &'a [u8],
    op: u32,
    kind: u32,
    /// In upper case, as `name`.
    key: String,
    name: String,
    data: &'a [u8],
}

/// Half a record at the end is of a process that was killed while it wrote.
fn records(journal: &[u8]) -> Vec<Record<'_>> {
    let mut all = Vec::new();
    let mut rest = journal;
    let number = |b: &[u8], at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().unwrap()));
    loop {
        let next = || {
            let (op, kind) = (number(rest, 0)?, number(rest, 4)?);
            let mut at = 8;
            let mut field = || {
                let n = number(rest, at)? as usize;
                let b = rest.get(at + 4..(at + 4).checked_add(n)?)?;
                at += 4 + n;
                Some(b)
            };
            let (key, name, data) = (field()?, field()?, field()?);
            Some((op, kind, key, name, data, at))
        };
        let Some((op, kind, key, name, data, size)) = next() else { return all };
        let text = |b: &[u8]| String::from_utf16_lossy(&b.chunks_exact(2).map(|c| regf::upcase(u16::from_le_bytes([c[0], c[1]]))).collect::<Vec<_>>());
        all.push(Record { whole: &rest[..size], op, kind, key: text(key), name: text(name), data });
        rest = &rest[size..];
    }
}

fn write(out: &mut Vec<u8>, op: u32, kind: u32, key: &str, name: &str, data: &[u8]) {
    let wide = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    out.extend_from_slice(&op.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    for field in [&wide(key)[..], &wide(name), data] {
        out.extend_from_slice(&(field.len() as u32).to_le_bytes());
        out.extend_from_slice(field);
    }
}

/// Files that an update does not touch, in lower case: the accounts, and the hives that Windows has loaded. The kernel
/// knows those again by their first bytes, size and time, and what the journal says about another one does not count.
pub fn kept(journal: &[u8]) -> HashSet<String> {
    let mut all = HashSet::from(["SAM", "SECURITY"].map(|n| format!("{CONFIG}{n}").to_lowercase()));
    for r in records(journal).iter().filter(|r| r.op & 0xFF == LOAD_HIVE) {
        let path = r.name.strip_prefix("\\??\\").unwrap_or(&r.name).to_lowercase();
        let path = path.strip_prefix("\\systemroot\\").map(|p| format!("c:\\windows\\{p}")).unwrap_or(path);
        if let Some(p) = path.strip_prefix("c:\\") {
            all.insert(format!("c/{}", p.replace('\\', "/")));
        }
    }
    all
}

/// The journal for new hives: `hives` has the old and the new one for each that changes, with the key it is mounted at.
/// Also how many records are left out.
pub fn rebase(journal: &[u8], hives: &[(&str, Vec<u8>, Vec<u8>)]) -> Result<(Vec<u8>, usize)> {
    let read = |b: &[u8], at: &str| regf::read(b).context(|| at.into());
    let hives: Vec<(&str, Key, Key)> = hives.iter().map(|(at, old, new)| Ok((*at, read(old, at)?, read(new, at)?))).collect::<Result<_>>()?;
    let all = records(journal);
    let lasting = || all.iter().filter(|r| r.op & VOLATILE == 0);
    // Below a key that Windows has deleted or renamed, a record means something only together with those before it.
    let moved: HashSet<&str> = lasting().filter(|r| matches!(r.op, DELETE_KEY | RENAME_KEY)).map(|r| &r.key[..]).collect();
    let is_moved = |key: &str| {
        std::iter::successors(Some(key), |k| k.rfind('\\').map(|n| &k[..n])).any(|k| moved.contains(k))
    };
    // What the values are in the end.
    let last: HashMap<(&str, &str), &Record> = lasting().filter(|r| matches!(r.op, SET_VALUE | DELETE_VALUE)).map(|r| ((&r.key[..], &r.name[..]), r)).collect();

    let hive = |key: &str| {
        hives.iter().find_map(|(at, old, new)| {
            let below = key.strip_prefix(at)?;
            (below.is_empty() || below.starts_with('\\')).then(|| (old.find(below), new.find(below)))
        })
    };
    let same = |a: Option<&Value>, b: Option<&Value>| a.map(|v| (v.kind, &v.data)) == b.map(|v| (v.kind, &v.data));
    let superseded = |r: &Record| {
        if !matches!(r.op, CREATE_KEY | SET_VALUE | DELETE_VALUE) || is_moved(&r.key) {
            return false;
        }
        let Some((old, new)) = hive(&r.key) else { return false };
        if r.op == CREATE_KEY {
            return old.is_some() && new.is_none();
        }
        let value = |k: Option<&Key>| k.and_then(|k| k.value(&r.name)).cloned();
        let (old, new) = (value(old), value(new));
        if same(old.as_ref(), new.as_ref()) {
            return false;
        }
        let r = last[&(&r.key[..], &r.name[..])];
        let repeats = match &old {
            Some(v) => r.op == SET_VALUE && r.kind == v.kind && r.data == &v.data[..],
            None => r.op == DELETE_VALUE,
        };
        // How services start is the image's business, and nothing on a phone lets the user change it.
        repeats || r.key.starts_with(SERVICES)
    };
    let mut out = Vec::with_capacity(journal.len());
    let mut left_out = 0;
    for r in &all {
        if superseded(r) {
            left_out += 1;
        } else {
            out.extend_from_slice(r.whole);
        }
    }

    // The boot key. Once it is in the journal it stays there.
    if let Some((at, old, new)) = hives.iter().find(|h| h.0 == SYSTEM) {
        for name in ["JD", "Skew1", "GBG", "Data"] {
            let path = format!("{at}\\{LSA}{name}");
            let class = |h: &Key| h.find(&format!("{LSA}{name}")).map(|k| k.class.clone()).unwrap_or_default();
            if class(old).is_empty() || class(old) == class(new) || is_moved(&upper(&path)) {
                continue;
            }
            let key = old.find(&format!("{LSA}{name}")).unwrap();
            write(&mut out, DELETE_KEY, 0, &path, "", &[]);
            write(&mut out, CREATE_KEY, 0, &path, &key.class, &key.security);
            for v in &key.values {
                write(&mut out, SET_VALUE, v.kind, &path, &v.name, &v.data);
            }
        }
    }
    Ok((out, left_out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn key(name: &str, class: &str, values: &[(&str, u32)], mut keys: Vec<Key>) -> Key {
        keys.sort_by_key(|k| regf::sort_key(&k.name));
        let values = values.iter().map(|(n, v)| Value { name: n.to_string(), kind: 4, data: v.to_le_bytes().to_vec() }).collect();
        // An owner, a group and an empty list.
        let mut security = vec![1, 0, 4, 0x80, 20, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0];
        security.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0]);
        Key { name: name.into(), class: class.into(), keys, values, link: false, security: Arc::from(security) }
    }
    fn system(boot: &str, services: Vec<Key>, shell: u32) -> Vec<u8> {
        let lsa = key("Lsa", "", &[], ["JD", "Skew1", "GBG", "Data"].iter().map(|n| key(n, boot, &[("x", 1)], vec![])).collect());
        let control = key("Control", "", &[("Shell", shell)], vec![lsa]);
        regf::write(&key("ROOT", "", &[], vec![key("ControlSet001", "", &[], vec![control, key("Services", "", &[], services)])]), "SYSTEM").unwrap()
    }

    #[test]
    fn journal_on_new_hives() {
        let set = |at: &str| format!("\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\{at}");
        let old = system("0011aabb", vec![key("A", "", &[("Start", 2)], vec![key("Trigger", "", &[("Type", 7)], vec![])]), key("B", "", &[("Start", 2), ("Same", 1)], vec![]), key("C", "", &[("Start", 3)], vec![])], 1);
        let new = system("99ff0000", vec![key("A", "", &[("Start", 4)], vec![]), key("B", "", &[("Start", 3), ("Same", 1)], vec![]), key("C", "", &[("Start", 2)], vec![])], 2);
        let mut j = Vec::new();
        let four = |v: u32| v.to_le_bytes();
        // Repeated by Windows as it was, with other letters. The new image has neither the key nor the value.
        write(&mut j, CREATE_KEY, 0, &set("Services\\a\\Trigger"), "", &[]);
        write(&mut j, SET_VALUE, 4, &set("services\\A\\TRIGGER"), "type", &four(7));
        // Changed by both: a service is as the image says, another key as Windows does.
        write(&mut j, SET_VALUE, 4, &set("Services\\B"), "Start", &four(4));
        write(&mut j, SET_VALUE, 4, &set("Control"), "Shell", &four(1));
        let there = j.len();
        write(&mut j, SET_VALUE, 4, &set("Control"), "Shell", &four(9));
        // Not changed by the image, or not known to it.
        write(&mut j, SET_VALUE, 4, &set("Services\\B"), "Same", &four(8));
        write(&mut j, SET_VALUE, 4, &set("Services\\B"), "Mine", &four(5));
        write(&mut j, SET_VALUE, 4, "\\REGISTRY\\MACHINE\\SYSTEMS\\x", "Start", &four(5));
        // Deleted and made again: left alone.
        write(&mut j, DELETE_KEY, 0, &set("Services\\C"), "", &[]);
        write(&mut j, CREATE_KEY, 0, &set("Services\\C"), "", &[]);
        write(&mut j, SET_VALUE, 4, &set("Services\\C"), "Start", &four(3));
        let whole = j.len();
        j.extend_from_slice(&[3, 0, 0, 0, 4, 0]); // killed here
        let (out, left_out) = rebase(&j, &[(SYSTEM, old.clone(), new)]).unwrap();
        assert_eq!(left_out, 3);
        // Both records about Shell stay: the last one is a change.
        let first = records(&j[..there]).last().unwrap().whole.len();
        assert!(out.starts_with(&j[there - first..whole]));
        let added = records(&out[first + whole - there..]).iter().map(|r| (r.op, r.key.rsplit('\\').next().unwrap().to_string(), r.name.clone())).collect::<Vec<_>>();
        assert_eq!(added.len(), 12);
        assert_eq!(added[1], (CREATE_KEY, "JD".into(), "0011AABB".into()));

        // The next update has another boot key again, and the first one stays.
        let third = system("12341234", vec![], 1);
        let second = system("99ff0000", vec![], 1);
        assert_eq!(rebase(&out, &[(SYSTEM, second, third)]).unwrap().0, out);
        assert!(rebase(&j, &[(SYSTEM, old, vec![1, 2, 3])]).is_err());
    }

    #[test]
    fn files_that_stay() {
        let mut j = Vec::new();
        write(&mut j, LOAD_HIVE, 77, "\\REGISTRY\\USER\\S-1", "\\??\\C:\\Data\\Users\\DefApps\\ntuser.dat", &[]);
        write(&mut j, LOAD_HIVE | VOLATILE, 77, "\\REGISTRY\\A\\{1}", "\\SystemRoot\\System32\\Config\\BBI", &[]);
        let mut all: Vec<String> = kept(&j).into_iter().collect();
        all.sort();
        assert_eq!(all, ["c/data/users/defapps/ntuser.dat", "c/windows/system32/config/bbi", "c/windows/system32/config/sam", "c/windows/system32/config/security"]);
    }
}
