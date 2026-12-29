//! Appx packages and other zip files, taken apart such that they can be put together again bit by bit.
//!
//! The files in this image's packages were compressed by zlib from before version 1.2.6 at level 6, with a
//! full flush after every 64 KB; signatures were added later by plain zlib. `deflate` does just that again.
//! Whether it gives the same bytes is checked for every single stream; one that differs is kept as it is.

use std::ffi::c_void;
use std::io::Write;

extern "C" {
    fn appx_deflate(data: *const u8, n: usize, level: i32, flush: i32, write: extern "C" fn(*mut c_void, *const u8, usize) -> i32, to: *mut c_void) -> i32;
}

/// How a stream was made: a level of zlib from 1 to 9, or this for level 6 with the flushes.
pub const FLUSHED: u8 = 0;

/// Writes the deflate stream that is made from `data` in this way.
pub fn deflate(data: &[u8], how: u8, out: &mut dyn Write) -> std::io::Result<()> {
    struct To<'a> {
        out: &'a mut dyn Write,
        error: Option<std::io::Error>,
    }
    extern "C" fn write(to: *mut c_void, data: *const u8, n: usize) -> i32 {
        let to = unsafe { &mut *(to as *mut To) };
        match to.out.write_all(unsafe { std::slice::from_raw_parts(data, n) }) {
            Ok(()) => 0,
            Err(e) => {
                to.error = Some(e);
                1
            }
        }
    }
    let mut to = To { out, error: None };
    let r = unsafe { appx_deflate(data.as_ptr(), data.len(), if how == FLUSHED { 6 } else { how as i32 }, (how == FLUSHED) as i32, write, &mut to as *mut To as *mut c_void) };
    match (r, to.error) {
        (0, _) => Ok(()),
        (_, Some(e)) => Err(e),
        _ => Err(std::io::Error::other("deflate failed")),
    }
}

/// A sink that compares with what is expected and stops at the first difference.
struct Compare<'a>(&'a [u8]);

impl Write for Compare<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self.0.strip_prefix(b) {
            Some(rest) => {
                self.0 = rest;
                Ok(b.len())
            }
            None => Err(std::io::Error::other("different")),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Finds out how `stream` was made from `raw`.
pub fn how(raw: &[u8], stream: &[u8]) -> Option<u8> {
    [FLUSHED, 9, 6, 8, 7, 5, 4, 3, 2, 1].into_iter().find(|&how| {
        let mut c = Compare(stream);
        deflate(raw, how, &mut c).is_ok() && c.0.is_empty()
    })
}

/// A file inside a package.
#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub name: String,
    pub start: usize,
    pub packed: usize,
    pub size: usize,
    pub deflated: bool,
}

fn n16(d: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?) as usize)
}
fn n32(d: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?) as usize)
}
fn n64(d: &[u8], o: usize) -> Option<usize> {
    usize::try_from(u64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?)).ok()
}

/// The files of a package in the order of their data, those of packages stored in it included.
/// None if it is not a zip file or has anything unusual.
pub fn members(d: &[u8]) -> Option<Vec<Member>> {
    if let Some(m) = gzip(d) {
        return Some(vec![m]);
    }
    let mut all = Vec::new();
    collect(d, 0, "", &mut all, 0)?;
    all.sort_by_key(|m| m.start);
    let mut end = 0;
    for m in &all {
        if m.start < end || m.start + m.packed > d.len() {
            return None;
        }
        end = m.start + m.packed;
    }
    Some(all)
}

/// A gzip file with one stream.
fn gzip(d: &[u8]) -> Option<Member> {
    if d.len() < 18 || !d.starts_with(&[0x1F, 0x8B, 8]) || d[3] & !8 != 0 {
        return None;
    }
    let name = if d[3] & 8 != 0 { d[10..].iter().position(|&c| c == 0)? + 1 } else { 0 };
    let (start, end) = (10 + name, d.len() - 8);
    (start < end).then_some(Member { name: "content".into(), start, packed: end - start, size: n32(d, end + 4)?, deflated: true })
}

fn collect(d: &[u8], base: usize, prefix: &str, all: &mut Vec<Member>, depth: u32) -> Option<()> {
    if d.len() < 22 || !d.starts_with(b"PK\x03\x04") || depth > 3 {
        return None;
    }
    let from = d.len().saturating_sub(65557);
    let end = (from..=d.len() - 22).rev().find(|&i| &d[i..i + 4] == b"PK\x05\x06")?;
    let (mut count, mut at) = (n16(d, end + 10)?, n32(d, end + 16)?);
    if end >= 20 && &d[end - 20..end - 16] == b"PK\x06\x07" {
        let wide = n64(d, end - 12)?;
        if d.get(wide..wide + 4)? != b"PK\x06\x06" {
            return None;
        }
        (count, at) = (n64(d, wide + 32)?, n64(d, wide + 48)?);
    }
    for _ in 0..count {
        if d.get(at..at + 4)? != b"PK\x01\x02" {
            return None;
        }
        let (method, name, extra, note) = (n16(d, at + 10)?, n16(d, at + 28)?, n16(d, at + 30)?, n16(d, at + 32)?);
        let (mut packed, mut size, mut local) = (n32(d, at + 20)?, n32(d, at + 24)?, n32(d, at + 42)?);
        let path = String::from_utf8_lossy(d.get(at + 46..at + 46 + name)?).into_owned();
        let (mut x, stop) = (at + 46 + name, at + 46 + name + extra);
        while x + 4 <= stop {
            let (id, n) = (n16(d, x)?, n16(d, x + 2)?);
            if id == 1 {
                let mut p = x + 4;
                for v in [&mut size, &mut packed, &mut local] {
                    if *v == 0xFFFFFFFF {
                        *v = n64(d, p)?;
                        p += 8;
                    }
                }
            }
            x += 4 + n;
        }
        at = stop + note;
        if d.get(local..local + 4)? != b"PK\x03\x04" {
            return None;
        }
        let start = local + 30 + n16(d, local + 26)? + n16(d, local + 28)?;
        let data = d.get(start..start.checked_add(packed)?)?;
        let full = format!("{prefix}{path}");
        if method == 0 && packed == size {
            let mark = all.len();
            if collect(data, base + start, &format!("{full}/"), all, depth + 1).is_some() {
                continue;
            }
            all.truncate(mark);
        }
        if packed > 0 && (method == 8 || (method == 0 && packed == size)) {
            all.push(Member { name: full, start: base + start, packed, size, deflated: method == 8 });
        }
    }
    Some(())
}
