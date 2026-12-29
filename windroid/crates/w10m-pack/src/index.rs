//! The pack file: compressed blocks, then an index of what they hold, then a tail that says where it is.
//!
//! A block is a sequence of objects, contents that occur in the image. A file is an object, or it is put
//! together from several: a zip package from its frame and the files in it.

use crate::cm::Plan;
use crate::pe::{self, Kind, Seg};
use crate::{lzma, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::File;
use std::os::unix::fs::FileExt;

const MAGIC: &[u8; 8] = b"W10MPAK1";
/// Magic, position, size and SHA-256 of the index.
pub const TAIL: usize = 8 + 8 + 8 + 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Codec {
    Store = 0,
    Lzma = 1,
    Cm = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[repr(u8)]
pub enum Form {
    Other = 0,
    Program = 1,
    Text = 2,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Block {
    pub codec: Codec,
    pub at: u64,
    pub packed: u64,
    pub size: u64,
    pub sha: [u8; 32],
    /// The block's objects are first..first + count.
    pub first: usize,
    pub count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Object {
    pub size: u64,
    pub form: Form,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Part {
    /// So many bytes of the package's frame.
    Frame(u64),
    Object(usize),
    /// An object as a deflate stream, made in the way that `appx` numbers.
    Deflated(usize, u8),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Content {
    Directory,
    Object(usize),
    Package { frame: usize, parts: Vec<Part> },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// With slashes, in the case Windows shows.
    pub path: String,
    pub content: Content,
    pub size: u64,
    pub crc: u32,
    /// Windows' attributes, 0 when nothing but the usual ones are set.
    pub attributes: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Index {
    /// Modification time of all files, seconds since 1970.
    pub time: u64,
    pub blocks: Vec<Block>,
    pub objects: Vec<Object>,
    pub entries: Vec<Entry>,
}

struct Out(Vec<u8>);
impl Out {
    fn n(&mut self, mut v: u64) {
        while v >= 128 {
            self.0.push(v as u8 | 128);
            v >>= 7;
        }
        self.0.push(v as u8);
    }
}

struct In<'a>(&'a [u8]);
impl<'a> In<'a> {
    fn n(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let (&b, rest) = self.0.split_first().ok_or("the index ends too early")?;
            self.0 = rest;
            v |= ((b & 127) as u64) << (i * 7);
            if b < 128 {
                return Ok(v);
            }
        }
        Err("a number in the index is too long".into())
    }
    fn count(&mut self) -> Result<usize> {
        // Everything counted takes at least a byte.
        let n = self.n()? as usize;
        if n > self.0.len() { Err("a count in the index is wrong".into()) } else { Ok(n) }
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err("the index ends too early".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
}

impl Index {
    fn encode(&self) -> Vec<u8> {
        let mut o = Out(Vec::new());
        o.n(self.time);
        o.n(self.blocks.len() as u64);
        for b in &self.blocks {
            o.n(b.codec as u64);
            o.n(b.at);
            o.n(b.packed);
            o.n(b.count as u64);
            o.0.extend_from_slice(&b.sha);
        }
        // Column by column: like next to like compresses best.
        o.n(self.objects.len() as u64);
        self.objects.iter().for_each(|b| o.n(b.form as u64));
        self.objects.iter().for_each(|b| o.n(b.size));
        o.n(self.entries.len() as u64);
        let mut last: &str = "";
        for e in &self.entries {
            let same = e.path.bytes().zip(last.bytes()).take_while(|(a, b)| a == b).count();
            o.n(same as u64);
            o.n((e.path.len() - same) as u64);
            o.0.extend_from_slice(&e.path.as_bytes()[same..]);
            last = &e.path;
        }
        let mut near = 0i64;
        let mut object = |o: &mut Out, i: usize| {
            let d = i as i64 - near;
            o.n(((d << 1) ^ (d >> 63)) as u64);
            near = i as i64 + 1;
        };
        for e in &self.entries {
            o.n(e.attributes as u64);
            match &e.content {
                Content::Directory => o.n(0),
                Content::Object(i) => {
                    o.n(1);
                    object(&mut o, *i);
                }
                Content::Package { frame, parts } => {
                    o.n(2);
                    o.n(parts.len() as u64);
                    object(&mut o, *frame);
                    for p in parts {
                        match p {
                            Part::Frame(n) => o.n(n * 12),
                            Part::Object(i) => {
                                o.n(1);
                                object(&mut o, *i);
                            }
                            Part::Deflated(i, how) => {
                                o.n(2 + *how as u64);
                                object(&mut o, *i);
                            }
                        }
                    }
                    o.n(e.size);
                }
            }
        }
        for e in self.entries.iter().filter(|e| e.content != Content::Directory) {
            o.0.extend_from_slice(&e.crc.to_le_bytes());
        }
        o.0
    }

    fn decode(data: &[u8]) -> Result<Index> {
        let mut i = In(data);
        let mut x = Index { time: i.n()?, ..Default::default() };
        let mut first = 0usize;
        for _ in 0..i.count()? {
            let codec = match i.n()? {
                0 => Codec::Store,
                1 => Codec::Lzma,
                2 => Codec::Cm,
                n => return Err(format!("unknown codec {n}")),
            };
            let (at, packed, count) = (i.n()?, i.n()?, i.n()? as usize);
            let sha = i.bytes(32)?.try_into().unwrap();
            x.blocks.push(Block { codec, at, packed, size: 0, sha, first, count });
            first = first.checked_add(count).ok_or("wrong counts")?;
        }
        let n = i.count()?;
        if n != first {
            return Err("the blocks have other objects than the index".into());
        }
        for _ in 0..n {
            let form = match i.n()? {
                0 => Form::Other,
                1 => Form::Program,
                2 => Form::Text,
                n => return Err(format!("unknown form {n}")),
            };
            x.objects.push(Object { size: 0, form });
        }
        for o in &mut x.objects {
            o.size = i.n()?;
        }
        for b in &mut x.blocks {
            b.size = x.objects[b.first..b.first + b.count].iter().try_fold(0u64, |a, o| a.checked_add(o.size)).filter(|&n| n < 1 << 32).ok_or("a block is too large")?;
        }
        let n = i.count()?;
        let mut last: Vec<u8> = Vec::new();
        for _ in 0..n {
            let (same, more) = (i.n()? as usize, i.n()? as usize);
            if same > last.len() {
                return Err("a wrong path".into());
            }
            last.truncate(same);
            last.extend_from_slice(i.bytes(more)?);
            let path = String::from_utf8(last.clone()).map_err(|_| "a wrong path")?;
            // The unpacker only ever writes below its directory.
            if path.is_empty() || path.contains(['\0', '\\']) || path.split('/').any(|p| matches!(p, "" | "." | "..")) {
                return Err(format!("a wrong path: {path:?}"));
            }
            x.entries.push(Entry { path, content: Content::Directory, size: 0, crc: 0, attributes: 0 });
        }
        let mut near = 0i64;
        let objects = x.objects.len();
        let mut object = |i: &mut In| -> Result<usize> {
            let v = i.n()?;
            let k = near.wrapping_add((v >> 1) as i64 ^ -((v & 1) as i64));
            if k < 0 || k as usize >= objects {
                return Err("an object that does not exist".into());
            }
            near = k + 1;
            Ok(k as usize)
        };
        for e in &mut x.entries {
            e.attributes = i.n()? as u32;
            match i.n()? {
                0 => {}
                1 => {
                    let k = object(&mut i)?;
                    e.size = x.objects[k].size;
                    e.content = Content::Object(k);
                }
                2 => {
                    let n = i.count()?;
                    let frame = object(&mut i)?;
                    let mut parts = Vec::with_capacity(n);
                    for _ in 0..n {
                        parts.push(match i.n()? {
                            1 => Part::Object(object(&mut i)?),
                            v @ 2..=11 => Part::Deflated(object(&mut i)?, v as u8 - 2),
                            v if v % 12 == 0 => Part::Frame(v / 12),
                            v => return Err(format!("unknown part {v}")),
                        });
                    }
                    e.content = Content::Package { frame, parts };
                    e.size = i.n()?;
                }
                n => return Err(format!("unknown content {n}")),
            }
        }
        for e in x.entries.iter_mut().filter(|e| e.content != Content::Directory) {
            e.crc = u32::from_le_bytes(i.bytes(4)?.try_into().unwrap());
        }
        if i.0.is_empty() { Ok(x) } else { Err("the index is longer than it says".into()) }
    }

    /// From `Pack::raw`.
    pub fn read(raw: &[u8]) -> Result<Index> {
        let len = raw.get(..8).map_or(u64::MAX, |n| u64::from_le_bytes(n.try_into().unwrap()));
        if len > 1 << 30 {
            return Err("this is not an index".into());
        }
        Index::decode(&lzma::decompress(&raw[8..], len as usize)?)
    }

    /// `Pack::id` for `Pack::raw`.
    pub fn id(raw: &[u8]) -> String {
        Sha256::digest(raw).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The index and the tail, for the end of a pack in which `at` bytes are written already.
    pub fn finish(&self, at: u64) -> Result<Vec<u8>> {
        let raw = self.encode();
        let packed = lzma::compress(&raw, lzma::Settings { lc: 3, lp: 0, pb: 0 })?;
        let mut out = (raw.len() as u64).to_le_bytes().to_vec();
        out.extend_from_slice(&packed);
        let sha = Sha256::digest(&out);
        let size = out.len() as u64;
        out.extend_from_slice(&at.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&sha);
        out.extend_from_slice(MAGIC);
        Ok(out)
    }
}

/// An opened pack: a file, or a part of one such as an asset stored in an APK.
pub struct Pack {
    file: File,
    start: u64,
    pub index: Index,
    /// The index as it is in the pack.
    pub raw: Vec<u8>,
    /// Names this very image: the hash of its index, which has the hashes of all blocks.
    pub id: String,
}

impl Pack {
    pub fn open(file: File, start: u64, size: Option<u64>) -> Result<Pack> {
        let size = match size {
            Some(n) => n,
            None => file.metadata().context(|| "the pack".into())?.len().saturating_sub(start),
        };
        let bad = || "this is not a complete pack of Windows files".to_string();
        if size < TAIL as u64 {
            return Err(bad());
        }
        let mut t = [0u8; TAIL];
        file.read_exact_at(&mut t, start + size - TAIL as u64).context(|| "reading the pack".into())?;
        let (at, n) = (u64::from_le_bytes(t[0..8].try_into().unwrap()), u64::from_le_bytes(t[8..16].try_into().unwrap()));
        if &t[48..] != MAGIC || at.checked_add(n) != Some(size - TAIL as u64) || !(8..1 << 28).contains(&n) {
            return Err(bad());
        }
        let mut raw = vec![0; n as usize];
        file.read_exact_at(&mut raw, start + at).context(|| "reading the index".into())?;
        let sha = Sha256::digest(&raw);
        if sha[..] != t[16..48] {
            return Err("the index is damaged".into());
        }
        let index = Index::read(&raw)?;
        if index.blocks.iter().any(|b| b.at.checked_add(b.packed).map_or(true, |e| e > at)) {
            return Err("a block is outside of the pack".into());
        }
        Ok(Pack { file, start, index, id: Index::id(&raw), raw })
    }

    /// How much memory restoring this block takes.
    pub fn memory(&self, b: &Block) -> u64 {
        let mut bits = [0];
        let codec = match b.codec {
            Codec::Store => 0,
            Codec::Lzma => b.size,
            Codec::Cm => match self.file.read_exact_at(&mut bits, self.start + b.at) {
                Ok(()) => crate::cm::memory((bits[0] as u32).clamp(16, 30)) as u64,
                Err(_) => 0, // reported when the block is read
            },
        };
        b.size + b.packed + codec + (4 << 20)
    }

    /// Reads and restores a block. `heard` is told how far it is.
    pub fn block(&self, b: &Block, mut heard: impl FnMut(usize)) -> Result<Vec<u8>> {
        let mut packed = vec![0; b.packed as usize];
        self.file.read_exact_at(&mut packed, self.start + b.at).context(|| "reading the pack".into())?;
        let objects = &self.index.objects[b.first..b.first + b.count];
        let mut out = match b.codec {
            Codec::Store => packed,
            Codec::Lzma => lzma::decompress(&packed, b.size as usize)?,
            Codec::Cm => {
                let (&bits, data) = packed.split_first().ok_or("an empty block")?;
                if !(16..=30).contains(&bits) {
                    return Err("a block with a wrong table size".into());
                }
                let mut out = vec![0; b.size as usize];
                let mut plan = Walk::new(objects);
                crate::cm::decompress(data, &mut out, bits as u32, |before: &[u8]| {
                    heard(before.len());
                    plan.next(before)
                })?;
                out
            }
        };
        if out.len() as u64 != b.size {
            return Err("a block has the wrong size".into());
        }
        if b.codec != Codec::Store {
            let mut at = 0;
            for o in objects {
                let d = &mut out[at..at + o.size as usize];
                if o.form == Form::Program {
                    pe::rewrite(d, true);
                }
                at += o.size as usize;
            }
        }
        if Sha256::digest(&out)[..] != b.sha {
            return Err("a block is damaged".into());
        }
        Ok(out)
    }
}

/// Tells the codec what kind of data a block consists of: known for objects, and for program files read
/// from their headers as soon as those are there.
pub struct Walk<'a> {
    objects: std::slice::Iter<'a, Object>,
    size: usize,
    start: usize,
    program: bool,
    queue: VecDeque<Seg>,
}

impl<'a> Walk<'a> {
    pub fn new(objects: &'a [Object]) -> Self {
        Walk { objects: objects.iter(), size: 0, start: 0, program: false, queue: VecDeque::new() }
    }
}

impl Plan for Walk<'_> {
    fn next(&mut self, before: &[u8]) -> Option<Seg> {
        if let Some(s) = self.queue.pop_front() {
            return Some(s);
        }
        if self.program {
            let known = &before[self.start..];
            match pe::headers(known) {
                Some(n) if n > known.len() => return Some(Seg { len: n.min(self.size) - known.len(), kind: Kind::Other }),
                Some(_) => {
                    let mut at = known.len();
                    for p in pe::parts(known, self.size) {
                        if p.start > at {
                            self.queue.push_back(Seg { len: p.start - at, kind: Kind::Other });
                        }
                        self.queue.push_back(Seg { len: p.len, kind: p.kind });
                        at = p.start + p.len;
                    }
                    if at < self.size {
                        self.queue.push_back(Seg { len: self.size - at, kind: Kind::Other });
                    }
                }
                None => self.queue.push_back(Seg { len: self.size - known.len(), kind: Kind::Other }),
            }
            self.program = false;
            if let Some(s) = self.queue.pop_front() {
                return Some(s);
            }
        }
        loop {
            let o = self.objects.next()?;
            self.start = before.len();
            self.size = o.size as usize;
            if self.size == 0 {
                continue;
            }
            return Some(match o.form {
                Form::Program => {
                    self.program = true;
                    Seg { len: self.size.min(0x40), kind: Kind::Other }
                }
                Form::Text => Seg { len: self.size, kind: Kind::Text },
                Form::Other => Seg { len: self.size, kind: Kind::Other },
            });
        }
    }
}
