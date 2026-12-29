//! Registry hive files ("regf" 1.5): writer and strict reader.

use anyhow::{ensure, Context, Result};
use std::{collections::HashMap, sync::Arc};

/// Time stamp of all keys and of the file, so that equal input gives equal files: the build's own,
/// 2017-10-01 15:06 UTC.
const TIME: u64 = 131_513_439_600_000_000;

const BLOCK: usize = 0x1000;
const NONE: u32 = u32::MAX;

const KEY_LINK: u16 = 0x10;
const KEY_ROOT: u16 = 0x04;
const KEY_NO_DELETE: u16 = 0x08;
const COMPRESSED: u16 = 0x20;

/// Values larger than this go into a "db" list of segments.
const SEGMENT: usize = 16344;
/// Entries in one "lh" list; more need an "ri" list above.
const LEAF: usize = 1012;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub name: String,
    /// Only the keys that hold the boot key have one.
    pub class: String,
    /// In the order of `sort_key`.
    pub keys: Vec<Key>,
    pub values: Vec<Value>,
    /// A symbolic link, whose target is the value SymbolicLinkValue.
    pub link: bool,
    /// Self-relative security descriptor. Empty if it has none, as the root of a hive that our kernel made.
    pub security: Arc<[u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub name: String,
    pub kind: u32,
    pub data: Vec<u8>,
}

pub fn upcase(c: u16) -> u16 {
    let Some(ch) = char::from_u32(c.into()) else { return c };
    let mut up = ch.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) => u16::try_from(u as u32).unwrap_or(c),
        _ => c,
    }
}

/// Subkeys are ordered by their name in upper case.
pub fn sort_key(name: &str) -> Vec<u16> {
    name.encode_utf16().map(upcase).collect()
}

fn hash(name: &str) -> u32 {
    name.encode_utf16().fold(0u32, |h, c| h.wrapping_mul(37).wrapping_add(upcase(c).into()))
}

/// One byte per character if all are Latin-1.
fn encode_name(name: &str) -> (Vec<u8>, bool) {
    match name.chars().map(|c| u8::try_from(c as u32)).collect::<Result<Vec<u8>, _>>() {
        Ok(b) => (b, true),
        Err(_) => (name.encode_utf16().flat_map(u16::to_le_bytes).collect(), false),
    }
}

fn decode_name(b: &[u8], compressed: bool) -> Result<String> {
    if compressed {
        return Ok(b.iter().map(|b| char::from(*b)).collect());
    }
    ensure!(b.len() % 2 == 0, "odd name length");
    Ok(String::from_utf16(&b.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())?)
}

struct Writer {
    /// Everything after the base block.
    out: Vec<u8>,
    /// Where the next cell goes, and where the last block ends.
    at: usize,
    security: HashMap<Arc<[u8]>, u32>,
    /// In the order of creation.
    descriptors: Vec<u32>,
}

impl Writer {
    /// Allocates a cell with these contents and returns its offset.
    fn cell(&mut self, data: &[u8]) -> u32 {
        let size = (data.len() + 4).next_multiple_of(8);
        if self.out.len() - self.at < size {
            self.close();
            let start = self.out.len();
            let len = (size + 32).next_multiple_of(BLOCK);
            self.out.resize(start + len, 0);
            self.out[start..start + 4].copy_from_slice(b"hbin");
            self.put32(start + 4, start as u32);
            self.put32(start + 8, len as u32);
            if start == 0 {
                self.out[start + 20..start + 28].copy_from_slice(&TIME.to_le_bytes());
            }
            self.at = start + 32;
        }
        let at = self.at;
        self.put32(at, (size as u32).wrapping_neg());
        self.out[at + 4..at + 4 + data.len()].copy_from_slice(data);
        self.at += size;
        at as u32
    }

    /// Makes the rest of the last block a free cell.
    fn close(&mut self) {
        let left = self.out.len() - self.at;
        if left > 0 {
            self.put32(self.at, left as u32);
        }
        self.at = self.out.len();
    }

    fn put32(&mut self, at: usize, v: u32) {
        self.out[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Changes a field of a cell that exists already.
    fn patch(&mut self, cell: u32, field: usize, v: u32) {
        self.put32(cell as usize + 4 + field, v);
    }

    fn get32(&self, cell: u32, field: usize) -> u32 {
        let at = cell as usize + 4 + field;
        u32::from_le_bytes(self.out[at..at + 4].try_into().unwrap())
    }

    fn descriptor(&mut self, sd: &Arc<[u8]>) -> u32 {
        if let Some(cell) = self.security.get(sd) {
            let cell = *cell;
            self.patch(cell, 12, self.get32(cell, 12) + 1);
            return cell;
        }
        let mut b = b"sk\0\0".to_vec();
        b.extend([0; 8]);
        b.extend(1u32.to_le_bytes());
        b.extend((sd.len() as u32).to_le_bytes());
        b.extend_from_slice(sd);
        let cell = self.cell(&b);
        self.security.insert(sd.clone(), cell);
        self.descriptors.push(cell);
        cell
    }

    fn data(&mut self, data: &[u8]) -> u32 {
        if data.len() <= SEGMENT {
            return self.cell(data);
        }
        let list: Vec<u8> = data.chunks(SEGMENT).flat_map(|c| self.cell(c).to_le_bytes()).collect();
        let count = (list.len() / 4) as u16;
        let list = self.cell(&list);
        let mut b = b"db".to_vec();
        b.extend(count.to_le_bytes());
        b.extend(list.to_le_bytes());
        b.extend([0; 4]);
        self.cell(&b)
    }

    fn value(&mut self, v: &Value) -> Result<u32> {
        let (name, compressed) = encode_name(&v.name);
        ensure!(name.len() < 0x8000 && v.data.len() < 1 << 30, "value {} is too large", v.name);
        let (size, data) = if v.data.len() <= 4 {
            let mut inline = [0; 4];
            inline[..v.data.len()].copy_from_slice(&v.data);
            (v.data.len() as u32 | 0x8000_0000, u32::from_le_bytes(inline))
        } else {
            (v.data.len() as u32, self.data(&v.data))
        };
        let mut b = b"vk".to_vec();
        b.extend((name.len() as u16).to_le_bytes());
        for field in [size, data, v.kind] {
            b.extend(field.to_le_bytes());
        }
        b.extend([u8::from(compressed && !name.is_empty()), 0, 0, 0]);
        b.extend(name);
        Ok(self.cell(&b))
    }

    fn key(&mut self, k: &Key, parent: Option<u32>) -> Result<u32> {
        let (name, compressed) = encode_name(&k.name);
        ensure!(!name.is_empty() && k.name.encode_utf16().count() <= 255 && !k.name.contains('\\'), "key name {:?}", k.name);
        ensure!(k.keys.windows(2).all(|w| sort_key(&w[0].name) < sort_key(&w[1].name)), "subkeys of {} are not in order", k.name);
        let wide = |s: &str| 2 * s.encode_utf16().count() as u32;
        let mut flags = if compressed { COMPRESSED } else { 0 };
        flags |= if parent.is_none() { KEY_ROOT | KEY_NO_DELETE } else { 0 };
        flags |= if k.link { KEY_LINK } else { 0 };
        let mut b = b"nk".to_vec();
        b.extend(flags.to_le_bytes());
        b.extend(TIME.to_le_bytes());
        for field in [
            0,
            parent.unwrap_or(0),
            k.keys.len() as u32,
            0,
            NONE,
            NONE,
            k.values.len() as u32,
            NONE,
            NONE, // security
            NONE, // class name
            k.keys.iter().map(|k| wide(&k.name)).max().unwrap_or(0),
            k.keys.iter().map(|k| wide(&k.class)).max().unwrap_or(0),
            k.values.iter().map(|v| wide(&v.name)).max().unwrap_or(0),
            k.values.iter().map(|v| v.data.len() as u32).max().unwrap_or(0),
            0,
        ] {
            b.extend(field.to_le_bytes());
        }
        b.extend((name.len() as u16).to_le_bytes());
        b.extend((wide(&k.class) as u16).to_le_bytes());
        b.extend(name);
        let cell = self.cell(&b);
        if !k.class.is_empty() {
            let class = self.cell(&k.class.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>());
            self.patch(cell, 48, class);
        }

        let security = if k.security.is_empty() { NONE } else { self.descriptor(&k.security) };
        self.patch(cell, 44, security);
        if !k.values.is_empty() {
            let list = k.values.iter().map(|v| self.value(v)).collect::<Result<Vec<_>>>()?;
            let list = self.cell(&list.into_iter().flat_map(u32::to_le_bytes).collect::<Vec<_>>());
            self.patch(cell, 40, list);
        }
        if !k.keys.is_empty() {
            let mut entries = Vec::with_capacity(k.keys.len());
            for c in &k.keys {
                entries.push((self.key(c, Some(cell))?, hash(&c.name)));
            }
            let mut leaves = Vec::new();
            for leaf in entries.chunks(LEAF) {
                let mut b = b"lh".to_vec();
                b.extend((leaf.len() as u16).to_le_bytes());
                b.extend(leaf.iter().flat_map(|e| [e.0.to_le_bytes(), e.1.to_le_bytes()]).flatten());
                leaves.push(self.cell(&b));
            }
            let list = if let [one] = leaves[..] {
                one
            } else {
                let mut b = b"ri".to_vec();
                b.extend((leaves.len() as u16).to_le_bytes());
                b.extend(leaves.iter().flat_map(|l| l.to_le_bytes()));
                self.cell(&b)
            };
            self.patch(cell, 28, list);
        }
        Ok(cell)
    }
}

fn checksum(head: &[u8]) -> u32 {
    let x = head[..508].chunks(4).fold(0, |x, c| x ^ u32::from_le_bytes(c.try_into().unwrap()));
    match x {
        0 => 1,
        NONE => NONE - 1,
        x => x,
    }
}

/// `file` is the name in the header, e.g. `\SystemRoot\System32\Config\SOFTWARE`.
pub fn write(root: &Key, file: &str) -> Result<Vec<u8>> {
    let mut w = Writer { out: Vec::new(), at: 0, security: HashMap::new(), descriptors: Vec::new() };
    let cell = w.key(root, None)?;
    w.close();
    let ring = std::mem::take(&mut w.descriptors);
    for (i, sk) in ring.iter().enumerate() {
        w.patch(*sk, 4, ring[(i + 1) % ring.len()]);
        w.patch(*sk, 8, ring[(i + ring.len() - 1) % ring.len()]);
    }
    let mut head = vec![0; BLOCK];
    let mut put = |at: usize, b: &[u8]| head[at..at + b.len()].copy_from_slice(b);
    put(0, b"regf");
    put(12, &TIME.to_le_bytes());
    for (at, v) in [(4, 1), (8, 1), (20, 1), (24, 5), (28, 0), (32, 1), (36, cell), (40, w.out.len() as u32), (44, 1)] {
        put(at, &u32::to_le_bytes(v));
    }
    // the last 31 characters
    let name: Vec<u16> = file.encode_utf16().collect();
    put(48, &name[name.len().saturating_sub(31)..].iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<_>>());
    let sum = checksum(&head);
    head[508..512].copy_from_slice(&sum.to_le_bytes());
    head.extend(w.out);
    Ok(head)
}

struct Reader<'a> {
    bins: &'a [u8],
    /// Cells that were read, and how often each descriptor is used.
    used: HashMap<u32, u32>,
}

/// Reads the whole hive and checks what Windows checks when it loads one, and more: blocks, cells
/// in use exactly once, order and hashes of subkeys, reference counts of descriptors.
pub fn read(b: &[u8]) -> Result<Key> {
    let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    ensure!(b.len() >= 2 * BLOCK && &b[..4] == b"regf", "not a hive");
    ensure!(u32_at(4) == u32_at(8), "hive was not closed");
    ensure!((u32_at(20), u32_at(24)) == (1, 5), "version {}.{}", u32_at(20), u32_at(24));
    ensure!(checksum(b) == u32_at(508), "checksum");
    let bins = b.get(BLOCK..BLOCK + u32_at(40) as usize).context("file is too short")?;

    let mut r = Reader { bins, used: HashMap::new() };
    let cells = r.walk()?;
    let root = r.key(u32_at(36), None)?;
    for cell in &cells {
        ensure!(r.used.contains_key(cell), "cell {cell:#x} belongs to nothing");
    }
    ensure!(r.used.len() == cells.len(), "cells inside cells");
    r.descriptors()?;
    Ok(root)
}

impl<'a> Reader<'a> {
    fn u32(&self, at: usize) -> Result<u32> {
        Ok(u32::from_le_bytes(self.bins.get(at..at + 4).context("offset leaves the hive")?.try_into()?))
    }

    /// All allocated cells.
    fn walk(&self) -> Result<Vec<u32>> {
        let mut cells = Vec::new();
        let mut bin = 0;
        while bin < self.bins.len() {
            ensure!(&self.bins[bin..bin + 4] == b"hbin" && self.u32(bin + 4)? as usize == bin, "block at {bin:#x}");
            let end = bin + self.u32(bin + 8)? as usize;
            ensure!(end > bin && end % BLOCK == 0 && end <= self.bins.len(), "block size at {bin:#x}");
            let mut at = bin + 32;
            while at < end {
                let size = self.u32(at)? as i32;
                if size < 0 {
                    cells.push(at as u32);
                }
                ensure!(size != 0 && size % 8 == 0, "cell size at {at:#x}");
                at += size.unsigned_abs() as usize;
            }
            ensure!(at == end, "cell crosses the block's end at {end:#x}");
            bin = end;
        }
        Ok(cells)
    }

    fn cell(&mut self, at: u32) -> Result<&'a [u8]> {
        let size = self.u32(at as usize)? as i32;
        ensure!(size < 0, "cell {at:#x} is free");
        *self.used.entry(at).or_default() += 1;
        Ok(&self.bins[at as usize + 4..at as usize + size.unsigned_abs() as usize])
    }

    fn once(&mut self, at: u32) -> Result<&'a [u8]> {
        let c = self.cell(at)?;
        ensure!(self.used[&at] == 1, "cell {at:#x} is used twice");
        Ok(c)
    }

    fn key(&mut self, at: u32, parent: Option<u32>) -> Result<Key> {
        let c = self.once(at)?;
        let f = |i: usize| u32::from_le_bytes(c[i..i + 4].try_into().unwrap());
        ensure!(c.len() >= 76 && &c[..2] == b"nk", "no key at {at:#x}");
        let flags = u16::from_le_bytes([c[2], c[3]]);
        let len = u16::from_le_bytes([c[72], c[73]]) as usize;
        let name = decode_name(c.get(76..76 + len).context("key name")?, flags & COMPRESSED != 0)?;
        ensure!(parent.is_none_or(|p| p == f(16)), "{name}: parent");
        // Some hives that Microsoft made offline have a root without the flag.
        ensure!(flags & KEY_ROOT == 0 || parent.is_none(), "{name}: flags {flags:#x}");
        let security = if f(44) == NONE {
            Arc::from([])
        } else {
            let sk = self.cell(f(44)).with_context(|| format!("{name}: security"))?;
            ensure!(sk.len() >= 20 && &sk[..2] == b"sk", "{name}: security");
            let len = u32::from_le_bytes(sk[16..20].try_into()?) as usize;
            Arc::from(sk.get(20..20 + len).context("descriptor's size")?)
        };

        let class = match u16::from_le_bytes([c[74], c[75]]) as usize {
            0 => String::new(),
            len => decode_name(self.once(f(48))?.get(..len).context("class name")?, false)?,
        };

        let mut values = Vec::new();
        if f(36) > 0 {
            let list = self.once(f(40))?;
            for i in 0..f(36) as usize {
                let v = u32::from_le_bytes(list.get(4 * i..4 * i + 4).context("value list")?.try_into()?);
                values.push(self.value(v).with_context(|| name.clone())?);
            }
        }
        let mut entries = Vec::new();
        if f(20) > 0 {
            self.list(f(28), &mut entries).with_context(|| name.clone())?;
        }
        ensure!(entries.len() == f(20) as usize, "{name}: {} subkeys instead of {}", entries.len(), f(20));
        let mut keys = Vec::with_capacity(entries.len());
        for (cell, h) in entries {
            let k = self.key(cell, Some(at))?;
            ensure!(hash(&k.name) == h, "{name}\\{}: hash", k.name);
            keys.push(k);
        }
        ensure!(keys.windows(2).all(|w| sort_key(&w[0].name) < sort_key(&w[1].name)), "{name}: subkeys are not in order");
        Ok(Key { name, class, keys, values, link: flags & KEY_LINK != 0, security })
    }

    fn list(&mut self, at: u32, out: &mut Vec<(u32, u32)>) -> Result<()> {
        let c = self.once(at)?;
        let count = u16::from_le_bytes([c[2], c[3]]) as usize;
        let f = |i: usize| -> Result<u32> { Ok(u32::from_le_bytes(c.get(i..i + 4).context("subkey list")?.try_into()?)) };
        match &c[..2] {
            b"lh" => {
                for i in 0..count {
                    out.push((f(4 + 8 * i)?, f(8 + 8 * i)?));
                }
            }
            b"ri" => {
                for i in 0..count {
                    self.list(f(4 + 4 * i)?, out)?;
                }
            }
            k => anyhow::bail!("subkey list {k:02x?}"),
        }
        Ok(())
    }

    fn value(&mut self, at: u32) -> Result<Value> {
        let c = self.once(at)?;
        ensure!(c.len() >= 20 && &c[..2] == b"vk", "no value at {at:#x}");
        let f = |i: usize| u32::from_le_bytes(c[i..i + 4].try_into().unwrap());
        let len = u16::from_le_bytes([c[2], c[3]]) as usize;
        let name = decode_name(c.get(20..20 + len).context("value name")?, c[16] & 1 != 0)?;
        let size = (f(4) & 0x7fff_ffff) as usize;
        let data = if f(4) >> 31 != 0 {
            ensure!(size <= 4, "{name}: inline size");
            c[8..8 + size].to_vec()
        } else if size <= SEGMENT {
            self.once(f(8))?.get(..size).context("value data")?.to_vec()
        } else {
            let db = self.once(f(8))?;
            ensure!(&db[..2] == b"db", "{name}: big data");
            let count = u16::from_le_bytes([db[2], db[3]]) as usize;
            let list = self.once(u32::from_le_bytes(db[4..8].try_into()?))?;
            let mut data = Vec::with_capacity(size);
            for i in 0..count {
                let cell = u32::from_le_bytes(list.get(4 * i..4 * i + 4).context("segment list")?.try_into()?);
                let n = SEGMENT.min(size - data.len());
                data.extend_from_slice(self.once(cell)?.get(..n).context("segment")?);
            }
            ensure!(data.len() == size, "{name}: segments");
            data
        };
        Ok(Value { name, kind: f(12), data })
    }

    fn descriptors(&mut self) -> Result<()> {
        let all: Vec<(u32, u32)> =
            self.used.iter().filter(|(c, _)| &self.bins[**c as usize + 4..][..2] == b"sk").map(|(c, n)| (*c, *n)).collect();
        for (c, n) in &all {
            let at = *c as usize + 4;
            ensure!(self.u32(at + 12)? == *n, "descriptor {c:#x}: {} references instead of {n}", self.u32(at + 12)?);
            let next = self.u32(at + 4)?;
            ensure!(self.used.contains_key(&next) && self.u32(next as usize + 12)? == *c, "descriptor {c:#x}: list");
        }
        Ok(())
    }
}

impl Key {
    /// (keys, values) including this key.
    pub fn count(&self) -> (usize, usize) {
        self.keys.iter().map(Key::count).fold((1, self.values.len()), |a, b| (a.0 + b.0, a.1 + b.1))
    }

    pub fn find(&self, path: &str) -> Option<&Key> {
        path.split('\\').filter(|p| !p.is_empty()).try_fold(self, |k, part| {
            let part = sort_key(part);
            k.keys.iter().find(|c| sort_key(&c.name) == part)
        })
    }

    pub fn value(&self, name: &str) -> Option<&Value> {
        self.values.iter().find(|v| sort_key(&v.name) == sort_key(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> Key {
        Key { name: name.into(), class: String::new(), keys: vec![], values: vec![], link: false, security: Arc::from(&b"\x01\0\0\x80................"[..]) }
    }

    fn sample() -> Key {
        let mut root = key("ROOT");
        for (i, len) in [0, 1, 4, 5, 100, 5000, SEGMENT, SEGMENT + 1, 3 * SEGMENT, 100_000].into_iter().enumerate() {
            let data = (0..len).map(|j| (j * 7 + i) as u8).collect();
            root.values.push(Value { name: if i == 0 { String::new() } else { format!("v{i}") }, kind: i as u32, data });
        }
        let mut many = key("Many");
        many.keys = (0..2500).map(|i| key(&format!("k{i:05}"))).collect();
        many.keys[7].security = Arc::from(&b"other"[..]);
        many.keys[8].class = "38c3dea5".into();
        let mut names = key("Näme");
        names.keys = vec![key("latin é"), key("中文")];
        names.values.push(Value { name: "值".into(), kind: 1, data: b"x\0\0\0".to_vec() });
        let mut link = key("Z");
        link.link = true;
        root.keys = vec![many, names, link];
        root
    }

    #[test]
    fn round_trip() {
        let root = sample();
        let file = write(&root, "\\SystemRoot\\System32\\Config\\SOFTWARE").unwrap();
        assert_eq!(file.len() % BLOCK, 0);
        assert_eq!(read(&file).unwrap(), root);
        assert_eq!(file, write(&root, "\\SystemRoot\\System32\\Config\\SOFTWARE").unwrap());
    }

    /// Another implementation reads the same.
    #[test]
    fn nt_hive_agrees() {
        let root = sample();
        let file = write(&root, "TEST").unwrap();
        let hive = nt_hive::Hive::new(&file[..]).unwrap();
        fn compare(a: &Key, b: &nt_hive::KeyNode<&[u8]>) {
            assert_eq!(a.name, b.name().unwrap().to_string_lossy());
            assert_eq!(a.class, b.class_name().map(|c| c.unwrap().to_string_lossy()).unwrap_or_default());
            let keys: Vec<_> = b.subkeys().map(|k| k.unwrap().map(|k| k.unwrap()).collect()).unwrap_or_default();
            assert_eq!(a.keys.len(), keys.len());
            a.keys.iter().zip(&keys).for_each(|(a, b)| compare(a, b));
            let values: Vec<_> = b.values().map(|v| v.unwrap().map(|v| v.unwrap()).collect()).unwrap_or_default();
            assert_eq!(a.values.len(), values.len());
            for (a, b) in a.values.iter().zip(&values) {
                assert_eq!(a.name, b.name().unwrap().to_string_lossy());
                assert_eq!(a.data, b.data().unwrap().into_vec().unwrap());
            }
        }
        compare(&root, &hive.root_key_node().unwrap());
        assert!(hive.root_key_node().unwrap().subpath("many\\K02345").unwrap().is_ok());
    }

    #[test]
    fn damage_is_found() {
        let good = write(&sample(), "TEST").unwrap();
        for at in [5, 0x1000, 0x1020, 0x1024, good.len() - 0x1000] {
            let mut bad = good.clone();
            bad[at] ^= 0x41;
            assert!(read(&bad).is_err(), "change at {at:#x}");
        }
    }

    #[test]
    fn wrong_order_is_refused() {
        let mut root = key("ROOT");
        root.keys = vec![key("b"), key("A")];
        assert!(write(&root, "X").is_err());
    }
}
