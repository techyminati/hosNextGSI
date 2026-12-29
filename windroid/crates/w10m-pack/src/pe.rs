//! What a Windows program file consists of, and a reversible rewriting of its parts that makes them
//! compress better. Everything here depends only on the file's headers, which stay as they are: the
//! unpacker sees them first and then knows the rest, so nothing about it is stored.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    Other = 0,
    /// ARM64 instructions, the byte with the opcode first, calls and page addresses made absolute.
    Arm64 = 1,
    /// Thumb-2 instructions, halfwords with the high byte first, calls made absolute.
    Thumb = 2,
    /// The table of functions: differences to the entry before, big endian.
    Pdata = 3,
    /// Base relocations: differences to the entry before, big endian.
    Reloc = 4,
    Data64 = 5,
    Data32 = 6,
    Text = 7,
}

/// So many bytes of one kind.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Seg {
    pub len: usize,
    pub kind: Kind,
}

/// A part of a file, in the order of the file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Part {
    pub start: usize,
    pub len: usize,
    pub rva: u32,
    pub kind: Kind,
}

fn u16_at(d: &[u8], o: usize) -> usize {
    u16::from_le_bytes([d[o], d[o + 1]]) as usize
}

fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

const ARM64: usize = 0xaa64;
const ARMNT: usize = 0x1c4;

pub fn machine(d: &[u8]) -> Option<u16> {
    let end = headers(d)?;
    (d.len() >= end).then(|| u16_at(d, u32_at(d, 0x3c) as usize + 4) as u16)
}

/// How far the headers reach, as far as `d`, the beginning of the file, tells: more than there is of `d`
/// when more is needed to know. None if it is not a program file.
pub fn headers(d: &[u8]) -> Option<usize> {
    if d.len() < 0x40 {
        return Some(0x40);
    }
    let pe = u32_at(d, 0x3c) as usize;
    if &d[..2] != b"MZ" || !(0x40..0x1000).contains(&pe) {
        return None;
    }
    if d.len() < pe + 24 {
        return Some(pe + 24);
    }
    if &d[pe..pe + 4] != b"PE\0\0" || u16_at(d, pe + 20) > 0x200 || u16_at(d, pe + 6) > 96 {
        return None;
    }
    Some(pe + 24 + u16_at(d, pe + 20) + u16_at(d, pe + 6) * 40)
}

/// The parts of a file of `total` bytes that begins with `d`, which has all of the headers.
pub fn parts(d: &[u8], total: usize) -> Vec<Part> {
    let pe = u32_at(d, 0x3c) as usize;
    let (machine, sections, optional) = (u16_at(d, pe + 4), u16_at(d, pe + 6), u16_at(d, pe + 20));
    let table = pe + 24 + optional;
    let after = table + sections * 40;
    let wide = optional >= 2 && u16_at(d, pe + 24) == 0x20b;
    let (code, data) = match machine {
        ARM64 => (Kind::Arm64, Kind::Data64),
        ARMNT => (Kind::Thumb, Kind::Data32),
        _ => (Kind::Other, if wide { Kind::Data64 } else { Kind::Data32 }),
    };
    let directory = |i: usize| {
        let at = pe + 24 + if wide { 112 } else { 96 } + i * 8;
        if at + 8 <= table { (u32_at(d, at), u32_at(d, at + 4) as usize) } else { (0, 0) }
    };
    let resources = directory(2).0;
    let special = [(directory(3), Kind::Pdata), (directory(5), Kind::Reloc)];

    let mut parts: Vec<Part> = Vec::new();
    for i in 0..sections {
        let h = table + i * 40;
        let (rva, size, start) = (u32_at(d, h + 12), u32_at(d, h + 16) as usize, u32_at(d, h + 20) as usize);
        if size == 0 || start < after || start >= total {
            continue;
        }
        let len = size.min(total - start);
        let kind = if u32_at(d, h + 36) & 0x20000020 != 0 {
            code
        } else if resources != 0 && rva == resources {
            Kind::Other
        } else {
            data
        };
        let mut rest = Part { start, len, rva, kind };
        if kind != code {
            for ((at, n), k) in special {
                let n = n & !7;
                if n == 0 || (k == Kind::Pdata && machine != ARM64 && machine != ARMNT) || at < rest.rva || at & 3 != 0 {
                    continue;
                }
                let from = (at - rest.rva) as usize;
                if from + n > rest.len {
                    continue;
                }
                if from > 0 {
                    parts.push(Part { len: from, ..rest });
                }
                parts.push(Part { start: rest.start + from, len: n, rva: at, kind: k });
                rest = Part { start: rest.start + from + n, len: rest.len - from - n, rva: at + n as u32, kind };
            }
        }
        if rest.len > 0 {
            parts.push(rest);
        }
    }
    parts.sort_by_key(|p| p.start);
    // Files whose sections overlap are left alone.
    let mut end = after;
    for p in &parts {
        if p.start < end {
            return Vec::new();
        }
        end = p.start + p.len;
    }
    parts
}

/// Rewrites the parts of a file, or with `back` restores them.
pub fn rewrite(d: &mut [u8], back: bool) {
    let Some(end) = headers(d) else { return };
    if d.len() < end || headers(&d[..end]) != Some(end) {
        return;
    }
    let total = d.len();
    for p in parts(d, total) {
        let part = &mut d[p.start..p.start + p.len];
        match (p.kind, back) {
            (Kind::Arm64, false) => arm64(part, p.rva),
            (Kind::Arm64, true) => arm64_back(part, p.rva),
            (Kind::Thumb, false) => {
                thumb_calls(part, p.rva, false);
                swap(part);
            }
            (Kind::Thumb, true) => {
                swap(part);
                thumb_calls(part, p.rva, true);
            }
            (Kind::Pdata, _) => pdata(part, back),
            (Kind::Reloc, _) => reloc(part, back),
            _ => {}
        }
    }
}

/// BL and ADRP get the address they refer to in place of the distance.
fn arm64_word(w: u32, pc: u32, back: bool) -> u32 {
    let shift = |x: u32, by: u32| if back { x.wrapping_sub(by) } else { x.wrapping_add(by) };
    if w & 0xFC000000 == 0x94000000 {
        0x94000000 | (shift(w, pc >> 2) & 0x03FFFFFF)
    } else if w & 0x9F000000 == 0x90000000 {
        let page = shift((w >> 5 & 0x7FFFF) << 2 | (w >> 29 & 3), pc >> 12);
        (w & 0x9F00001F) | (page >> 2 & 0x7FFFF) << 5 | (page & 3) << 29
    } else {
        w
    }
}

/// Moves the registers of common instructions in front of the constant, which depends on them. The bits that
/// tell these instructions apart stay where they are.
pub fn arm64_fields(w: u32) -> u32 {
    if w & 0x3B000000 == 0x39000000 || w & 0x1F000000 == 0x11000000 {
        // op:10 imm:12 n:5 d:5 -> op n d imm: loads and stores, ADD and SUB with a constant
        (w & 0xFFC00000) | (w & 0x3FF) << 12 | (w >> 10 & 0xFFF)
    } else if w & 0x3A000000 == 0x28000000 {
        // op:10 imm:7 t2:5 n:5 t:5 -> op n t t2 imm: pairs
        (w & 0xFFC00000) | (w & 0x3FF) << 12 | (w >> 10 & 31) << 7 | (w >> 15 & 0x7F)
    } else if w & 0x1F800000 == 0x12800000 {
        // op:11 imm:16 d:5 -> op d imm: MOVZ, MOVN, MOVK
        (w & 0xFFE00000) | (w & 31) << 16 | (w >> 5 & 0xFFFF)
    } else if w & 0x9F000000 == 0x90000000 {
        // 1 lo:2 10000 hi:19 d:5 -> 1 top:2 10000 d rest:19: ADRP
        let page = (w >> 5 & 0x7FFFF) << 2 | (w >> 29 & 3);
        0x90000000 | (page >> 19) << 29 | (w & 31) << 19 | (page & 0x7FFFF)
    } else if w & 0x7C000000 == 0x34000000 || w & 0xFF000000 == 0x54000000 {
        // op:8 imm:19 t:5 -> op t imm: CBZ, B.cond; op:8 b:5 imm:14 t:5 -> op t b imm: TBZ
        (w & 0xFF000000) | (w & 31) << 19 | (w >> 5 & 0x7FFFF)
    } else {
        w
    }
}

pub fn arm64_fields_back(w: u32) -> u32 {
    if w & 0x3B000000 == 0x39000000 || w & 0x1F000000 == 0x11000000 {
        (w & 0xFFC00000) | (w >> 12 & 0x3FF) | (w & 0xFFF) << 10
    } else if w & 0x3A000000 == 0x28000000 {
        (w & 0xFFC00000) | (w >> 12 & 0x3FF) | (w >> 7 & 31) << 10 | (w & 0x7F) << 15
    } else if w & 0x1F800000 == 0x12800000 {
        (w & 0xFFE00000) | (w >> 16 & 31) | (w & 0xFFFF) << 5
    } else if w & 0x9F000000 == 0x90000000 {
        let page = (w >> 29 & 3) << 19 | (w & 0x7FFFF);
        0x90000000 | (page & 3) << 29 | (page >> 2) << 5 | (w >> 19 & 31)
    } else if w & 0x7C000000 == 0x34000000 || w & 0xFF000000 == 0x54000000 {
        (w & 0xFF000000) | (w >> 19 & 31) | (w & 0x7FFFF) << 5
    } else {
        w
    }
}

fn arm64(d: &mut [u8], rva: u32) {
    for (i, c) in d.chunks_exact_mut(4).enumerate() {
        let w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        c.copy_from_slice(&arm64_fields(arm64_word(w, rva.wrapping_add(i as u32 * 4), false)).to_be_bytes());
    }
}

fn arm64_back(d: &mut [u8], rva: u32) {
    for (i, c) in d.chunks_exact_mut(4).enumerate() {
        let w = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        c.copy_from_slice(&arm64_word(arm64_fields_back(w), rva.wrapping_add(i as u32 * 4), true).to_le_bytes());
    }
}

fn swap(d: &mut [u8]) {
    for c in d.chunks_exact_mut(2) {
        c.swap(0, 1);
    }
}

fn thumb_calls(d: &mut [u8], rva: u32, back: bool) {
    let mut i = 0;
    while i + 4 <= d.len() {
        let (a, b) = (u16_at(d, i) as u32, u16_at(d, i + 2) as u32);
        if a & 0xF800 == 0xF000 && b & 0xD000 == 0xD000 {
            let v = (a & 0x7FF) << 11 | (b & 0x7FF);
            let pc = rva.wrapping_add(i as u32 + 4) >> 1;
            let v = if back { v.wrapping_sub(pc) } else { v.wrapping_add(pc) };
            let (a, b) = (0xF000 | (v >> 11 & 0x7FF) as u16, (b & 0xF800) as u16 | (v & 0x7FF) as u16);
            d[i..i + 2].copy_from_slice(&a.to_le_bytes());
            d[i + 2..i + 4].copy_from_slice(&b.to_le_bytes());
            i += 4;
        } else if a & 0xE000 == 0xE000 && a & 0x1800 != 0 {
            i += 4; // another instruction of 32 bits
        } else {
            i += 2;
        }
    }
}

/// Entries of a function's address and its unwind data: an address too, or, with a low bit set, packed.
fn pdata(d: &mut [u8], back: bool) {
    let (mut start, mut info) = (0u32, 0u32);
    for c in d.chunks_exact_mut(8) {
        let get = |i: usize| if back { u32::from_be_bytes(c[i..i + 4].try_into().unwrap()) } else { u32_at(c, i) };
        let (a, b) = (get(0), get(4));
        let (x, y) = if back { (a.wrapping_add(start), if b & 3 == 0 { b.wrapping_add(info) } else { b }) } else { (a.wrapping_sub(start), if b & 3 == 0 { b.wrapping_sub(info) } else { b }) };
        (start, info) = if back { (x, if b & 3 == 0 { y } else { info }) } else { (a, if b & 3 == 0 { b } else { info }) };
        let put = |v: u32| if back { v.to_le_bytes() } else { v.to_be_bytes() };
        c[..4].copy_from_slice(&put(x));
        c[4..].copy_from_slice(&put(y));
    }
}

fn reloc(d: &mut [u8], back: bool) {
    let (mut at, mut page) = (0, 0u32);
    while at + 8 <= d.len() {
        let (x, size) = (u32_at(d, at), u32_at(d, at + 4) as usize);
        if size < 8 || size & 1 != 0 || size > d.len() - at {
            break;
        }
        let y = if back { x.wrapping_add(page) } else { x.wrapping_sub(page) };
        page = if back { y } else { x };
        d[at..at + 4].copy_from_slice(&y.to_le_bytes());
        let mut last = 0u16;
        for c in d[at + 8..at + size].chunks_exact_mut(2) {
            if back {
                let e = u16::from_be_bytes([c[0], c[1]]);
                let v = (e & 0xF000) | (e.wrapping_add(last) & 0xFFF);
                last = v & 0xFFF;
                c.copy_from_slice(&v.to_le_bytes());
            } else {
                let e = u16::from_le_bytes([c[0], c[1]]);
                let v = (e & 0xF000) | (e.wrapping_sub(last) & 0xFFF);
                last = e & 0xFFF;
                c.copy_from_slice(&v.to_be_bytes());
            }
        }
        at += size;
    }
}
