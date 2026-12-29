//! The strong codec: context mixing with models for the kinds of data Windows' files consist of.
//!
//! Every bit is predicted by twelve contexts chosen by the kind of data (`Kind`), two match models and a
//! direct order-0 model; three small networks mix the predictions, and an arithmetic coder writes the bit.
//! Long repeats, which are frequent between the DLLs of two processors or two versions, are copied with a
//! single flag, so they cost no time.
//!
//! The decoder has to compute exactly the encoder's numbers. The arithmetic is therefore only integer
//! operations and IEEE `+ - * /`, conversions and fused multiply-add on `f32`, each of which has one correct
//! result on every machine. Tables are made from the same operations, never from `libm`.

use crate::pe::{Kind, Seg};
use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};

const N: usize = 8; // hashed contexts
const INPUTS: usize = N + 8;
const KINDS: usize = 8;

// ---- arithmetic coder -----------------------------------------------------------------------

/// Codes one bit whose probability of being 1 is `p` / 65536. The encoder is given the bit, the decoder finds it.
pub trait Coder {
    const DECODES: bool;
    fn bit(&mut self, p: u32, y: u32) -> u32;
}

pub struct Encoder {
    low: u32,
    high: u32,
    pub out: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Encoder { low: 0, high: !0, out: Vec::new() }
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.out.extend_from_slice(&self.high.to_be_bytes());
        self.out
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Coder for Encoder {
    const DECODES: bool = false;
    #[inline(always)]
    fn bit(&mut self, p: u32, y: u32) -> u32 {
        let mid = self.low + (((self.high - self.low) as u64 * p as u64) >> 16) as u32;
        if y != 0 {
            self.high = mid;
        } else {
            self.low = mid + 1;
        }
        while (self.low ^ self.high) >> 24 == 0 {
            self.out.push((self.high >> 24) as u8);
            self.low <<= 8;
            self.high = self.high << 8 | 255;
        }
        y
    }
}

pub struct Decoder<'a> {
    low: u32,
    high: u32,
    x: u32,
    data: &'a [u8],
    at: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        let mut d = Decoder { low: 0, high: !0, x: 0, data, at: 0 };
        for _ in 0..4 {
            d.x = d.x << 8 | d.next();
        }
        d
    }

    #[inline(always)]
    fn next(&mut self) -> u32 {
        let b = self.data.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        b as u32
    }
}

impl Coder for Decoder<'_> {
    const DECODES: bool = true;
    #[inline(always)]
    fn bit(&mut self, p: u32, _: u32) -> u32 {
        let mid = self.low + (((self.high - self.low) as u64 * p as u64) >> 16) as u32;
        let y = (self.x <= mid) as u32;
        if y != 0 {
            self.high = mid;
        } else {
            self.low = mid + 1;
        }
        while (self.low ^ self.high) >> 24 == 0 {
            self.low <<= 8;
            self.high = self.high << 8 | 255;
            self.x = self.x << 8 | self.next();
        }
        y
    }
}

// ---- tables ---------------------------------------------------------------------------------

/// Bit histories: a state is a pair of bounded counts of zeros and ones, and for short ones the last bit.
struct Tables {
    next: [[u8; 256]; 2],
    /// Initial probability of a state, 22 bits, above a count of 10 bits.
    init: [u32; 256],
    /// How much a state knows; the least is replaced first.
    weight: [u8; 256],
    /// The state after n times the same bit.
    same: [[u8; 64]; 2],
    stretch: [f32; 4096],
    squash: [u16; 4096], // of (i - 2047.5) / 2048 * 12
}

fn exp(x: f64) -> f64 {
    let y = x / 1024.0;
    let (mut term, mut sum) = (1.0f64, 1.0f64);
    for i in 1..12 {
        term = term * y / i as f64;
        sum += term;
    }
    for _ in 0..10 {
        sum *= sum;
    }
    sum
}

fn logistic(x: f64) -> f64 {
    1.0 / (1.0 + exp(-x))
}

fn states_of(a: i32, b: i32) -> i32 {
    const BOUND: [i32; 6] = [20, 48, 15, 8, 6, 5];
    let (a, b) = (a.max(b), a.min(b));
    if b < 0 || b >= 6 || a > BOUND[b as usize] {
        return 0;
    }
    1 + (b > 0 && a + b <= 17) as i32
}

fn advance(n0: i32, n1: i32, y: bool) -> (i32, i32) {
    if n0 < n1 {
        let (b, a) = advance(n1, n0, !y);
        return (a, b);
    }
    let fade = |n: i32| [1, 2, 3, 4, 5, 7, 8].iter().filter(|&&l| n >= l).count() as i32;
    let (mut n0, mut n1) = if y { (fade(n0), n1 + 1) } else { (n0 + 1, fade(n1)) };
    while states_of(n0, n1) == 0 {
        if n1 < 2 {
            n0 -= 1;
        } else {
            n0 = (n0 * (n1 - 1) + n1 / 2) / n1;
            n1 -= 1;
        }
    }
    (n0, n1)
}

impl Tables {
    fn new() -> Box<Tables> {
        let mut number = vec![[[0usize; 2]; 50]; 50];
        let mut count = 0;
        for sum in 0..50i32 {
            for n1 in 0..=sum {
                let n0 = sum - n1;
                let n = states_of(n0, n1) as usize;
                if n > 0 {
                    number[n0 as usize][n1 as usize] = [count, count + n - 1];
                    count += n;
                }
            }
        }
        assert!(count <= 256);
        let mut t = Box::new(Tables { next: [[0; 256]; 2], init: [1 << 31; 256], weight: [0; 256], same: [[0; 64]; 2], stretch: [0.0; 4096], squash: [0; 4096] });
        for n0 in 0..50i32 {
            for n1 in 0..50i32 {
                for last in 0..states_of(n0, n1) as usize {
                    let s = number[n0 as usize][n1 as usize][last];
                    for y in 0..2 {
                        let (a, b) = advance(n0, n1, y == 1);
                        t.next[y][s] = number[a as usize][b as usize][y] as u8;
                    }
                    let p = (n1 * 2 + 1) as f64 / ((n0 + n1) * 2 + 2) as f64;
                    t.init[s] = ((p * 4194303.0) as u32) << 10;
                    t.weight[s] = (n0 + n1) as u8;
                }
            }
        }
        for y in 0..2 {
            for n in 1..64 {
                t.same[y][n] = t.next[y][t.same[y][n - 1] as usize];
            }
        }
        for i in 0..4096 {
            t.squash[i] = (logistic((i as f64 - 2047.5) / 2048.0 * 12.0) * 65536.0).clamp(1.0, 65535.0) as u16;
            let p = (i as f64 + 0.5) / 4096.0;
            let (mut low, mut high) = (-12.0f64, 12.0f64);
            for _ in 0..40 {
                let m = (low + high) / 2.0;
                if logistic(m) < p {
                    low = m;
                } else {
                    high = m;
                }
            }
            t.stretch[i] = low as f32;
        }
        t
    }

    #[inline(always)]
    fn squash(&self, x: f32) -> u32 {
        let i = ((x * (2048.0 / 12.0)) as i32 + 2048).clamp(0, 4095);
        unsafe { *self.squash.get_unchecked(i as usize) as u32 }
    }
}

// ---- vectors --------------------------------------------------------------------------------

/// Four floats or integers. On ARM64 these are single NEON instructions; elsewhere the same numbers, slower.
#[cfg(target_arch = "aarch64")]
mod v {
    use std::arch::aarch64::*;
    pub type F = float32x4_t;
    pub type U = uint32x4_t;
    pub type B = uint8x16_t;
    #[inline(always)]
    pub unsafe fn heads(line: *const u8) -> U {
        vld4q_u32(line as *const u32).0
    }
    /// Which head has this check byte and anything else, 4 or more for none.
    #[inline(always)]
    pub unsafe fn hit(heads: U, check: u8) -> usize {
        let same = vceqq_u32(vandq_u32(heads, vdupq_n_u32(255)), vdupq_n_u32(check as u32));
        let both = vandq_u32(same, vcgtq_u32(heads, vdupq_n_u32(255)));
        let m = vget_lane_u64::<0>(vreinterpret_u64_u16(vmovn_u32(both)));
        m.trailing_zeros() as usize / 16
    }
    #[inline(always)]
    pub unsafe fn pick(a: u8, b: u8, which: &[u8; 16]) -> B {
        vqtbl1q_u8(vsetq_lane_u8::<1>(b, vsetq_lane_u8::<0>(a, vdupq_n_u8(0))), vld1q_u8(which.as_ptr()))
    }
    #[inline(always)]
    pub unsafe fn none() -> B {
        vdupq_n_u8(0)
    }
    #[inline(always)]
    pub unsafe fn load(p: *const f32) -> F {
        vld1q_f32(p)
    }
    #[inline(always)]
    pub unsafe fn store(p: *mut f32, x: F) {
        vst1q_f32(p, x)
    }
    #[inline(always)]
    pub unsafe fn splat(x: f32) -> F {
        vdupq_n_f32(x)
    }
    /// a + b * c
    #[inline(always)]
    pub unsafe fn fma(a: F, b: F, c: F) -> F {
        vfmaq_f32(a, b, c)
    }
    /// The sums of the lanes, within +-11.9.
    #[inline(always)]
    pub unsafe fn sums(a: F, b: F, c: F) -> F {
        let s = vpaddq_f32(vpaddq_f32(a, b), vpaddq_f32(c, vdupq_n_f32(0.0)));
        vminnmq_f32(vmaxnmq_f32(s, vdupq_n_f32(-11.9)), vdupq_n_f32(11.9))
    }
    /// Where in the table of 4096 for -12 to 12 these are.
    #[inline(always)]
    pub unsafe fn places(x: F) -> [u32; 4] {
        std::mem::transmute(vcvtq_u32_f32(vfmaq_f32(vdupq_n_f32(2048.0), x, vdupq_n_f32(2048.0 / 12.0))))
    }
    #[inline(always)]
    pub unsafe fn add(a: F, b: F) -> F {
        vaddq_f32(a, b)
    }
    #[inline(always)]
    pub unsafe fn mul(a: F, b: F) -> F {
        vmulq_f32(a, b)
    }
    #[inline(always)]
    pub unsafe fn first(a: F) -> f32 {
        vgetq_lane_f32::<0>(a)
    }
    #[inline(always)]
    pub unsafe fn gather(p: &[*mut u32], i: usize) -> U {
        let x = vld1q_dup_u32(p[i]);
        let x = vld1q_lane_u32::<1>(p[i + 1], x);
        let x = vld1q_lane_u32::<2>(p[i + 2], x);
        vld1q_lane_u32::<3>(p[i + 3], x)
    }
    #[inline(always)]
    pub unsafe fn scatter(p: &[*mut u32], i: usize, x: U) {
        vst1q_lane_u32::<0>(p[i], x);
        vst1q_lane_u32::<1>(p[i + 1], x);
        vst1q_lane_u32::<2>(p[i + 2], x);
        vst1q_lane_u32::<3>(p[i + 3], x);
    }
    /// ln(p / (1 - p)) of the probabilities in the upper 22 bits.
    #[inline(always)]
    pub unsafe fn stretch(x: U) -> F {
        let p = vcvtq_f32_u32(vorrq_u32(vshrq_n_u32::<10>(x), vdupq_n_u32(1)));
        let r = vdivq_f32(p, vsubq_f32(vdupq_n_f32(4194304.0), p));
        let b = vreinterpretq_u32_f32(r);
        let e = vcvtq_f32_s32(vsubq_s32(vreinterpretq_s32_u32(vshrq_n_u32::<23>(b)), vdupq_n_s32(127)));
        let m = vreinterpretq_f32_u32(vorrq_u32(vandq_u32(b, vdupq_n_u32(0x7FFFFF)), vdupq_n_u32(0x3F800000)));
        let l = vfmaq_f32(vdupq_n_f32(0.44717955), m, vdupq_n_f32(-0.056570851));
        let l = vfmaq_f32(vdupq_n_f32(-1.4699568), l, m);
        let l = vfmaq_f32(vdupq_n_f32(2.8212026), l, m);
        let l = vfmaq_f32(vdupq_n_f32(-1.7417939), l, m);
        vfmaq_f32(l, e, vdupq_n_f32(0.6931472))
    }
    /// Moves the probabilities towards the bit, by 1/(n + 1.6) with n the count in the lower 10 bits.
    #[inline(always)]
    pub unsafe fn learn(x: U, y: u32, limit: u32) -> U {
        let n = vandq_u32(x, vdupq_n_u32(1023));
        let p = vcvtq_f32_u32(vshrq_n_u32::<10>(x));
        let d = vsubq_f32(vdupq_n_f32(if y != 0 { 4194303.0 } else { 0.0 }), p);
        let q = vaddq_f32(p, vdivq_f32(d, vaddq_f32(vcvtq_f32_u32(n), vdupq_n_f32(1.6))));
        let n = vminq_u32(vaddq_u32(n, vdupq_n_u32(1)), vdupq_n_u32(limit));
        vorrq_u32(vshlq_n_u32::<10>(vcvtq_u32_f32(q)), n)
    }
}

#[cfg(not(target_arch = "aarch64"))]
mod v {
    pub type F = [f32; 4];
    pub type U = [u32; 4];
    pub type B = [u8; 16];
    pub unsafe fn heads(line: *const u8) -> U {
        let p = line as *const u32;
        [*p, *p.add(4), *p.add(8), *p.add(12)]
    }
    pub unsafe fn hit(heads: U, check: u8) -> usize {
        heads.iter().position(|&h| h as u8 == check && h > 255).unwrap_or(4)
    }
    pub unsafe fn pick(a: u8, b: u8, which: &[u8; 16]) -> B {
        which.map(|w| [a, b].get(w as usize).copied().unwrap_or(0))
    }
    pub unsafe fn none() -> B {
        [0; 16]
    }
    fn each<T: Copy, R: Copy + Default>(f: impl Fn(usize) -> R, _: T) -> [R; 4] {
        [f(0), f(1), f(2), f(3)]
    }
    pub unsafe fn load(p: *const f32) -> F {
        *(p as *const F)
    }
    pub unsafe fn store(p: *mut f32, x: F) {
        *(p as *mut F) = x
    }
    pub unsafe fn splat(x: f32) -> F {
        [x; 4]
    }
    pub unsafe fn fma(a: F, b: F, c: F) -> F {
        each(|i| b[i].mul_add(c[i], a[i]), ())
    }
    pub unsafe fn sums(a: F, b: F, c: F) -> F {
        [a, b, c, [0.0; 4]].map(|v| ((v[0] + v[1]) + (v[2] + v[3])).max(-11.9).min(11.9))
    }
    pub unsafe fn places(x: F) -> [u32; 4] {
        x.map(|v| v.mul_add(2048.0 / 12.0, 2048.0) as u32)
    }
    pub unsafe fn add(a: F, b: F) -> F {
        each(|i| a[i] + b[i], ())
    }
    pub unsafe fn mul(a: F, b: F) -> F {
        each(|i| a[i] * b[i], ())
    }
    pub unsafe fn first(a: F) -> f32 {
        a[0]
    }
    pub unsafe fn gather(p: &[*mut u32], i: usize) -> U {
        each(|k| *p[i + k], ())
    }
    pub unsafe fn scatter(p: &[*mut u32], i: usize, x: U) {
        for k in 0..4 {
            *p[i + k] = x[k];
        }
    }
    pub unsafe fn stretch(x: U) -> F {
        let p = each(|i| (x[i] >> 10 | 1) as f32, ());
        each(
            |i| {
                let b = (p[i] / (4194304.0 - p[i])).to_bits();
                let e = ((b >> 23) as i32 - 127) as f32;
                let m = f32::from_bits(b & 0x7FFFFF | 0x3F800000);
                let l = m.mul_add(-0.056570851, 0.44717955f32);
                let l = l.mul_add(m, -1.4699568);
                let l = l.mul_add(m, 2.8212026);
                let l = l.mul_add(m, -1.7417939);
                e.mul_add(0.6931472, l)
            },
            (),
        )
    }
    pub unsafe fn learn(x: U, y: u32, limit: u32) -> U {
        each(
            |i| {
                let (n, p) = (x[i] & 1023, (x[i] >> 10) as f32);
                let q = p + (if y != 0 { 4194303.0 } else { 0.0 } - p) / (n as f32 + 1.6);
                (q as u32) << 10 | (n + 1).min(limit)
            },
            (),
        )
    }
}

// ---- the model ------------------------------------------------------------------------------

/// Zeroed memory that the system only provides when it is touched.
struct Memory<T> {
    p: *mut T,
    layout: Layout,
}

impl<T> Memory<T> {
    fn new(n: usize) -> Self {
        let layout = Layout::array::<T>(n).unwrap().align_to(64).unwrap();
        let p = unsafe { alloc_zeroed(layout) } as *mut T;
        if p.is_null() {
            handle_alloc_error(layout);
        }
        Memory { p, layout }
    }
}

impl<T> Drop for Memory<T> {
    fn drop(&mut self) {
        unsafe { dealloc(self.p as *mut u8, self.layout) }
    }
}

/// For each nibble, which nodes lie on its way: 0 where a zero follows, 1 where a one does, else 16.
const NODES: [[u8; 16]; 16] = {
    let mut t = [[16u8; 16]; 16];
    let mut n = 0;
    while n < 16 {
        let mut b = 0;
        while b < 4 {
            t[n][(16 | n) >> (4 - b)] = (n >> (3 - b) & 1) as u8;
            b += 1;
        }
        n += 1;
    }
    t
};

const LONG: u32 = 20; // log2 of the entries of the long match model's table
const SHORT: u32 = 18;
const CURVE: usize = 33; // points of a correction curve, 0.75 apart

struct Model {
    t: Box<Tables>,
    // Slots of 16 bytes, four in a line. What followed a context is there in one of two ways:
    //   check, 0, n, byte: always the same byte, n times
    //   check, 15 bit histories: the nodes of a nibble. The low nibbles have slots of their own.
    table: Memory<u8>,
    lines: usize,
    slot: [*mut u8; N],
    node: usize,
    /// The slot of a context that has had one byte only, else null, and the histories that amount to that.
    one: [*mut u8; N],
    histories: [[v::B; 2]; N],
    checks: [u8; N],
    maps: Memory<u32>, // [kind][position & 3][context][state]
    map: *mut u32,
    at: [*mut u32; N],
    x: [v::F; INPUTS / 4],
    probabilities: [v::U; N / 4],
    w: [Memory<f32>; 3],
    set: [*mut f32; 3],
    err: [u32; 3],
    last: Memory<f32>,
    last_set: *mut f32,
    last_x: v::F,
    p: u32,
    curve: Memory<u16>,
    curve_at: *mut u16,
    order0: Memory<u16>,
    order0_at: *mut u16,

    hash: [u32; N],
    c0: usize,
    bit: usize,
    kind: Kind,
    off: usize,
    word: u32,
    words: [u32; 4], // the last instructions
    def: [u32; 32], // what wrote a register last
    used: [u32; 32], // the last constant used with a base register

    buf: *mut u8,
    pos: usize,
    long: Memory<u32>,
    ptr: usize,
    len: u32,
    misses: u32,
    expected: u32,
    short: Memory<u32>,
    ptr2: usize,
    len2: u32,
    expected2: u32,
    match_p: [u32; 128],
    match_at: [usize; 2],
    copy_p: [u32; 8],
}

#[inline(always)]
fn mix(a: u32, b: u32) -> u32 {
    let h = (a.wrapping_mul(0x2F0B4C47) ^ b.wrapping_mul(0x9E3779B1)).wrapping_add(0x3D4D51CB);
    (h ^ h >> 15).wrapping_mul(0x85EBCA6B)
}

const RATES: [u32; 1024] = {
    let mut t = [0; 1024];
    let mut n = 0;
    while n < 1024 {
        t[n] = 65536 / (n as u32 + 2);
        n += 1;
    }
    t
};

#[inline(always)]
fn learn1(e: &mut u32, y: u32, limit: u32) {
    let (n, p) = (*e & 1023, *e >> 10);
    let goal = if y != 0 { 4194303i64 } else { 0 };
    let p = (p as i64 + ((goal - p as i64) * RATES[n as usize & 1023] as i64 >> 16)) as u32;
    *e = p << 10 | (n + 1).min(limit);
}

pub fn memory(table_bits: u32) -> usize {
    (1 << table_bits) + (4 << LONG) + (4 << SHORT) + (8 << 20)
}

impl Model {
    fn new(table_bits: u32, buf: *mut u8) -> Box<Model> {
        let t = Tables::new();
        unsafe {
            let zero = v::splat(0.0);
            let maps = Memory::<u32>::new(KINDS * 4 * N * 256);
            for i in 0..KINDS * 4 * N * 256 {
                *maps.p.add(i) = t.init[i & 255];
            }
            let sizes = [KINDS * 4 * 256, KINDS * 4 * 256, KINDS * 4 * 256];
            let w = sizes.map(|n| {
                let m = Memory::<f32>::new(n * INPUTS);
                for i in 0..n * INPUTS {
                    *m.p.add(i) = 0.15;
                }
                m
            });
            let last = Memory::<f32>::new(KINDS * 256 * 4);
            for i in 0..KINDS * 256 * 4 {
                *last.p.add(i) = 0.333;
            }
            let curve = Memory::<u16>::new((1 << 16) * CURVE);
            for i in 0..(1 << 16) * CURVE {
                *curve.p.add(i) = t.squash((i % CURVE) as f32 * 0.75 - 12.0) as u16;
            }
            let order0 = Memory::<u16>::new(KINDS * 4 * 256);
            for i in 0..KINDS * 4 * 256 {
                *order0.p.add(i) = 32768;
            }
            let table = Memory::<u8>::new(1 << table_bits);
            let mut m = Box::new(Model {
                lines: (1 << (table_bits - 6)) - 1,
                slot: [table.p; N],
                node: 1,
                one: [std::ptr::null_mut(); N],
                histories: [[v::none(); 2]; N],
                checks: [0; N],
                map: maps.p,
                at: [maps.p; N],
                x: [zero; INPUTS / 4],
                probabilities: [v::gather(&[maps.p; 4], 0); N / 4],
                set: [w[0].p; 3],
                err: [0; 3],
                last_set: last.p,
                last_x: zero,
                p: 32768,
                curve_at: curve.p,
                order0_at: order0.p,
                hash: [0; N],
                c0: 1,
                bit: 0,
                kind: Kind::Other,
                off: 0,
                word: 0,
                words: [0; 4],
                def: [0; 32],
                used: [0; 32],
                buf,
                pos: 0,
                long: Memory::new(1 << LONG),
                ptr: 0,
                len: 0,
                misses: 0,
                expected: 0,
                short: Memory::new(1 << SHORT),
                ptr2: 0,
                len2: 0,
                expected2: 0,
                match_p: [3 << 30; 128],
                match_at: [usize::MAX; 2],
                copy_p: [3 << 30; 8],
                t,
                table,
                maps,
                w,
                last,
                curve,
                order0,
            });
            m.begin(Kind::Other);
            m
        }
    }

    fn begin(&mut self, kind: Kind) {
        self.kind = kind;
        self.off = 0;
        self.words = [0; 4];
        self.def = [0; 32];
        self.used = [0; 32];
    }

    #[inline(always)]
    fn track(&mut self, w: u32) {
        let (d, n) = ((w & 31) as usize, (w >> 5 & 31) as usize);
        let op = w >> 25 & 15;
        if op & 5 == 4 {
            self.used[n] = w >> 10 & 0xFFF | (w >> 30) << 12;
            if w >> 22 & 1 == 1 {
                self.def[d] = w;
            }
        } else if op & 0xE != 10 {
            self.def[d] = w;
        }
    }

    #[inline(always)]
    fn back(&self, i: usize) -> u32 {
        if self.pos >= i {
            unsafe { *self.buf.add(self.pos - i) as u32 }
        } else {
            0
        }
    }

    /// At a byte's start: the contexts of the byte.
    #[inline(always)]
    fn contexts(&mut self) {
        let (c4, c8) = if self.pos >= 8 {
            unsafe {
                let p = self.buf.add(self.pos - 8) as *const [u8; 4];
                (u32::from_be_bytes(*p.add(1)), u32::from_be_bytes(*p))
            }
        } else {
            (self.back(4) << 24 | self.back(3) << 16 | self.back(2) << 8 | self.back(1), 0)
        };
        let kind = self.kind as u32;
        let off = self.off;
        let c: [(u32, u32); N] = match self.kind {
            Kind::Arm64 => {
                // Instructions are stored with the opcode's byte first (pe.rs).
                let p = (off & 3) as u32;
                let cur = (c4 & ((1u32 << (p * 8)) - 1)) | p << 24;
                let w = &self.words;
                let op = |x: u32| x & 0xFFE00000;
                let ops = op(w[0]) ^ op(w[1]).rotate_left(11);
                let n = if p >= 2 { (c4 >> (p * 8 - 15) & 31) as usize } else { (w[0] & 31) as usize };
                let ops2 = op(w[2]) ^ op(w[3]).rotate_left(11);
                [
                    (cur, 0),
                    (cur, w[0] & 0xFF000000),
                    (cur, w[0]),
                    (cur, self.used[n] | (n as u32) << 16),
                    (cur, (w[0] & 0x3FF) << 5 | (w[1] & 31)),
                    (cur, mix(ops, ops2)),
                    (cur, self.def[n] ^ 0x5A000000),
                    (p << 8 | (c4 & 0xFF), (w[0] & 31) | (w[1] & 31) << 5 | (w[2] & 31) << 10 | (w[3] & 31) << 15),
                ]
            }
            Kind::Thumb => {
                let odd = off & 1 == 1;
                let cur = if odd { c4 & 0xFF | 0x100 } else { 0 };
                let (c, d) = if odd { (c4 >> 8 | c8 << 24, c8 >> 8 | self.back(9) << 24) } else { (c4, c8) };
                let (h1, h2, h3, h4) = (c & 0xFFFF, c >> 16, d & 0xFFFF, d >> 16);
                [
                    (cur, 0),
                    (cur, h1),
                    (cur, h1 >> 8),
                    (cur, c),
                    (cur, h2),
                    (cur, (h1 & 0xFF00) | h2 >> 8),
                    (cur, (h1 >> 8) | (h2 & 0xFF00) | (h3 & 0xFF00) << 8),
                    (cur, (h1 >> 11) | (h2 >> 11) << 5 | (h3 >> 11) << 10 | (h4 >> 11) << 15),
                ]
            }
            _ => {
                let row = match self.kind {
                    Kind::Pdata | Kind::Data64 => 8,
                    Kind::Reloc => 2,
                    _ => 4usize,
                };
                let p = (off & (row - 1)) as u32;
                let above = self.back(row) | self.back(2 * row) << 8;
                [
                    (c4 & 0xFF, 1),
                    (c4 & 0xFFFF, 2),
                    (c4 & 0xFFFFFF, 3),
                    (c4, c8 & 0xFFFF),
                    (p | above << 8, 5),
                    (self.word, 7),
                    (c4 & 0xFF00FF00, 8),
                    (p | (c4 & 0xFFFF) << 8, above & 0xFF),
                ]
            }
        };
        for (i, (a, b)) in c.into_iter().enumerate() {
            self.hash[i] = mix(a, mix(b, i as u32 * 8 + kind + 1));
        }
        unsafe {
            self.map = self.maps.p.add((self.kind as usize * 4 + (off & 3)) * N * 256);
        }
        self.high();
    }

    #[inline(always)]
    fn line(&self, i: usize, nibble: u32) -> (*mut u8, u8) {
        let h = mix(self.hash[i].wrapping_add(nibble.wrapping_mul(0x1F35)), nibble + 1);
        let p = unsafe { self.table.p.add(((h >> 8) as usize & self.lines) << 6) };
        #[cfg(target_arch = "aarch64")]
        unsafe {
            std::arch::asm!("prfm pldl1keep, [{0}]", in(reg) p, options(nostack, preserves_flags, readonly));
        }
        (p, h as u8)
    }

    /// The slot with this check byte, or the one that is missed least, and whether it was found.
    #[inline(always)]
    unsafe fn find(&self, line: *mut u8, check: u8) -> (*mut u8, bool) {
        let heads = v::heads(line);
        let hit = v::hit(heads, check);
        if hit < 4 {
            return (line.add(hit * 16), true);
        }
        // 65536 * 0..3 breaks ties in favour of the first.
        let cost = |w: usize| {
            let h = *(line.add(w * 16) as *const u32);
            let state = (h >> 8 & 255) as usize;
            let k = if state == 0 { h >> 16 & 255 } else { *self.t.weight.get_unchecked(state) as u32 };
            k << 2 | w as u32
        };
        let least = cost(0).min(cost(1)).min(cost(2).min(cost(3)));
        (line.add((least as usize & 3) * 16), false)
    }

    /// Histories of a nibble that was always the same.
    #[inline(always)]
    fn same(&self, n: u8, nibble: usize) -> v::B {
        let n = n as usize & 63;
        unsafe { v::pick(self.t.same[0][n], self.t.same[1][n], &NODES[nibble & 15]) }
    }

    /// At a byte's start: finds what is known of the contexts.
    #[inline(always)]
    fn high(&mut self) {
        let mut at = [(std::ptr::null_mut(), 0u8); N];
        for i in 0..N {
            at[i] = self.line(i, 0);
        }
        for i in 0..N {
            unsafe {
                let (s, found) = self.find(at[i].0, at[i].1);
                self.checks[i] = at[i].1;
                if found && *s.add(1) != 0 {
                    self.slot[i] = s;
                    self.one[i] = std::ptr::null_mut();
                } else {
                    if !found {
                        *(s as *mut u32) = at[i].1 as u32;
                    }
                    self.histories[i][0] = self.same(*s.add(2), (*s.add(3) >> 4) as usize);
                    self.slot[i] = self.histories[i].as_mut_ptr() as *mut u8;
                    self.one[i] = s;
                }
            }
        }
        self.node = 1;
    }

    /// In the middle of a byte.
    #[inline(always)]
    fn low(&mut self) {
        let nibble = self.c0 as u32;
        let mut at = [(std::ptr::null_mut(), 0u8); N];
        for i in 0..N {
            if self.one[i].is_null() {
                at[i] = self.line(i, nibble);
            }
        }
        for i in 0..N {
            unsafe {
                let one = self.one[i];
                if one.is_null() {
                    self.slot[i] = self.nibble(at[i]);
                } else {
                    let (n, byte) = (*one.add(2), *one.add(3) as usize);
                    self.histories[i][1] = if byte >> 4 | 16 == self.c0 { self.same(n, byte & 15) } else { v::none() };
                    self.slot[i] = self.histories[i].as_mut_ptr().add(1) as *mut u8;
                }
            }
        }
        self.node = 1;
    }

    #[inline(always)]
    unsafe fn nibble(&self, at: (*mut u8, u8)) -> *mut u8 {
        let (s, found) = self.find(at.0, at.1);
        if !found {
            *(s as *mut [u8; 16]) = [0; 16];
            *s = at.1;
        }
        s
    }

    /// At a byte's end: contexts that have had one byte get it again, or become ordinary ones.
    #[inline(always)]
    fn note(&mut self, c: u8) {
        for i in 0..N {
            let s = self.one[i];
            if s.is_null() {
                continue;
            }
            unsafe {
                let (n, byte) = (*s.add(2), *s.add(3));
                if n == 0 || byte == c {
                    *(s as *mut [u8; 4]) = [self.checks[i], 0, (n + 1).min(60), c];
                } else {
                    *(s as *mut v::B) = self.histories[i][0];
                    *s = self.checks[i];
                    if byte >> 4 != c >> 4 {
                        let t = self.nibble(self.line(i, (byte >> 4) as u32 | 16));
                        let check = *t;
                        *(t as *mut v::B) = self.same(n, (byte & 15) as usize);
                        *t = check;
                    }
                    let t = self.nibble(self.line(i, (c >> 4) as u32 | 16));
                    let check = *t;
                    *(t as *mut v::B) = self.histories[i][1];
                    *t = check;
                }
            }
        }
    }

    #[inline(always)]
    fn predict(&mut self) -> u32 {
        unsafe {
            let (map, node) = (self.map, self.node);
            for i in 0..N {
                let s = *self.slot[i].add(node) as usize;
                self.at[i] = map.add(i * 256 + s);
            }
            for k in 0..N / 4 {
                let p = v::gather(&self.at, k * 4);
                self.probabilities[k] = p;
                self.x[k] = v::stretch(p);
            }
            let kind = self.kind as usize;
            let t = &*(&*self.t as *const Tables);
            // What followed the last time.
            let mut rest = [0f32; 8];
            let mut sure = 0;
            self.match_at = [usize::MAX; 2];
            if self.len > 0 && (self.expected | 256) >> (8 - self.bit) == self.c0 as u32 {
                let l = self.len;
                let q = if l < 16 { l / 2 } else if l < 32 { 8 + (l - 16) / 4 } else { (7 + l.ilog2()).min(15) } as usize;
                let at = q + 16 * self.misses.min(3) as usize;
                self.match_at[0] = at;
                let s = t.stretch[(self.match_p[at] >> 20) as usize];
                let y = self.expected >> (7 - self.bit) & 1 == 1;
                rest[0] = if y { s } else { -s };
                rest[1] = if y { 1.0 } else { -1.0 };
                sure = 1 + q / 6 + (y as usize) * 3;
            }
            if self.len2 > 0 && (self.expected2 | 256) >> (8 - self.bit) == self.c0 as u32 {
                let at = 64 + self.len2.min(31) as usize;
                self.match_at[1] = at;
                let s = t.stretch[(self.match_p[at] >> 20) as usize];
                rest[2] = if self.expected2 >> (7 - self.bit) & 1 == 1 { s } else { -s };
                sure |= 8 * (sure == 0) as usize;
            }
            let by_position = (kind * 4 + (self.off & 3)) * 256;
            self.order0_at = self.order0.p.add(by_position + self.c0);
            rest[3] = t.stretch[(*self.order0_at >> 4) as usize];
            rest[4] = 0.4;
            self.x[N / 4] = v::load(rest.as_ptr());
            self.x[N / 4 + 1] = v::load(rest.as_ptr().add(4));

            let before = match (self.kind, self.off & 3) {
                (Kind::Arm64, 0) => self.words[0] >> 24,
                (Kind::Arm64, p) => self.back(p),
                _ => self.back(2),
            } as usize;
            let sets = [by_position + self.c0, (kind * 4 + sure % 4) * 256 + self.back(1) as usize, by_position + before];
            let mut sum = [v::splat(0.0); 3];
            for k in 0..3 {
                let w = self.w[k].p.add(sets[k] * INPUTS);
                self.set[k] = w;
                let mut s = [v::splat(0.0); 2];
                for j in 0..INPUTS / 4 {
                    s[j & 1] = v::fma(s[j & 1], self.x[j], v::load(w.add(j * 4)));
                }
                sum[k] = v::add(s[0], s[1]);
            }
            let z = v::sums(sum[0], sum[1], sum[2]);
            let at = v::places(z);
            for k in 0..3 {
                self.err[k] = t.squash[at[k] as usize & 4095] as u32;
            }
            let w = self.last.p.add((kind * 256 + self.c0) * 4);
            self.last_set = w;
            self.last_x = z;
            let s = v::sums(v::mul(z, v::load(w)), v::splat(0.0), v::splat(0.0));
            self.p = t.squash[v::places(s)[0] as usize & 4095] as u32;
            let s = v::first(s);
            // Corrects what the mixer says by how it turned out after the same byte.
            let q = (s + 12.0) * (1.0 / 0.75);
            let i = q as usize;
            let f = ((q - i as f32) * 4096.0) as u32;
            let c = self.curve.p.add((((self.c0 | (self.back(1) as usize) << 8) ^ (kind * 0x2F00)) & 0xFFFF) * CURVE + i);
            let fixed = (*c as u32 * (4096 - f) + *c.add(1) as u32 * f) >> 12;
            self.curve_at = if f > 2048 { c.add(1) } else { c };
            ((self.p + fixed + 1) >> 1).clamp(24, 65536 - 24)
        }
    }

    #[inline(always)]
    fn update(&mut self, y: u32) {
        unsafe {
            for k in 0..N / 4 {
                v::scatter(&self.at, k * 4, v::learn(self.probabilities[k], y, 255));
            }
            let next = self.t.next.get_unchecked(y as usize).as_ptr();
            let node = self.node;
            for i in 0..N {
                let s = self.slot[i].add(node);
                *s = *next.add(*s as usize);
            }
            let target = (y << 16) as f32;
            for k in 0..3 {
                let e = v::splat((target - self.err[k] as f32) * (0.02 / 65536.0));
                let w = self.set[k];
                for j in 0..INPUTS / 4 {
                    v::store(w.add(j * 4), v::fma(v::load(w.add(j * 4)), self.x[j], e));
                }
            }
            let e = (target - self.p as f32) * (0.002 / 65536.0);
            v::store(self.last_set, v::fma(v::load(self.last_set), self.last_x, v::splat(e)));
            let goal = if y != 0 { 65535i32 } else { 0 };
            let c = self.curve_at;
            *c = (*c as i32 + ((goal - *c as i32) >> 6)) as u16;
            let c = self.order0_at;
            *c = (*c as i32 + ((goal - *c as i32) >> 5)) as u16;
        }
        if self.match_at[0] != usize::MAX {
            let hit = (self.expected >> (7 - self.bit) & 1 == y) as u32;
            learn1(&mut self.match_p[self.match_at[0]], hit, 1023);
            if hit == 0 {
                self.misses += 8;
                self.len = 0;
            }
        }
        if self.match_at[1] != usize::MAX {
            let hit = (self.expected2 >> (7 - self.bit) & 1 == y) as u32;
            learn1(&mut self.match_p[self.match_at[1]], hit, 1023);
            if hit == 0 {
                self.len2 = 0;
            }
        }
        self.c0 = self.c0 << 1 | y as usize;
        self.node = self.node << 1 | y as usize;
        self.bit += 1;
        if self.bit == 4 {
            self.low();
        }
    }

    /// How many bytes before `a` and before `b` are the same; the first 7 bytes of a block are not looked at.
    #[inline(always)]
    unsafe fn common(&self, a: usize, b: usize, most: usize) -> usize {
        let mut l = 0;
        while l < most && a >= l + 8 {
            let x = (self.buf.add(a - l - 8) as *const u64).read_unaligned() ^ (self.buf.add(b - l - 8) as *const u64).read_unaligned();
            if x != 0 {
                return l + (x.to_le().leading_zeros() / 8) as usize;
            }
            l += 8;
        }
        l
    }

    #[inline(always)]
    fn long_hash(&self) -> usize {
        let v = unsafe { (self.buf.add(self.pos - 8) as *const u64).read_unaligned() }.to_le();
        (v.wrapping_mul(0x9E3779B97F4A7C15) >> (64 - LONG)) as usize
    }

    /// After a byte, which is in the buffer already.
    #[inline(always)]
    fn byte(&mut self) {
        unsafe {
            let c = *self.buf.add(self.pos);
            self.note(c);
            self.pos += 1;
            self.off += 1;
            self.c0 = 1;
            self.bit = 0;
            self.word = if c.is_ascii_alphanumeric() || c >= 128 {
                mix(self.word, c.to_ascii_lowercase() as u32 + 1)
            } else if c == 0 {
                self.word
            } else {
                0
            };
            if self.kind == Kind::Arm64 && self.off & 3 == 0 {
                self.words = [crate::pe::arm64_fields_back(u32::from_be_bytes(*(self.buf.add(self.pos - 4) as *const [u8; 4]))), self.words[0], self.words[1], self.words[2]];
                self.track(self.words[0]);
            }
            // The long match keeps its place over a few bytes that differ, such as an address.
            if self.ptr > 0 {
                let hit = *self.buf.add(self.ptr) == c;
                self.ptr += 1;
                if hit {
                    self.len += 1;
                    if self.len > 16 {
                        self.misses = 0;
                    }
                } else {
                    self.len = 0;
                    self.misses += 1;
                    if self.misses > 8 {
                        self.ptr = 0;
                    }
                }
            }
            if self.pos >= 8 {
                let e = self.long.p.add(self.long_hash());
                if self.len < 16 {
                    let q = *e as usize;
                    if q > 0 && q != self.ptr {
                        let l = self.common(q, self.pos, 64);
                        if l >= 8 && l as u32 > self.len {
                            self.ptr = q;
                            self.len = l as u32;
                            self.misses = 0;
                        }
                    }
                }
                *e = self.pos as u32;
            }
            if self.ptr2 > 0 {
                if *self.buf.add(self.ptr2) == c {
                    self.ptr2 += 1;
                    self.len2 += 1;
                } else {
                    self.ptr2 = 0;
                    self.len2 = 0;
                }
            }
            if self.pos >= 4 {
                let v = (self.buf.add(self.pos - 4) as *const u32).read_unaligned().to_le();
                let e = self.short.p.add((v.wrapping_mul(0x9E3779B1) >> (32 - SHORT)) as usize);
                if self.ptr2 == 0 {
                    let q = *e as usize;
                    if q > 0 {
                        let l = self.common(q, self.pos, 32);
                        if l >= 4 {
                            self.ptr2 = q;
                            self.len2 = l as u32;
                        }
                    }
                }
                *e = self.pos as u32;
            }
            if self.ptr > 0 {
                self.expected = *self.buf.add(self.ptr) as u32;
            }
            if self.ptr2 > 0 {
                self.expected2 = *self.buf.add(self.ptr2) as u32;
            }
        }
    }

    /// `n` bytes were copied from where the long match points.
    unsafe fn copied(&mut self, n: usize) {
        self.pos += n;
        self.off += n;
        self.ptr += n;
        self.len += n as u32;
        *self.long.p.add(self.long_hash()) = self.pos as u32;
        self.ptr2 = 0;
        self.len2 = 0;
        self.expected = *self.buf.add(self.ptr) as u32;
        if self.kind == Kind::Arm64 {
            for i in 0..4 {
                self.words[i] = crate::pe::arm64_fields_back(u32::from_be_bytes(*(self.buf.add(self.pos - 4 - i * 4) as *const [u8; 4])));
            }
        }
    }
}

/// Codes `buf[from..to]` as data of one kind: the encoder reads it, the decoder fills it in.
fn code<C: Coder>(m: &mut Model, c: &mut C, seg: Seg) {
    m.begin(seg.kind);
    let end = m.pos + seg.len;
    let mut careful = 0; // bytes to code one by one after a copy was refused
    while m.pos < end {
        if m.len >= 24 && careful == 0 && m.ptr > 0 {
            let n = if m.len >= 512 { 64 } else if m.len >= 128 { 32 } else if m.len >= 32 { 16 } else { 8 };
            if n <= end - m.pos && m.ptr + n <= m.pos && (seg.kind != Kind::Arm64 || m.off & 3 == 0) {
                unsafe {
                    let (to, from) = (m.buf.add(m.pos), m.buf.add(m.ptr));
                    let same = !C::DECODES && std::slice::from_raw_parts(to, n) == std::slice::from_raw_parts(from, n);
                    let q = if m.len < 32 { 7 } else { (m.len.ilog2() - 5).min(6) as usize };
                    let y = c.bit((m.copy_p[q] >> 16).clamp(64, 65536 - 64), same as u32);
                    learn1(&mut m.copy_p[q], y, 255);
                    if y != 0 {
                        if C::DECODES {
                            std::ptr::copy_nonoverlapping(from, to, n);
                        }
                        m.copied(n);
                        continue;
                    }
                }
                careful = n;
            }
        }
        careful = careful.saturating_sub(1);
        m.contexts();
        let b = if C::DECODES { 0 } else { unsafe { *m.buf.add(m.pos) as u32 } };
        for i in 0..8 {
            let p = m.predict();
            let y = c.bit(p, b >> (7 - i) & 1);
            m.update(y);
        }
        if C::DECODES {
            unsafe { *m.buf.add(m.pos) = m.c0 as u8 };
        }
        m.byte();
    }
}

/// What kind of data comes next. The packer and the unpacker ask the same question with the same bytes
/// before `pos`, so what the answer depends on need not be stored. No segment: the block is complete.
pub trait Plan {
    fn next(&mut self, before: &[u8]) -> Option<Seg>;
}

impl<F: FnMut(&[u8]) -> Option<Seg>> Plan for F {
    fn next(&mut self, before: &[u8]) -> Option<Seg> {
        self(before)
    }
}

/// Compresses a block. `each` hears the compressed size after every segment.
pub fn compress(data: &[u8], table_bits: u32, mut plan: impl Plan, mut each: impl FnMut(Seg, usize)) -> Vec<u8> {
    // The encoder only reads through this pointer.
    let mut m = Model::new(table_bits, data.as_ptr() as *mut u8);
    let mut c = Encoder::new();
    while let Some(s) = plan.next(&data[..m.pos]) {
        assert!(s.len > 0 && s.len <= data.len() - m.pos, "segment beyond the block");
        code(&mut m, &mut c, s);
        each(s, c.out.len());
    }
    assert_eq!(m.pos, data.len());
    c.finish()
}

/// Restores a block into `out`, which has its size.
pub fn decompress(data: &[u8], out: &mut [u8], table_bits: u32, mut plan: impl Plan) -> Result<(), String> {
    let (buf, len) = (out.as_mut_ptr(), out.len());
    let mut m = Model::new(table_bits, buf);
    let mut c = Decoder::new(data);
    while let Some(s) = plan.next(unsafe { std::slice::from_raw_parts(buf, m.pos) }) {
        if s.len == 0 || s.len > len - m.pos {
            return Err("a segment beyond the block".into());
        }
        code(&mut m, &mut c, s);
    }
    if m.pos != len {
        return Err("a block that is too short".into());
    }
    Ok(())
}
