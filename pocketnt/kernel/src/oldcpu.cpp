#include "oldcpu.hpp"

#include "vm.hpp"

#include <asm/hwcap.h>
#include <sched.h>
#include <sys/auxv.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>

// The encodings are those of the Arm Architecture Reference Manual (DDI 0487), "Loads and stores".

namespace pn {

namespace {

// LDADD, LDCLR, LDEOR, LDSET, LDSMAX, LDSMIN, LDUMAX, LDUMIN, SWP and LDAPR, for each size and order.
constexpr u32 kOneMask = 0x3F200C00, kOne = 0x38200000;
// CAS and CASP.
constexpr u32 kCasMask = 0x3F207C00, kCas = 0x08207C00;

bool is_one(u32 w) {
    if ((w & kOneMask) != kOne) return false;
    const u32 op = (w >> 12) & 0xF;
    return op <= 8 || (w & 0x3FFFFC00) == 0x38BFC000;  // LDAPR
}
bool is_cas(u32 w) { return (w & kCasMask) == kCas && ((w >> 23 & 1) || !(w >> 31)); }

// The stand-ins of POCKETNT_OLD_CPU: 001x 000 in the first bits is no instruction. The bits that differ among the
// real ones are kept: 31, 30, 23, 22, 20 to 12 and 9 to 0.
constexpr u32 kGone = 0x20000000, kGoneMask = 0xFE000000;
u32 hide(u32 w) {
    const bool cas = is_cas(w);
    return kGone | u32(cas) << 24 | (w >> 30) << 22 | (w >> 22 & 3) << 20 | (w >> 12 & 0x1FF) << 10 | (w & 0x3FF);
}
u32 unhide(u32 w) {
    if ((w & kGoneMask) != kGone) return w;
    const u32 is = (w >> 22 & 3) << 30 | (w >> 20 & 3) << 22 | (w >> 10 & 0x1FF) << 12 | (w & 0x3FF);
    return is | (w >> 24 & 1 ? kCas : kOne);
}

// Constants stand at the end of functions, and some look like these instructions: text, as the "Actx" that ntdll looks
// for in activation contexts, and floats, which would be atomics on the stack pointer. Nobody compiles those.
bool is_constant(u32 w) {
    if ((w >> 5 & 31) == 31) return true;
    for (int i = 0; i < 4; ++i, w >>= 8)
        if ((w & 0xFF) < 0x20 || (w & 0xFF) > 0x7E) return false;
    return true;
}

template <class T>
u64 one(T* at, u32 op, T v) {
    using S = std::make_signed_t<T>;
    switch (op) {
        case 0: return __atomic_fetch_add(at, v, __ATOMIC_SEQ_CST);
        case 1: return __atomic_fetch_and(at, T(~v), __ATOMIC_SEQ_CST);
        case 2: return __atomic_fetch_xor(at, v, __ATOMIC_SEQ_CST);
        case 3: return __atomic_fetch_or(at, v, __ATOMIC_SEQ_CST);
        case 8: return __atomic_exchange_n(at, v, __ATOMIC_SEQ_CST);
    }
    T was = __atomic_load_n(at, __ATOMIC_RELAXED), is;
    do {
        const bool less = op < 6 ? S(was) < S(v) : was < v;
        is = (op & 1 ? less : !less) ? was : v;  // LDSMAX 4, LDSMIN 5, LDUMAX 6, LDUMIN 7
    } while (!__atomic_compare_exchange_n(at, &was, is, true, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED));
    return was;
}

template <class T>
u64 cas(T* at, T expected, T v) {
    __atomic_compare_exchange_n(at, &expected, v, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

// Both halves at once; what was there comes back in `expected`.
void cas_pair(u64* at, u64 expected[2], const u64 v[2]) {
    u64 a, b, x, y;
    u32 again;
    asm volatile(
        "1: ldaxp %0, %1, %5\n"
        "   cmp %0, %6\n"
        "   ccmp %1, %7, #0, eq\n"
        "   csel %2, %8, %0, eq\n"
        "   csel %3, %9, %1, eq\n"
        "   stlxp %w4, %2, %3, %5\n"  // also when they differ: only a store that succeeds says that both were read at once
        "   cbnz %w4, 1b\n"
        "   dmb ish\n"
        : "=&r"(a), "=&r"(b), "=&r"(x), "=&r"(y), "=&r"(again), "+Q"(*at)
        : "r"(expected[0]), "r"(expected[1]), "r"(v[0]), "r"(v[1])
        : "cc", "memory");
    expected[0] = a, expected[1] = b;
}

}  // namespace

bool old_cpu() {
    static const bool old = std::getenv("POCKETNT_OLD_CPU") != nullptr;
    return old;
}

unsigned long processor_features() {
    const unsigned long all = getauxval(AT_HWCAP);
    return old_cpu() ? all & (HWCAP_FP | HWCAP_ASIMD | HWCAP_EVTSTRM | HWCAP_AES | HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2 | HWCAP_CRC32) : all;
}

bool atomic_only_reads(u32 w) {
    w = unhide(w);
    return is_one(w) && (w >> 12 & 0xF) == 0xC;
}

bool run_atomic(ucontext_t* uc) {
    auto& m = uc->uc_mcontext;
    const u32 w = unhide(*reinterpret_cast<const u32*>(m.pc));
    const bool compare = is_cas(w);
    if (!compare && !is_one(w)) return false;
    const u32 s = w >> 16 & 31, n = w >> 5 & 31, t = w & 31, size = w >> 30;
    auto get = [&](u32 r) { return r == 31 ? 0 : u64(m.regs[r]); };
    auto set = [&](u32 r, u64 v) {
        if (r != 31) m.regs[r] = v;
    };
    const u64 at = n == 31 ? u64(m.sp) : u64(m.regs[n]);
    if (compare && !(w >> 23 & 1)) {  // CASP: pairs of registers that begin with an even one
        if (s & 1 || t & 1) return false;
        if (size) {
            u64 was[2] = {get(s), get(s + 1)};
            const u64 v[2] = {get(t), get(t + 1)};
            cas_pair(reinterpret_cast<u64*>(at), was, v);
            set(s, was[0]), set(s + 1, was[1]);
        } else {
            const u64 was = cas(reinterpret_cast<u64*>(at), u64(u32(get(s))) | get(s + 1) << 32, u64(u32(get(t))) | get(t + 1) << 32);
            set(s, u32(was)), set(s + 1, was >> 32);
        }
    } else {
        const u32 op = w >> 12 & 0xF;
        auto run = [&]<class T>(T*) -> u64 {
            T* p = reinterpret_cast<T*>(at);
            if (compare) return cas(p, T(get(s)), T(get(t)));
            if (op == 0xC) return __atomic_load_n(p, __ATOMIC_ACQUIRE);
            return one(p, op, T(get(s)));
        };
        const u64 was = size == 0 ? run((u8*)nullptr) : size == 1 ? run((u16*)nullptr) : size == 2 ? run((u32*)nullptr) : run((u64*)nullptr);
        set(compare ? s : t, was);
    }
    m.pc += 4;
    return true;
}

static std::atomic_flag g_split;
SplitLock::SplitLock() {
    while (g_split.test_and_set(std::memory_order_acquire)) sched_yield();
}
SplitLock::~SplitLock() {
    std::atomic_thread_fence(std::memory_order_seq_cst);
    g_split.clear(std::memory_order_release);
}

bool run_unaligned_atomic(ucontext_t* uc) {
    using Both = unsigned __int128;  // the 16 bytes the value lies in: they change at once, so nobody sees half of it
    auto& m = uc->uc_mcontext;
    const u32 w = *reinterpret_cast<const u32*>(m.pc), op = w >> 12 & 0xF;
    const bool compare = is_cas(w) && (w >> 23 & 1);  // not CASP
    if (!compare && (!is_one(w) || (op > 3 && op != 8))) return false;
    const u32 s = w >> 16 & 31, n = w >> 5 & 31, t = w & 31, bytes = 1u << (w >> 30);
    const u64 at = n == 31 ? u64(m.sp) : u64(m.regs[n]);
    if (!AddressSpace::get().writable(at, bytes)) return false;
    const u64 low = ~0ull >> (64 - 8 * bytes);
    auto get = [&](u32 r) { return r == 31 ? 0 : u64(m.regs[r]) & low; };
    const u64 v = get(s), other = get(t);
    auto after = [&](u64 was) {
        if (compare) return was == v ? other : was;
        return op == 0 ? (was + v) & low : op == 1 ? was & ~v : op == 2 ? was ^ v : op == 3 ? was | v : v;
    };
    u64 was = 0;
    if ((at & 15) + bytes > 16) {
        SplitLock lock;
        std::memcpy(&was, reinterpret_cast<void*>(at), bytes);
        const u64 now = after(was);
        std::memcpy(reinterpret_cast<void*>(at), &now, bytes);
    } else {
        const u32 shift = 8 * (at & 15);
        u64* p = reinterpret_cast<u64*>(at & ~15ull);
        u64 is[2] = {__atomic_load_n(p, __ATOMIC_RELAXED), __atomic_load_n(p + 1, __ATOMIC_RELAXED)}, now[2], expected[2];
        do {
            const Both all = Both(is[1]) << 64 | is[0];
            was = u64(all >> shift) & low;
            const Both changed = (all & ~(Both(low) << shift)) | Both(after(was)) << shift;
            now[0] = u64(changed), now[1] = u64(changed >> 64);
            expected[0] = is[0], expected[1] = is[1];
            cas_pair(p, is, now);
        } while (is[0] != expected[0] || is[1] != expected[1]);
    }
    if (const u32 r = compare ? s : t; r != 31) m.regs[r] = was;
    m.pc += 4;
    return true;
}

// ---- pieces of code in the place of the instructions ----

bool no_atomics() {
    static const bool none = old_cpu() || !(getauxval(AT_HWCAP) & HWCAP_ATOMICS);
    return none;
}

namespace {

// Each piece has the same size. Its last word is the instruction it stands for, the one before the padding goes back.
constexpr u32 kPiece = 24, kPieceBytes = kPiece * 4;
// Where a thread keeps the registers a piece needs: behind what Windows has in the TEB, which x18 points to.
constexpr u32 kSaved = 0x1FC0;

struct Piece {
    u32 code[kPiece];
    u32 count = 0;
    u32 temp[4];           // registers that the instruction does not use
    u32 temps = 0;
    u32 loop = 0;          // from here on they are saved
    u32 stored = 0;        // the status of the store is known, but not looked at
    u32 other = 0, done = 0;  // [other, done): it compared and was not equal; from done on, the work is done
    u32 moved = 0;         // the results are in the program's registers
    u32 results[2][2];     // to, from
    u32 result_count = 0;

    void put(u32 w) { code[count++] = w; }
};

u32 with(u32 op, u32 d, u32 n, u32 m) { return op | m << 16 | n << 5 | d; }
u32 jump_if(u32 op, u32 r, i32 words) { return op | (u32(words) & 0x7FFFF) << 5 | r; }
constexpr u32 kNotZero = 0x35000000, kEor = 0x4A000000, kOrr = 0x2A000000;

// False for those that are not done this way: minimum and maximum, which need the flags. Windows does not use them.
bool make_piece(u32 w, Piece& p) {
    const u32 s = w >> 16 & 31, n = w >> 5 & 31, t = w & 31, size = w >> 30, x = u32(size == 3) << 31;
    const bool compare = is_cas(w), pair = compare && !(w >> 23 & 1);
    const u32 op = w >> 12 & 0xF;
    if (!compare && (!is_one(w) || (op >= 4 && op != 8))) return false;
    if (pair && (s & 1 || t & 1)) return false;
    const bool ordered = compare ? (w >> 22 & 1) && (w >> 15 & 1) : (w >> 23 & 1) && (w >> 22 & 1);
    auto used = [&](u32 r) { return r == s || r == n || r == t || (pair && (r == s + 1 || r == t + 1)); };
    p.temps = pair ? 4 : 3;
    for (u32 r = 17, i = 0; i < p.temps; --r)
        if (!used(r)) p.temp[i++] = r;
    const u32 *T = p.temp;
    for (u32 i = 0; i < p.temps; ++i) p.put(0xF9000000 | (kSaved / 8 + i) << 10 | 18 << 5 | T[i]);  // str T, [x18, #]
    p.loop = p.count;
    if (pair) {
        const u32 wide = (w >> 30 & 1) << 31, z = (w >> 30 & 1) << 30;
        p.put(0x887F8000 | z | T[1] << 10 | n << 5 | T[0]);                     // ldaxp
        p.put(with(kEor | wide, T[2], T[0], s));
        p.put(with(kEor | wide, T[3], T[1], s + 1));
        p.put(with(kOrr | 1u << 31, T[2], T[2], T[3]));
        p.put(jump_if(kNotZero | 1u << 31, T[2], 4));
        p.put(0x88208000 | z | T[2] << 16 | (t + 1) << 10 | n << 5 | t);        // stlxp
        p.stored = p.count;
        p.put(jump_if(kNotZero, T[2], i32(p.loop) - i32(p.count)));
        p.put(0x14000003);
        p.other = p.count;  // the store says that both were read at once
        p.put(0x88208000 | z | T[2] << 16 | T[1] << 10 | n << 5 | T[0]);
        p.put(jump_if(kNotZero, T[2], i32(p.loop) - i32(p.count)));
        p.results[0][0] = s, p.results[0][1] = T[0];
        p.results[1][0] = s + 1, p.results[1][1] = T[1];
        p.result_count = 2;
    } else {
        p.put(size << 30 | 0x085FFC00 | n << 5 | T[0]);                         // ldaxr
        u32 v = T[1];
        if (compare) {
            p.put(with(kEor | x, T[1], T[0], s));
            if (size < 2) p.put(0x53001C00 | (size ? 0x2000 : 0) | T[1] << 5 | T[1]);  // uxtb, uxth
            p.put(jump_if(kNotZero | x, T[1], 3));
            v = t;
        } else if (op == 8) {
            v = s;
        } else {
            static constexpr u32 kOps[] = {0x0B000000, 0x0A200000, kEor, kOrr};  // add, bic, eor, orr
            p.put(with(kOps[op] | x, T[1], T[0], s));
        }
        p.put(size << 30 | 0x0800FC00 | T[2] << 16 | n << 5 | v);               // stlxr
        p.stored = p.count;
        p.put(jump_if(kNotZero, T[2], i32(p.loop) - i32(p.count)));
        p.other = p.count;
        p.results[0][0] = compare ? s : t, p.results[0][1] = T[0];
        p.result_count = 1;
    }
    p.done = p.count;
    if (ordered) p.put(0xD5033BBF);  // dmb ish: what comes later is not seen before the store
    for (u32 i = 0; i < p.result_count; ++i)
        if (p.results[i][0] != 31) p.put(with(kOrr | 1u << 31, p.results[i][0], 31, p.results[i][1]));
    p.moved = p.count;
    for (u32 i = 0; i < p.temps; ++i) p.put(0xF9400000 | (kSaved / 8 + i) << 10 | 18 << 5 | T[i]);
    return true;
}

i64 jump_of(u32 w) { return i64(i32(w << 6) >> 4); }  // of b and bl, in bytes

// Which words of the image are code for sure: what is reached from the start of a function. After a jump through a register,
// the cases of a switch follow, or constants; those words count when they all are instructions that end as code does.
class Reached {
public:
    Reached(const u8* image, u32 size) : words_(size / 4), image_(image), is_(words_), constant_(words_) {}

    void function(u32 begin, u32 count) {
        if (begin >= words_ || count > words_ - begin) return;
        const u32 end = begin + count;
        bool any = false;
        for (u32 i = begin; i < end && !any; ++i) any = is_one(word(i)) || is_cas(word(i));
        if (!any) return;
        walk(begin, begin, end);
        for (bool more = true; more;) {
            more = false;
            for (u32 i = begin + 1; i < end; ++i) {
                if (is_[i] || constant_[i] || !is_[i - 1] || !leaves(word(i - 1)) || !plausible(i, end)) continue;
                walk(i, begin, end);
                more = true;
            }
        }
    }
    // Functions that need no stack are in no table. They lie between the others: `starts` are said to be some, and so is what
    // the code jumps to there.
    void between(const std::vector<std::pair<u32, u32>>& functions, const std::vector<u32>& starts) {
        std::vector<std::pair<u32, u32>> known;  // in words, in order, without overlaps
        for (auto [begin, bytes] : functions) known.emplace_back(begin / 4, begin / 4 + bytes / 4);
        std::sort(known.begin(), known.end());
        size_t n = 0;
        for (auto k : known) {
            if (n && k.first <= known[n - 1].second) known[n - 1].second = std::max(known[n - 1].second, k.second);
            else known[n++] = k;
        }
        known.resize(n);
        if (known.empty()) return;
        std::vector<u32> todo;
        auto look = [&](u32 from, u32 to) {
            for (u32 i = from; i < to && i < words_; ++i)
                if (const u32 w = word(i); (w & 0x7C000000) == 0x14000000)
                    if (const i64 t = i64(i) + jump_of(w) / 4; t >= 0 && t < i64(words_)) todo.push_back(u32(t));
        };
        for (u32 at : starts)
            if (!(at & 3)) todo.push_back(at / 4);
        for (auto [begin, end] : known) look(begin, end);
        while (!todo.empty()) {
            const u32 at = todo.back();
            todo.pop_back();
            if (at >= words_ || is_[at] || constant_[at]) continue;
            auto next = std::upper_bound(known.begin(), known.end(), std::make_pair(at, ~0u));
            if (next == known.begin() || next == known.end() || at < std::prev(next)->second) continue;
            const u32 begin = std::prev(next)->second, end = next->first;
            if (!plausible(at, end)) continue;
            walk(at, begin, end);
            u32 last = at;
            while (last < end && is_[last]) ++last;
            look(at, last);
        }
    }
    bool is(u32 i) const { return is_[i] && !constant_[i]; }

private:
    u32 word(u32 i) const {
        u32 w;
        std::memcpy(&w, image_ + size_t(i) * 4, 4);
        return w;
    }
    static bool returns(u32 w) { return (w & 0xFE000000) == 0xD6000000 && (w & 0x00600000) != 0x00200000; }
    static bool through_register(u32 w) { return (w & 0xFFFFFC1F) == 0xD61F0000; }
    static bool stops(u32 w) { return returns(w) || (w & 0xFFE0001F) == 0xD4200000 || !(w >> 16); }
    static bool leaves(u32 w) { return through_register(w) || (w & 0xFC000000) == 0x14000000 || returns(w); }
    static bool branch(u32 w, i32& to) {
        if ((w & 0xFF000010) == 0x54000000 || (w & 0x7E000000) == 0x34000000) return to = i32(w << 8) >> 13, true;
        if ((w & 0x7E000000) == 0x36000000) return to = i32(w << 13) >> 18, true;
        return false;
    }
    bool plausible(u32 i, u32 end) const {
        for (u32 from = i; i < end; ++i) {
            if (is_[i]) return i > from;
            if (constant_[i]) return false;
            const u32 w = word(i), group = w >> 25 & 15;
            if (group < 4 || ((is_one(w) || is_cas(w)) && is_constant(w))) return false;  // no instructions there
            i32 to;
            if (branch(w, to) && (to == 0 || i64(i) + to < 0 || u64(i64(i) + to) >= words_)) return false;
            if (returns(w) || (w & 0xFC000000) == 0x14000000) return true;
        }
        return false;
    }
    void walk(u32 at, u32 begin, u32 end) {
        todo_.assign(1, at);
        while (!todo_.empty()) {
            u32 i = todo_.back();
            todo_.pop_back();
            while (i >= begin && i < end && !is_[i]) {
                is_[i] = true;
                const u32 w = word(i);
                if ((w & 0x3B000000) == 0x18000000) {  // a constant is loaded from here on
                    const i64 from = i64(i) + (i32(w << 8) >> 13);
                    const int n = (w >> 26 & 1) ? 1 << (w >> 30) : (w >> 30) == 1 ? 2 : 1;
                    for (i64 k = from; k < from + n; ++k)
                        if (k >= 0 && k < i64(words_)) constant_[size_t(k)] = true;
                }
                if ((w & 0xFC000000) == 0x14000000) {
                    const i64 to = i64(i) + jump_of(w) / 4;
                    if (to < begin || to >= end) break;
                    i = u32(to);
                    continue;
                }
                i32 to;
                if (branch(w, to)) todo_.push_back(u32(i64(i) + to));
                if (stops(w)) break;
                ++i;
            }
        }
    }

    u32 words_;
    const u8* image_;
    std::vector<bool> is_, constant_;
    std::vector<u32> todo_;
};

// Where pieces are in this process, start and end. Handlers of signals read it without a lock; an entry whose end is 0 is free.
constexpr u32 kPlaces = 2048;
std::atomic<u64> g_places[kPlaces][2];
std::atomic<u32> g_place_count{0};
std::mutex g_places_lock;

}  // namespace

std::vector<u32> replace_atomics(u8* image, u32 size, const std::vector<std::pair<u32, u32>>& functions,
                                 const std::vector<u32>& starts, u32 at) {
    std::vector<u32> pieces;
    Reached code(image, size);
    for (auto [begin, bytes] : functions)
        if (!(begin & 3)) code.function(begin / 4, bytes / 4);
    code.between(functions, starts);
    for (u32 i = 0; i < size / 4; ++i) {
        u32 w;
        std::memcpy(&w, image + size_t(i) * 4, 4);
        const bool one = is_one(w);
        if ((!one && !is_cas(w)) || !code.is(i) || is_constant(w)) continue;
        if (one && (w >> 12 & 0xF) == 0xC) {  // LDAPR: LDAR does a little more, and every processor has it
            w = (w & 0xC00003FF) | 0x08DFFC00;
            std::memcpy(image + size_t(i) * 4, &w, 4);
            continue;
        }
        Piece p;
        const i64 there = i64(at) + i64(pieces.size()) * 4, way = there - i64(i) * 4;
        if (way >= (i64(127) << 20) || !make_piece(w, p)) {
            // Such a processor traps on it. Only here, where it is code for sure: D3DCompiler has tables within its functions.
            if (old_cpu()) w = hide(w), std::memcpy(image + size_t(i) * 4, &w, 4);
            continue;
        }
        const i64 back = i64(i) * 4 + 4 - (there + i64(p.count) * 4);
        p.put(0x14000000 | (u32(back / 4) & 0x3FFFFFF));
        while (p.count < kPiece - 1) p.put(0xD4200000);
        p.put(w);
        pieces.insert(pieces.end(), p.code, p.code + kPiece);
        const u32 jump = 0x14000000 | (u32(way / 4) & 0x3FFFFFF);
        std::memcpy(image + size_t(i) * 4, &jump, 4);
    }
    return pieces;
}

void pieces_mapped(u64 start, u64 size) {
    std::lock_guard lk(g_places_lock);
    u32 i = 0;
    const u32 n = g_place_count.load();
    while (i < n && g_places[i][1].load()) ++i;
    if (i == kPlaces) return;
    g_places[i][0].store(start), g_places[i][1].store(start + size);
    if (i == n) g_place_count.store(n + 1);
}

void pieces_unmapped(u64 start) {
    std::lock_guard lk(g_places_lock);
    for (u32 i = 0, n = g_place_count.load(); i < n; ++i)
        if (g_places[i][0].load() == start) g_places[i][1].store(0);
}

void leave_piece(ucontext_t* uc) {
    auto& m = uc->uc_mcontext;
    u64 start = 0;
    for (u32 i = 0, n = g_place_count.load(); i < n; ++i) {
        const u64 from = g_places[i][0].load();
        if (m.pc < from || m.pc >= g_places[i][1].load()) continue;
        start = from + (m.pc - from) / kPieceBytes * kPieceBytes;
        break;
    }
    if (!start || m.pc & 3) return;
    // Something else can be there by now, when the image is gone: it has to be the piece that the instruction makes.
    const u32* words = reinterpret_cast<const u32*>(start);
    Piece p;
    if (!make_piece(words[kPiece - 1], p) || std::memcmp(words, p.code, p.count * 4) != 0) return;
    const u32 i = u32(m.pc - start) / 4;
    if (i > p.count) return;
    const u64 next = start + p.count * 4 + u64(jump_of(words[p.count]));
    if (i < p.loop) {  // nothing has happened yet
        m.pc = next - 4;
        return;
    }
    const bool done = i >= p.done || (i == p.stored && !u32(m.regs[p.temp[2]])) || (i > p.stored && i < p.other);
    if (done && i < p.moved)
        for (u32 k = 0; k < p.result_count; ++k)
            if (p.results[k][0] != 31) m.regs[p.results[k][0]] = m.regs[p.results[k][1]];
    const u64* saved = reinterpret_cast<const u64*>(m.regs[18] + kSaved);
    for (u32 k = 0; k < p.temps; ++k) m.regs[p.temp[k]] = saved[k];
    m.pc = done ? next : next - 4;
}

}  // namespace pn
