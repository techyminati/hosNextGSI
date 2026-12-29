// A debugging aid: POCKETNT_CHECKCALLS=1 looks at every system call for what the program must find again after it.
//
//  - The registers x19 to x29, sp and d8 to d15. The kernel keeps them in the signal's frame and has no reason to touch them.
//  - What the callers have saved on the stack: a service that writes more than its caller has room for hits these places
//    first, and nobody notices before the caller's caller uses the register. Where they are is in the unwind data of the
//    files. Eight callers are looked at.
//
// Each finding is logged once in a process:
//   [check] NtSomething wrote over the saved x19 of wow64win.dll+1234, 1f000 -> 0; from win32u.dll+... wow64win.dll+...
#include "callcheck.hpp"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>
#include <string>

#include "debug.hpp"
#include "log.hpp"
#include "vm.hpp"

namespace pn {

const bool g_check_calls = std::getenv("POCKETNT_CHECKCALLS") != nullptr;

namespace {

constexpr int kCallers = 8, kSlots = 24;

struct Slot {
    u64 at;     // on the stack
    u64 value;
    int reg;    // 19 to 30, or 32 + n for dn
    u64 owner;  // the return address in the function that has saved it
};
struct Saved {
    Slot slots[kCallers * kSlots];
    int count = 0;
};

// The registers of one caller, as far as unwinding needs them.
struct Frame {
    u64 pc, sp, fp;
};

// The function around pc: its first instruction and its unwind data (RUNTIME_FUNCTION's second word), false if none.
bool function_at(u64 pc, u64& image, u64& start, u32& data) {
    auto& as = AddressSpace::get();
    MemInfo mi{};
    if (!as.section_at(pc) || !as.query(pc, mi)) return false;
    image = mi.AllocationBase;
    if (!as.readable(image, 0x1000) || *gp<u16>(image) != 0x5A4D) return false;
    const u64 pe = image + *gp<u32>(image + 0x3C);
    if (*gp<u16>(pe + 4) != IMAGE_FILE_MACHINE_ARM64) return false;
    const u32 table = *gp<u32>(pe + 24 + 112 + 3 * 8), size = *gp<u32>(pe + 24 + 112 + 3 * 8 + 4);
    if (!table || !as.readable(image + table, size)) return false;
    const u32 at = static_cast<u32>(pc - image);
    u32 lo = 0, hi = size / 8;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (*gp<u32>(image + table + 8 * mid) <= at) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return false;
    const u64 entry = image + table + 8 * (lo - 1);
    start = image + *gp<u32>(entry), data = *gp<u32>(entry + 4);
    const u32 length = (data & 3 ? data >> 2 & 0x7FF : *gp<u32>(image + data) & 0x3FFFF) * 4;
    return pc - start <= length;
}

class Unwinder {
public:
    Unwinder(Saved& out, Frame& f, u64 image, u64 start, u32 data) : out_(out), f_(f), owner_(f.pc) { ok_ = data & 3 ? packed(data) : codes(image + data, start); }
    // The frame of who called this function.
    bool up() {
        const u64 lr = lr_ & (AddressSpace::get().limit() - 1);
        if (!ok_ || !lr || f_.sp <= first_) return false;
        f_.pc = lr;
        if (has_fp_) f_.fp = fp_;
        return true;
    }

private:
    Saved& out_;
    Frame& f_;
    u64 owner_, lr_ = 0, fp_ = 0, first_ = f_.sp;
    bool ok_ = false, has_fp_ = false;

    void slot(int reg, u64 at) {
        if (!AddressSpace::get().readable(at, 8) || at % 8) return;
        const u64 v = *gp<u64>(at);
        if (reg == 30) lr_ = v;
        if (reg == 29) fp_ = v, has_fp_ = true;
        if (out_.count < kCallers * kSlots) out_.slots[out_.count++] = {at, v, reg, owner_};
    }
    void pair(int first, u64 at) { slot(first, at), slot(first + 1, at + 8); }

    bool packed(u32 d) {
        const u32 regf = d >> 13 & 7, regi = d >> 16 & 15, home = d >> 20 & 1, cr = d >> 21 & 3, frame = (d >> 23 & 0x1FF) * 16;
        const u32 ints = regi * 8 + (cr == 1 ? 8 : 0), floats = regf ? regf * 8 + 8 : 0;
        const u32 save = (ints + floats + 64 * home + 15) & ~15u;
        if (save > frame) return false;
        const u64 area = f_.sp + frame - save;
        for (u32 i = 0; i < regi; ++i) slot(19 + static_cast<int>(i), area + 8 * i);
        if (cr == 1) slot(30, area + 8 * regi);
        if (regf) for (u32 i = 0; i <= regf; ++i) slot(32 + 8 + static_cast<int>(i), area + ints + 8 * i);
        if (cr == 3 || cr == 2) pair(29, f_.sp);
        f_.sp += frame;
        return cr != 0;  // 0: its return address is still in x30, which cannot be in the middle of the stack
    }

    // Every code undoes one instruction of the prologue, the last one first.
    bool codes(u64 x, u64 start) {
        auto& as = AddressSpace::get();
        if (!as.readable(x, 8)) return false;
        const u32 head = *gp<u32>(x);
        u32 epilogs = head >> 22 & 31, words = head >> 27;
        u64 at = x + 4;
        if (!epilogs && !words) epilogs = *gp<u32>(at) & 0xFFFF, words = *gp<u32>(at) >> 16 & 0xFF, at += 4;
        if (!(head >> 21 & 1)) at += 4ull * epilogs;
        (void)start;
        const u8* p = gp<u8>(at);
        const u8* const end = p + 4 * words;
        u64& sp = f_.sp;
        int next = 0;  // how many save_next wait for the pair they follow
        auto ints = [&](int first, u64 where) {
            for (int i = 0; i <= next; ++i) pair(first + 2 * i, where + 16ull * i);
            next = 0;
        };
        while (p < end) {
            const u32 a = p[0], b = p + 1 < end ? p[1] : 0, both = a << 8 | b;
            if (a < 0x20) sp += 16 * (a & 31), p += 1;                                                      // alloc_s
            else if (a < 0x40) ints(19, sp), sp += 8 * (a & 31), p += 1;                                    // save_r19r20_x
            else if (a < 0x80) pair(29, sp + 8 * (a & 63)), p += 1;                                         // save_fplr
            else if (a < 0xC0) pair(29, sp), sp += 8 * ((a & 63) + 1), p += 1;                              // save_fplr_x
            else if (a < 0xC8) sp += 16 * (both & 0x7FF), p += 2;                                           // alloc_m
            else if (a < 0xCC) ints(19 + (both >> 6 & 15), sp + 8 * (b & 63)), p += 2;                      // save_regp
            else if (a < 0xD0) ints(19 + (both >> 6 & 15), sp), sp += 8 * ((b & 63) + 1), p += 2;           // save_regp_x
            else if (a < 0xD4) slot(19 + (both >> 6 & 15), sp + 8 * (b & 63)), p += 2;                      // save_reg
            else if (a < 0xD6) slot(19 + (both >> 5 & 15), sp), sp += 8 * ((b & 31) + 1), p += 2;           // save_reg_x
            else if (a < 0xD8) slot(19 + 2 * (both >> 6 & 7), sp + 8 * (b & 63)), slot(30, sp + 8 * (b & 63) + 8), p += 2;  // save_lrpair
            else if (a < 0xDA) pair(40 + (both >> 6 & 7), sp + 8 * (b & 63)), p += 2;                       // save_fregp
            else if (a < 0xDC) pair(40 + (both >> 6 & 7), sp), sp += 8 * ((b & 63) + 1), p += 2;            // save_fregp_x
            else if (a < 0xDE) slot(40 + (both >> 6 & 7), sp + 8 * (b & 63)), p += 2;                       // save_freg
            else if (a == 0xDE) slot(40 + (b >> 5), sp), sp += 8 * ((b & 31) + 1), p += 2;                  // save_freg_x
            else if (a == 0xE0) sp += 16ull * (p[1] << 16 | p[2] << 8 | p[3]), p += 4;                      // alloc_l
            else if (a == 0xE1) sp = f_.fp, p += 1;                                                         // set_fp
            else if (a == 0xE2) sp = f_.fp - 8 * b, p += 2;                                                 // add_fp
            else if (a == 0xE3) p += 1;                                                                     // nop
            else if (a == 0xE4 || a == 0xE5) return lr_ != 0;                                               // end, end_c
            else if (a == 0xE6) ++next, p += 1;                                                             // save_next
            else return false;  // the frame of an exception, a context: not a caller
        }
        return false;
    }
};

void look(Call& c, Saved& out) {
    const u64 mask = AddressSpace::get().limit() - 1;
    // The services are called in stubs that save nothing.
    Frame f{c.x(30) & mask, c.sp(), c.x(29)};
    for (int i = 0; i < kCallers; ++i) {
        u64 image, start;
        u32 data;
        if (!function_at(f.pc - 4, image, start, data)) return;
        if (!Unwinder(out, f, image, start, data).up()) return;
    }
}

std::string place(u64 pc) {
    MemInfo mi{};
    const auto file = AddressSpace::get().section_at(pc);
    if (!file || !AddressSpace::get().query(pc, mi)) return "?";
    char b[24];
    std::snprintf(b, sizeof b, "+%llx", (unsigned long long)(pc - mi.AllocationBase));
    return narrow(file->nt_path.substr(file->nt_path.find_last_of(u'\\') + 1)) + b;
}

void report(Call& c, const char* name, const std::string& what, u64 was, u64 now) {
    static std::mutex mu;
    static std::set<std::string> told;
    const std::string key = std::string(name ? name : "?") + what;
    {
        std::lock_guard lk(mu);
        if (!told.insert(key).second) return;
    }
    logf("[check] %s wrote over %s: %llx -> %llx; called from%s", name ? name : "?", what.c_str(), (unsigned long long)was, (unsigned long long)now,
         callers_of(*c.uc).c_str());
}

}  // namespace

u64 checked_call(Handler fn, const char* name, Call& c) {
    auto& m = c.uc->uc_mcontext;
    auto* fp = reinterpret_cast<fpsimd_context*>(m.__reserved);
    const bool floats = fp->head.magic == FPSIMD_MAGIC;
    u64 regs[31], d[8];
    std::memcpy(regs, m.regs, sizeof regs);
    const u64 sp = m.sp;
    for (int i = 0; floats && i < 8; ++i) d[i] = static_cast<u64>(fp->vregs[8 + i]);
    Saved saved;
    look(c, saved);
    const u64 r = fn(c);
    if (c.replaced) return r;  // it goes on somewhere else
    char what[80];
    for (int i = 18; i < 31; ++i)
        if (m.regs[i] != regs[i]) std::snprintf(what, sizeof what, "the register x%d", i), report(c, name, what, regs[i], m.regs[i]);
    if (m.sp != sp) report(c, name, "sp", sp, m.sp);
    for (int i = 0; floats && i < 8; ++i)
        if (const u64 now = static_cast<u64>(fp->vregs[8 + i]); now != d[i])
            std::snprintf(what, sizeof what, "the register d%d", 8 + i), report(c, name, what, d[i], now);
    for (int i = 0; i < saved.count; ++i) {
        const Slot& s = saved.slots[i];
        if (!AddressSpace::get().readable(s.at, 8)) continue;
        if (const u64 now = *gp<u64>(s.at); now != s.value) {
            std::snprintf(what, sizeof what, "the saved %c%d of ", s.reg < 32 ? 'x' : 'd', s.reg < 32 ? s.reg : s.reg - 32);
            report(c, name, what + place(s.owner), s.value, now);
        }
    }
    static std::atomic<u64> calls{0}, slots{0};  // that something was looked at
    slots.fetch_add(static_cast<u64>(saved.count), std::memory_order_relaxed);
    if (const u64 n = calls.fetch_add(1, std::memory_order_relaxed) + 1; n == 100 || n % 100000 == 0)
        logf("[check] %llu calls, %llu saved registers looked at", (unsigned long long)n, (unsigned long long)slots.load());
    return r;
}

}  // namespace pn
