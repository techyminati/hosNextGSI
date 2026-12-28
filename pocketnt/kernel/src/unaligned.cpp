#include "unaligned.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <mutex>
#include <unordered_map>

#include "vm.hpp"

// The encodings are those of the Arm Architecture Reference Manual (DDI 0487), "Loads and stores".

namespace pn {

namespace {

constexpr u32 kDetour = 16, kPoolBytes = 1 << 20, kPools = 8;
constexpr u32 kOften = 32;              // so many times at one place, and it is worth a detour
constexpr i64 kReach = i64(120) << 20;  // of a jump, with some room

struct Pool {
    std::atomic<u64> start{0};
    std::atomic<u32> used{0};  // bytes
};
Pool g_pools[kPools];
std::mutex g_lock;
std::unordered_map<u64, u64> g_detours;  // by the address of the instruction; under g_lock

bool is_load(u32 w) { return (w & 0x3FFFFC00) == 0x08DFFC00 || (w & 0x3FFFFC00) == 0x38BFC000; }  // LDAR, LDAPR
bool is_store(u32 w) { return (w & 0x3FFFFC00) == 0x089FFC00; }                                   // STLR
u32 word_at(u64 at) { return __atomic_load_n(gp<u32>(at), __ATOMIC_ACQUIRE); }
u32 jump(u64 from, u64 to) { return 0x14000000 | (u32(i64(to - from) / 4) & 0x3FFFFFF); }
u64 target(u64 at, u32 w) { return at + u64(i64(i32(w << 6) >> 6) * 4); }

// The translator's code need not be writable at the moment.
void put_word(u64 at, u32 w) {
    static const int fd = ::open("/proc/self/mem", O_RDWR | O_CLOEXEC);
    if (fd < 0 || pwrite(fd, &w, 4, static_cast<off_t>(at)) != 4) return;
    __builtin___clear_cache(gp<char>(at), gp<char>(at + 4));
}

bool in_pool(u64 at) {
    for (Pool& p : g_pools) {
        const u64 start = p.start.load();
        if (!start) return false;
        if (at >= start && at < start + kPoolBytes) return true;
    }
    return false;
}

// Room for one more that pc can jump to, or 0.
u64 room_near(u64 pc) {
    for (Pool& p : g_pools) {
        u64 start = p.start.load();
        if (!start) {
            VmPlacement near;
            near.lowest = pc > u64(kReach) + 0x10000 ? align_up(pc - kReach, 0x10000) : 0x10000;
            near.highest = align_down(pc + kReach, 0x10000) - 1;
            u64 size = kPoolBytes;
            if (!nt_success(AddressSpace::get().allocate(start, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE, near))) return 0;
            p.start.store(start);
        }
        const i64 way = i64(start - pc);
        if (way > -kReach && way < kReach && p.used.load() < kPoolBytes) return start + p.used.fetch_add(kDetour);
    }
    return 0;
}

}  // namespace

void unaligned_again(u64 pc) {
    u32 w = word_at(pc);
    if (!is_load(w) && !is_store(w)) return;
    static std::atomic<u8> seen[4096];
    auto& n = seen[(pc >> 2) * 0x9E3779B97F4A7C15ull >> 52];
    if (n.fetch_add(1, std::memory_order_relaxed) + 1u < kOften) return;
    n.store(0, std::memory_order_relaxed);
    if (AddressSpace::get().section_at(pc)) return;  // of a file: not the translator's
    std::lock_guard lk(g_lock);
    w = word_at(pc);
    const bool load = is_load(w);
    if (!load && !is_store(w)) return;
    u64& at = g_detours[pc];
    if (!at || word_at(at + 12) != w) {
        const u64 room = room_near(pc);
        if (!room) return;
        at = room;
        const u32 plain = (w & 0xC00003FF) | (load ? 0x39400000 : 0x39000000);  // LDR, STR
        u32* code = gp<u32>(at);
        code[0] = load ? plain : 0xD5033BBF;  // dmb ish
        code[1] = load ? 0xD50339BF : plain;  // dmb ishld
        code[2] = jump(at + 8, pc + 4);
        code[3] = w;
        __builtin___clear_cache(gp<char>(at), gp<char>(at + kDetour));
    }
    put_word(pc, jump(pc, at));
}

bool has_detour(u64 pc) {
    const u32 w = word_at(pc);
    return w >> 26 == 5 && in_pool(target(pc, w));  // B
}

void leave_detour(ucontext_t* uc, bool fault) {
    auto& pc = uc->uc_mcontext.pc;
    if (!in_pool(pc)) return;
    const u64 at = align_down(pc, kDetour), site = target(at + 8, word_at(at + 8)) - 4;
    const u32 w = word_at(at + 12);
    const bool done = pc >= at + (is_load(w) ? 4 : 8);
    if (done) std::atomic_thread_fence(std::memory_order_seq_cst);  // the barrier may still be ahead
    pc = done ? site + 4 : site;
    if (fault && !done && word_at(site) == jump(site, at)) put_word(site, w);
}

}  // namespace pn
