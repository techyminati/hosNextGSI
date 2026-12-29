#include <algorithm>
#include <atomic>
#include <asm/sigcontext.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstdio>
#include <string>
#include <semaphore.h>
#include <vector>
#include <unordered_map>

#include "boot.hpp"
#include "debug.hpp"
#include "console.hpp"
#include "image.hpp"
#include "spawn.hpp"
#include "nt/power.hpp"
#include "ke.hpp"
#include "log.hpp"
#include "oldcpu.hpp"
#include "oldlinux.hpp"
#include "unaligned.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "win32k/session.hpp"

extern "C" [[noreturn]] void pn_enter(const uint64_t* regs);

namespace pn {

thread_local Thread* t_self = nullptr;
NtdllEntry g_ntdll;

static std::shared_ptr<Process> g_process = std::make_shared<Process>();
Process& process() { return *g_process; }
std::shared_ptr<Process> process_ref() { return g_process; }

static std::vector<std::pair<u64, u64>> g_host_text;  // executable host ranges

static bool host_pc(u64 pc) {
    for (auto& [a, b] : g_host_text)
        if (pc >= a && pc < b) return true;
    return false;
}

// ---- register state -------------------------------------------------------------------

static fpsimd_context* fpsimd_of(ucontext_t* uc) {
    auto* p = reinterpret_cast<u8*>(uc->uc_mcontext.__reserved);
    auto* end = p + sizeof(uc->uc_mcontext.__reserved);
    while (p + sizeof(_aarch64_ctx) <= end) {
        auto* h = reinterpret_cast<_aarch64_ctx*>(p);
        if (!h->magic || !h->size) return nullptr;
        if (h->magic == FPSIMD_MAGIC) return reinterpret_cast<fpsimd_context*>(h);
        p += h->size;
    }
    return nullptr;
}

static u64 fault_esr(ucontext_t* uc) {
    auto* p = reinterpret_cast<u8*>(uc->uc_mcontext.__reserved);
    auto* end = p + sizeof(uc->uc_mcontext.__reserved);
    while (p + sizeof(_aarch64_ctx) <= end) {
        auto* h = reinterpret_cast<_aarch64_ctx*>(p);
        if (!h->magic || !h->size) return 0;
        if (h->magic == ESR_MAGIC) return reinterpret_cast<esr_context*>(h)->esr;
        p += h->size;
    }
    return 0;
}

void context_from_uc(const ucontext_t* ucc, Context& c) {
    auto* uc = const_cast<ucontext_t*>(ucc);
    std::memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_FULL;
    c.Cpsr = static_cast<u32>(uc->uc_mcontext.pstate);
    for (int i = 0; i < 31; ++i) c.X[i] = uc->uc_mcontext.regs[i];
    c.Sp = uc->uc_mcontext.sp;
    c.Pc = uc->uc_mcontext.pc;
    if (auto* f = fpsimd_of(uc)) {
        std::memcpy(c.V, f->vregs, sizeof(c.V));
        c.Fpcr = f->fpcr;
        c.Fpsr = f->fpsr;
    }
}

void context_to_uc(const Context& c, ucontext_t* uc) {
    u32 fl = c.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER)
        for (int i = 0; i < 29; ++i) uc->uc_mcontext.regs[i] = c.X[i];
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        uc->uc_mcontext.regs[29] = c.X[29];
        uc->uc_mcontext.regs[30] = c.X[30];
        uc->uc_mcontext.sp = c.Sp;
        uc->uc_mcontext.pc = c.Pc;
        // Only the condition flags come from user mode.
        uc->uc_mcontext.pstate = (uc->uc_mcontext.pstate & ~0xF0000000ull) | (c.Cpsr & 0xF0000000u);
    }
    const bool all = (fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
    if (all || (fl & CONTEXT_FLOATING_POINT_X64) == CONTEXT_FLOATING_POINT_X64) {
        if (auto* f = fpsimd_of(uc)) {
            std::memcpy(f->vregs, c.V, all ? sizeof(c.V) : sizeof(c.V) / 2);
            f->fpcr = c.Fpcr;
            f->fpsr = c.Fpsr;
        }
    }
}

// ---- host x18 -----------------------------------------------------------------------------

// Windows keeps the TEB in x18. The kernel is built with x18 reserved, but libc may be
// built with a shadow call stack that uses it, so host code entered from Windows code
// gets its own x18 area. The signal return restores the Windows value.
static thread_local u64 t_fallback_scs[256];
#define ENTER_HOST()                                                          \
    do {                                                                      \
        u64* scs_ = t_self ? t_self->host_scs : t_fallback_scs;               \
        asm volatile("mov x18, %0" ::"r"(scs_) : "memory");                   \
    } while (0)

// ---- exceptions ---------------------------------------------------------------------------

void raise_exception(ucontext_t* uc, const ExceptionRecord& rec) {
    Context ctx;
    context_from_uc(uc, ctx);
    u64 sp = align_down(ctx.Sp - 0x450, 16);
    if (!AddressSpace::get().writable(sp, 0x450)) {
        logf("[exception] %08x at %llx: no room on the stack, terminating", rec.ExceptionCode,
             (unsigned long long)rec.ExceptionAddress);
        exit_process(rec.ExceptionCode);
    }
    std::memcpy(gp<void>(sp), &ctx, sizeof(ctx));
    *gp<u64>(sp + 0x390) = ctx.Sp;  // machine frame
    *gp<u64>(sp + 0x398) = ctx.Pc;
    std::memcpy(gp<void>(sp + 0x3B0), &rec, sizeof(rec));
    uc->uc_mcontext.sp = sp;
    uc->uc_mcontext.pc = g_ntdll.KiUserExceptionDispatcher;
}

// The translator keeps x64's memory order with ARM64's ordered loads and stores, and does x64's exchanges with ARM64's atomic
// instructions. Both need aligned addresses where x64 does not. Done here, such an access costs one signal, and not a round
// through the program's exception handling.
static bool run_unaligned(ucontext_t* uc) {
    auto& m = uc->uc_mcontext;
    const u32 w = *gp<u32>(m.pc), size = w >> 30, n = w >> 5 & 31, t = w & 31;
    i64 off = 0;
    bool load, is_signed = false, wide = true;
    if ((w & 0x3FBFFC00) == 0x089FFC00) {  // STLR, LDAR
        load = w >> 22 & 1;
    } else if ((w & 0x3FFFFC00) == 0x38BFC000) {  // LDAPR
        load = true;
    } else if ((w & 0x3F200C00) == 0x19000000) {  // STLUR, LDAPUR and the ones that extend the sign
        const u32 opc = w >> 22 & 3;
        if (opc == 3 && size > 1) return false;
        if (opc == 2 && size == 3) return false;
        load = opc != 0, is_signed = opc > 1, wide = opc != 3;
        off = static_cast<i64>(static_cast<u64>(w >> 12 & 0x1FF) << 55) >> 55;
    } else {
        return has_detour(m.pc) || run_unaligned_atomic(uc);
    }
    const u64 at = (n == 31 ? m.sp : m.regs[n]) + static_cast<u64>(off), bytes = 1ull << size;
    auto& as = AddressSpace::get();
    if (load ? !as.readable(at, bytes) : !as.writable(at, bytes)) return false;
    u64 v = 0;
    if (load) {
        std::memcpy(&v, gp<void>(at), bytes);
        std::atomic_thread_fence(std::memory_order_acquire);
        if (is_signed) v = static_cast<u64>(static_cast<i64>(v << (64 - 8 * bytes)) >> (64 - 8 * bytes));
        if (!wide) v = static_cast<u32>(v);
        if (t != 31) m.regs[t] = v;
    } else {
        if (t != 31) v = m.regs[t];
        std::atomic_thread_fence(std::memory_order_release);
        std::memcpy(gp<void>(at), &v, bytes);
    }
    if (g_ec) unaligned_again(m.pc);
    m.pc += 4;
    return true;
}

// x64's locked instructions work at any address, ARM64's atomic ones only within 16 bytes. Where one would reach beyond, the
// translator asks the kernel, with brk #0xF800 + log2 of the size: x0 is the address, and the new value is
// ((old & ~x4) ^ x3) + x2, or with x1 = 1, x2 if the old one is x3. The old value goes back in x0, or the new one with
// x1 = 2. (Seen by running each of them.)
static bool run_split_lock(ucontext_t* uc, u32 size) {
    auto& r = uc->uc_mcontext.regs;
    const u64 at = r[0], bytes = 1ull << size;
    if (!AddressSpace::get().writable(at, bytes)) return false;
    u64 old = 0;
    SplitLock lock;
    std::memcpy(&old, gp<void>(at), bytes);
    const u64 mask = ~0ull >> (64 - 8 * bytes);
    const bool differs = r[1] == 1 && old != (r[3] & mask);
    const u64 now = r[1] == 1 ? r[2] : ((old & ~r[4]) ^ r[3]) + r[2];
    if (!differs) std::memcpy(gp<void>(at), &now, bytes);
    r[0] = r[1] == 2 ? now & mask : old;
    uc->uc_mcontext.pc += 4;
    return true;
}

// In an x64 program: when the thread is to go on in x64 code, the translator takes it there.
static void to_emulator(ucontext_t* uc) {
    if (!g_ec || ec_native(uc->uc_mcontext.pc) || !g_ntdll.KiUserEmulationDispatcher) return;
    Context ctx;
    context_from_uc(uc, ctx);
    const u64 sp = align_down(ctx.Sp - sizeof(Context), 16);
    std::memcpy(gp<void>(sp), &ctx, sizeof ctx);
    uc->uc_mcontext.sp = sp;
    uc->uc_mcontext.pc = g_ntdll.KiUserEmulationDispatcher;
}

bool deliver_apc(ucontext_t* uc, u32 status_for_x0) {
    Thread* th = t_self;
    if (!th) return false;
    Apc apc;
    {
        std::lock_guard lk(wait_mutex());
        if (th->apcs.empty()) return false;
        apc = th->apcs.front();
        th->apcs.pop_front();
    }
    Context ctx;
    context_from_uc(uc, ctx);
    ctx.X[0] = status_for_x0;
    u64 sp = align_down(ctx.Sp - (0x30 + sizeof(Context)), 16);
    std::memset(gp<void>(sp), 0, 0x30);
    *gp<u64>(sp + 0x00) = apc.routine;
    *gp<u64>(sp + 0x08) = apc.arg1;
    *gp<u64>(sp + 0x10) = apc.arg2;
    *gp<u64>(sp + 0x18) = apc.arg3;
    *gp<u32>(sp + 0x20) = 1;  // the context resumes with alerts tested again
    std::memcpy(gp<void>(sp + 0x30), &ctx, sizeof(ctx));
    uc->uc_mcontext.sp = sp;
    uc->uc_mcontext.pc = g_ntdll.KiUserApcDispatcher;
    return true;
}

static void dump_and_die(const char* what, siginfo_t* si, ucontext_t* uc) {
    auto& m = uc->uc_mcontext;
    logf("[crash] %s in %s code: addr=%llx pc=%llx lr=%llx sp=%llx x18=%llx", what,
         host_pc(m.pc) ? "kernel" : "Windows", (unsigned long long)si->si_addr, (unsigned long long)m.pc,
         (unsigned long long)m.regs[30], (unsigned long long)m.sp, (unsigned long long)m.regs[18]);
    for (int i = 0; i < 30; i += 4)
        logf("  x%-2d %016llx %016llx %016llx %016llx", i, (unsigned long long)m.regs[i],
             (unsigned long long)m.regs[i + 1], (unsigned long long)(i + 2 < 31 ? m.regs[i + 2] : 0),
             (unsigned long long)(i + 3 < 31 ? m.regs[i + 3] : 0));
    _exit(128 + si->si_signo);
}

void dump_state(ucontext_t* uc, u64 addr) {
    MemInfo mi;
    if (addr && AddressSpace::get().query(addr, mi))
        logf("  memory at %llx: base %llx alloc %llx size %llx state %x protect %x type %x",
             (unsigned long long)addr, (unsigned long long)mi.BaseAddress,
             (unsigned long long)mi.AllocationBase, (unsigned long long)mi.RegionSize, mi.State,
             mi.Protect, mi.Type);
    auto& m = uc->uc_mcontext;
    u64 mask = AddressSpace::get().limit() - 1;
    u64 fp = m.regs[29];
    std::string bt;
    for (int k = 0; k < 32 && fp && AddressSpace::get().readable(fp, 16); ++k) {
        char b[24];
        std::snprintf(b, sizeof(b), " %llx", (unsigned long long)(*gp<u64>(fp + 8) & mask));
        bt += b;
        fp = *gp<u64>(fp);
    }
    logf("  backtrace: lr=%llx%s", (unsigned long long)(m.regs[30] & mask), bt.c_str());
    for (int r = 0; r < 31; r += 4)
        logf("  x%-2d %016llx %016llx %016llx %016llx", r, (unsigned long long)m.regs[r],
             (unsigned long long)m.regs[r + 1], (unsigned long long)(r + 2 < 31 ? m.regs[r + 2] : 0),
             (unsigned long long)(r + 3 < 31 ? m.regs[r + 3] : 0));
    if (g_wow) {
        u64 esp = m.regs[28];  // xtajit.dll has ESP there; in a system call it is in what wow64.dll keeps
        if (const u64 cpu = t_self && t_self->teb ? *gp<u64>(t_self->teb + 0x1488) : 0; (esp < 0x10000 || esp >> 32 || !AddressSpace::get().readable(esp, 0x800)) && cpu)
            esp = *gp<u32>(cpu + 4 + 0xC4);
        std::string calls;  // what may be return addresses
        for (u32 i = 0, n = 0; i < 0x400 && n < 48; ++i) {
            if (!(i & 0x3F) && !AddressSpace::get().readable(esp + i * 4, 0x100)) break;
            const u32 v = gp<u32>(esp)[i];
            MemInfo at;
            if (v < 0x10000 || !AddressSpace::get().query(v, at) || !(at.Protect & 0xF0)) continue;
            char one[16];
            std::snprintf(one, sizeof one, " %x", v);
            calls += one, ++n;
        }
        logf("  32-bit: esp=%llx, calls%s", (unsigned long long)esp, calls.c_str());
    }
    // At -vv, the memory x0, x1, x19 and x20 point at (often the object being worked on).
    if (g_verbose >= 2)
        for (int n : {0, 1, 19, 20}) {
            if (!AddressSpace::get().readable(m.regs[n], 0x100)) continue;
            for (u64 o = 0; o < (n == 19 ? 0x100 : 0x40); o += 0x20) {
                const u32* q = gp<u32>(m.regs[n] + o);
                logf("  [x%d+%02llx] %08x %08x %08x %08x %08x %08x %08x %08x", n, (unsigned long long)o, q[0], q[1], q[2],
                     q[3], q[4], q[5], q[6], q[7]);
            }
        }
}

// Windows lets user mode read (and a few runtimes write/probe) several ARM64 system registers
// that Linux traps with SIGILL. MRS is 1101 0101 0011 op0(1) op1(3) CRn(4) CRm(4) op2(3) Rt(5)
// and MSR is 1101 0101 0001 op0(1) op1(3) CRn(4) CRm(4) op2(3) Rt(5).
static bool emulate_sysreg(ucontext_t* uc) {
    u64 pc = uc->uc_mcontext.pc;
    if (!AddressSpace::get().readable(pc, 4)) return false;
    u32 insn = *gp<u32>(pc);
    const u32 op = insn & 0xFFF00000;
    const u32 sysreg = (insn >> 5) & 0x7FFF;  // o0:op1:CRn:CRm:op2
    const u32 rt = insn & 0x1F;
    if (op == 0xD5100000) {  // MSR: ignore writes to EL0 PMU registers instead of faulting
        switch (sysreg) {
            case 0x5CE0:  // PMCR_EL0
            case 0x5CE1:  // PMCNTENSET_EL0
            case 0x5CE2:  // PMCNTENCLR_EL0
            case 0x5CE3:  // PMOVSCLR_EL0
            case 0x5CE4:  // PMSWINC_EL0
            case 0x5CE5:  // PMSELR_EL0
            case 0x5CE8:  // PMCCNTR_EL0
            case 0x5CE9:  // PMXEVTYPER_EL0
            case 0x5CEA:  // PMXEVCNTR_EL0
            case 0x5CF0:  // PMUSERENR_EL0
            case 0x5CF3:  // PMOVSSET_EL0
                uc->uc_mcontext.pc = pc + 4;
                return true;
            default:
                return false;
        }
    }
    if (op != 0xD5300000) return false;  // MRS
    u64 value;
    switch (sysreg) {
        case 0x5CE8:  // PMCCNTR_EL0 (S3_3_C9_C13_0), the cycle counter: 2 GHz, as the cycles of threads and processes are
            value = interrupt_time_100ns() * 200;
            break;
        case 0x5F01:  // CNTPCT_EL0 (S3_3_C14_C0_1): some kernels restrict physical counter access
        case 0x5F02:  // CNTVCT_EL0 (S3_3_C14_C0_2)
            asm volatile("mrs %0, cntvct_el0" : "=r"(value));
            break;
        case 0x5F00:  // CNTFRQ_EL0 (S3_3_C14_C0_0)
            asm volatile("mrs %0, cntfrq_el0" : "=r"(value));
            break;
        case 0x5CE0:  // PMCR_EL0 (S3_3_C9_C12_0)
        case 0x5CE1:  // PMCNTENSET_EL0 (S3_3_C9_C12_1)
        case 0x5CE2:  // PMCNTENCLR_EL0 (S3_3_C9_C12_2)
        case 0x5CE3:  // PMOVSCLR_EL0 (S3_3_C9_C12_3)
        case 0x5CE5:  // PMSELR_EL0 (S3_3_C9_C12_5)
        case 0x5CE6:  // PMCEID0_EL0 (S3_3_C9_C12_6)
        case 0x5CE7:  // PMCEID1_EL0 (S3_3_C9_C12_7)
        case 0x5CE9:  // PMXEVTYPER_EL0 (S3_3_C9_C13_1)
        case 0x5CEA:  // PMXEVCNTR_EL0 (S3_3_C9_C13_2)
        case 0x5CF0:  // PMUSERENR_EL0 (S3_3_C9_C14_0)
        case 0x5CF3:  // PMOVSSET_EL0 (S3_3_C9_C14_3)
            value = 0;
            break;
        default:
            return false;
    }
    if (rt != 31) uc->uc_mcontext.regs[rt] = value;
    uc->uc_mcontext.pc = pc + 4;
    return true;
}

// The kernel does the work of an instruction this processor does not have (oldcpu.hpp). A fault meanwhile is the program's.
struct Stand {
    sigjmp_buf back;
    int sig = 0, code = 0;
    u64 addr = 0;
};
static thread_local Stand* t_stand = nullptr;

// A write to a page whose code Windows' translator has translated. It handles this exception, and the write is done again.
static void raise_code_written(ucontext_t* uc, u64 addr) {
    ExceptionRecord rec{};
    rec.ExceptionCode = 0xC0000006;  // STATUS_IN_PAGE_ERROR
    rec.ExceptionAddress = uc->uc_mcontext.pc;
    rec.NumberParameters = 3;
    rec.ExceptionInformation[0] = 1;
    rec.ExceptionInformation[1] = addr;
    rec.ExceptionInformation[2] = 0xFFFFFFFFC0000723ull;  // STATUS_EXECUTABLE_MEMORY_WRITE, a signed number
    if (g_verbose >= 2) logf("[exception] translated code written at %llx, pc=%llx", (unsigned long long)addr, (unsigned long long)rec.ExceptionAddress);
    raise_exception(uc, rec);
}

void about_to_write(u64 addr, u64 len) {
    auto pages = AddressSpace::get().open_clean(addr, len);
    if (t_self) t_self->wrote_code.insert(t_self->wrote_code.end(), pages.begin(), pages.end());
}

// Of what the kernel wrote to for the program the translator hears afterwards, one page after the other.
static void tell_translator(ucontext_t* uc) {
    if (!t_self || t_self->wrote_code.empty()) return;
    const u64 page = t_self->wrote_code.back();
    t_self->wrote_code.pop_back();
    raise_code_written(uc, page);
}

StackGrowth grow_stack(u64 addr) {
    if (!t_self || !t_self->teb) return StackGrowth::None;
    auto& as = AddressSpace::get();
    const u64 page = align_down(addr, kPage);
    for (int wow = 0; wow <= int(g_wow); ++wow) {  // a 32-bit thread has two stacks
        const u64 teb = t_self->teb + (wow ? 0x2000 : 0);
        auto get = [&](u32 at, u32 at32) { return wow ? u64(*gp<u32>(teb + at32)) : *gp<u64>(teb + at); };
        const u64 base = get(0x08, 0x04), limit = get(0x10, 0x08);
        const u64 guaranteed = wow ? *gp<u32>(teb + 0xF78) : *gp<u32>(teb + 0x1748);  // SetThreadStackGuarantee
        MemInfo m;
        if (page >= limit || limit > base || !as.query(page, m)) continue;
        const u64 lowest = m.AllocationBase;  // the TEB's DeallocationStack is 0 in a fiber
        if (!as.query(limit, m) || m.AllocationBase != lowest || !as.clear_guard(page)) continue;
        auto commit = [&](u64 from, u64 to, u32 prot) {
            u64 size = to - from;
            return from >= to || nt_success(as.allocate(from, size, MEM_COMMIT, prot));
        };
        auto set_limit = [&](u64 v) { wow ? void(*gp<u32>(teb + 0x08) = u32(v)) : void(*gp<u64>(teb + 0x10) = v); };
        if (!commit(page + kPage, limit, PAGE_READWRITE)) return StackGrowth::None;  // guard pages that it jumped over
        const u64 guard = std::max<u64>(3 * kPage, align_up(guaranteed, kPage) + kPage), floor = lowest + kPage;
        if (page < floor + guard) {  // the rest is for the program to handle that
            commit(floor, page, PAGE_READWRITE);
            set_limit(std::min(floor, page));
            return StackGrowth::Overflow;
        }
        if (!commit(page - guard, page, PAGE_READWRITE | PAGE_GUARD)) return StackGrowth::None;
        set_limit(page);
        return StackGrowth::Done;
    }
    return StackGrowth::None;
}

// A program may hand a service an address where it has no memory. Windows answers with STATUS_ACCESS_VIOLATION, and the
// program goes on. The services here read and write such addresses directly, with locks held and objects half made, so
// they cannot be left in the middle: the access is passed over instead, as if there were zeros, the service comes to its
// end, and dispatch_syscall gives the answer. Exclusive and atomic accesses are not passed over.
static bool pass_over(ucontext_t* uc, u64 addr) {
    Thread* th = t_self;
    if (!th || !th->in_call.load() || th->bad_pointer >= 100000) return false;  // a service that does not end by itself
    auto& m = uc->uc_mcontext;
    const u32 w = *gp<u32>(m.pc), size = w >> 30, n = w >> 5 & 31, t = w & 31;
    const bool vector = w >> 26 & 1;
    i64 step = 0;  // what the address register moves by
    bool load = false;
    u32 t2 = 31;
    bool pair = false;
    if ((w & 0xFFFFFFE0) == 0xD50B7420) {  // DC ZVA, of memset
    } else if ((w & 0x3A000000) == 0x28000000) {  // LDP, STP
        load = w >> 22 & 1, pair = true, t2 = w >> 10 & 31;
        const u32 scale = vector ? 2 + size : 2 + (size >> 1);
        if (w >> 23 & 1) step = (static_cast<i64>(static_cast<u64>(w >> 15 & 0x7F) << 57) >> 57) * (i64{1} << scale);
    } else if ((w & 0x3B000000) == 0x39000000 || (w & 0x3B200000) == 0x38000000 || (w & 0x3B200C00) == 0x38200800) {
        const u32 opc = w >> 22 & 3;
        load = vector ? opc & 1 : opc != 0;
        if ((w & 0x3B200400) == 0x38000400) step = static_cast<i64>(static_cast<u64>(w >> 12 & 0x1FF) << 55) >> 55;
    } else if ((w & 0x3FBFFC00) == 0x089FFC00) {  // STLR, LDAR
        load = w >> 22 & 1;
    } else {
        return false;
    }
    if (load && vector) {
        auto* f = fpsimd_of(uc);
        if (!f) return false;
        f->vregs[t] = 0;
        if (pair) f->vregs[t2] = 0;
    } else if (load) {
        if (t != 31) m.regs[t] = 0;
        if (t2 != 31) m.regs[t2] = 0;
    }
    if (step) (n == 31 ? m.sp : m.regs[n]) += static_cast<u64>(step);
    if (!th->bad_pointer++)
        PN_INFO("[syscall] no memory at %llx, which a service was given (pc=%llx lr=%llx)", (unsigned long long)addr, (unsigned long long)m.pc, (unsigned long long)m.regs[30]);
    m.pc += 4;
    return true;
}

static void on_sigsys(int, siginfo_t* si, void* ucv);

static void on_fault(int sig, siginfo_t* si, void* ucv) {
    if (auto* at = static_cast<ucontext_t*>(ucv); g_untrapped && sig == SIGILL && !host_pc(at->uc_mcontext.pc) && is_service_call(*gp<u32>(at->uc_mcontext.pc))) {
        at->uc_mcontext.pc += 4;  // as after an svc
        return on_sigsys(sig, si, ucv);
    }
    ENTER_HOST();
    auto* uc = static_cast<ucontext_t*>(ucv);
    u64 pc = uc->uc_mcontext.pc;
    // Whether there is memory we know ourselves. si_code may be wrong: Android's Linux 5.10 says SEGV_MAPERR for every fault of a process
    // with several threads.
    const StackGrowth grown = sig == SIGSEGV ? grow_stack(reinterpret_cast<u64>(si->si_addr)) : StackGrowth::None;
    if (grown == StackGrowth::Done || (grown == StackGrowth::Overflow && host_pc(pc))) return;
    const u64 at = reinterpret_cast<u64>(si->si_addr);
    const bool write_stopped = (g_ec || g_wow) && sig == SIGSEGV && fault_esr(uc) >> 6 & 1;
    if (const auto why = write_stopped ? AddressSpace::get().stopped(at) : AddressSpace::Stopped::Other; why != AddressSpace::Stopped::Other) {
        if (why == AddressSpace::Stopped::Before) return;
        if (host_pc(pc)) return about_to_write(at, 1);
        if (t_self && t_self->writes_code) return AddressSpace::get().mark(at, 1, false);
        leave_piece(uc);
        leave_detour(uc, true);
        return raise_code_written(uc, at);
    }
    if (Stand* s = t_stand; s && (sig == SIGSEGV || sig == SIGBUS)) {
        s->sig = sig, s->code = si->si_code, s->addr = reinterpret_cast<u64>(si->si_addr);
        siglongjmp(s->back, 1);
    }
    if (sig == SIGSEGV && host_pc(pc) && pass_over(uc, reinterpret_cast<u64>(si->si_addr))) return;
    if (host_pc(pc) || !g_ntdll.KiUserExceptionDispatcher) dump_and_die(strsignal(sig), si, uc);
    leave_piece(uc);
    leave_detour(uc, true);
    pc = uc->uc_mcontext.pc;
    u64 addr = reinterpret_cast<u64>(si->si_addr);
    int code = si->si_code;
    bool stood = false;
    if ((g_ec || g_wow) && sig == SIGBUS && code == BUS_ADRALN && run_unaligned(uc)) return tell_translator(uc);
    if (sig == SIGILL) {
        Stand s;
        if (sigsetjmp(s.back, 0) == 0) {
            t_stand = &s;
            const bool done = run_atomic(uc);
            t_stand = nullptr;
            if (done && g_verbose >= 3) logf("[trap] an atomic instruction at %llx, from %llx", (unsigned long long)pc, (unsigned long long)uc->uc_mcontext.regs[30]);
            if (done || emulate_sysreg(uc)) return tell_translator(uc);
        } else {
            t_stand = nullptr;
            sig = s.sig, code = s.code, addr = s.addr, stood = true;
        }
    }

    ExceptionRecord rec{};
    rec.ExceptionAddress = pc;
    switch (sig) {
        case SIGSEGV:
        case SIGBUS: {
            if (grown == StackGrowth::Overflow) {
                rec.ExceptionCode = st::STACK_OVERFLOW;
            } else if (sig == SIGSEGV && AddressSpace::get().clear_guard(addr)) {
                rec.ExceptionCode = st::GUARD_PAGE_VIOLATION;
            } else if (sig == SIGBUS && code == BUS_ADRALN) {
                rec.ExceptionCode = st::DATATYPE_MISALIGNMENT;
            } else {
                rec.ExceptionCode = st::ACCESS_VIOLATION;
            }
            u64 esr = fault_esr(uc);
            u64 kind = addr == pc ? 8 : ((esr >> 6) & 1);  // execute, write, read
            if (stood) kind = !atomic_only_reads(*gp<u32>(pc));
            rec.NumberParameters = 2;
            rec.ExceptionInformation[0] = kind;
            rec.ExceptionInformation[1] = addr;
            if (g_verbose >= 1)
                logf("[exception] %s (%s %llx) at pc=%llx",
                     rec.ExceptionCode == st::DATATYPE_MISALIGNMENT ? "unaligned" : "access violation",
                     kind == 1 ? "write" : kind == 8 ? "execute" : "read", (unsigned long long)addr, (unsigned long long)pc);
            if (g_verbose >= 1) {
                MemInfo m;
                if (kind != 8 && AddressSpace::get().query(addr & ~0xFFFull, m))
                    logf("[exception]   there: %s from %llx, %llx bytes, protection %x, of %llx", m.State == MEM_COMMIT ? "memory" : m.State == MEM_RESERVE ? "reserved" : "nothing",
                         (unsigned long long)m.BaseAddress, (unsigned long long)m.RegionSize, m.Protect, (unsigned long long)m.AllocationBase);
            }
            if (g_verbose >= 2) dump_state(uc, addr);
            break;
        }
        case SIGILL:
            // mrs xN, CurrentEL: Windows answers 0. Its own libraries ask as they start, and would handle the exception, but
            // a program that hears of every exception first, such as Java, takes it for its end.
            if (AddressSpace::get().readable(pc, 4) && (*gp<u32>(pc) & ~31u) == 0xD5384240) {
                if (const u32 r = *gp<u32>(pc) & 31; r != 31) uc->uc_mcontext.regs[r] = 0;
                uc->uc_mcontext.pc += 4;
                return;
            }
            rec.ExceptionCode = st::ILLEGAL_INSTRUCTION;
            if (g_verbose >= 2 && AddressSpace::get().readable(pc, 4))
                logf("[exception] illegal instruction %08x at pc=%llx", *gp<u32>(pc), (unsigned long long)pc);
            break;
        case SIGFPE:
            rec.ExceptionCode = st::INTEGER_DIVIDE_BY_ZERO;
            break;
        case SIGTRAP: {
            if (debug_breakpoint(uc)) return;
            u32 insn = *gp<u32>(pc);
            u32 imm = (insn & 0xFFE0001F) == 0xD4200000 ? (insn >> 5) & 0xFFFF : 0;
            if (imm == 0xF003) {  // __fastfail(code in x0)
                logf("[fastfail] code %llu at pc=%llx on thread %d", (unsigned long long)uc->uc_mcontext.regs[0],
                     (unsigned long long)pc, (int)gettid());
                dump_state(uc, 0);
                exit_process(0xC0000409);
            }
            if (imm == 0xF004) {
                rec.ExceptionCode = st::INTEGER_DIVIDE_BY_ZERO;
                uc->uc_mcontext.pc += 4;
                // Windows' own libraries divide by what they learn of the processor (#461).
                PN_INFO("[exception] divided by zero on processor %d, whose counter has %llu Hz", sched_getcpu(), (unsigned long long)counter_frequency());
            } else if (imm == 0xF002) {
                rec.ExceptionCode = 0xC0000420;  // STATUS_ASSERTION_FAILURE
            } else if ((g_ec || g_wow) && imm >= 0xF800 && imm <= 0xF803) {
                if (run_split_lock(uc, imm & 3)) return tell_translator(uc);
                rec.ExceptionCode = st::ACCESS_VIOLATION;
                rec.NumberParameters = 2;
                rec.ExceptionInformation[0] = 1;
                rec.ExceptionInformation[1] = uc->uc_mcontext.regs[0];
            } else if ((g_ec || g_wow) && imm != 0xF000) {  // the translator has some of its own, which are no breakpoints
                rec.ExceptionCode = st::ILLEGAL_INSTRUCTION;
            } else {
                rec.ExceptionCode = st::BREAKPOINT;
                rec.NumberParameters = 1;
            }
            if (g_verbose >= 1) logf("[exception] brk #0x%x at pc=%llx", imm, (unsigned long long)pc);
            break;
        }
    }
    raise_exception(uc, rec);
}

// ---- user-mode callbacks ------------------------------------------------------------------

struct Thread::Callout {
    sigjmp_buf back;
    std::vector<u8> out;
    NTSTATUS status = 0;
};

constexpr size_t kAltStack = 512 * 1024;

// Linux before 4.7 has no SS_AUTODISARM, and does not let a handler change the stack that it runs on. All it looks at for
// that is the stack pointer, so this has it point elsewhere for the call: to where no stack ever is. Nothing is written
// there, as no signal can come meanwhile.
static int set_signal_stack_old(const stack_t& ss) {
    sigset_t all, before;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &before);
    register long x0 __asm__("x0") = reinterpret_cast<long>(&ss);
    register long x1 __asm__("x1") = 0;
    register long x8 __asm__("x8") = SYS_sigaltstack;
    register u64 nowhere __asm__("x9") = 16;
    __asm__ volatile("mov x10, sp\n mov sp, x9\n svc #0\n mov sp, x10"
                     : "+r"(x0) : "r"(x1), "r"(x8), "r"(nowhere) : "x10", "memory", "cc");
    const long r = x0;
    pthread_sigmask(SIG_SETMASK, &before, nullptr);
    if (r < 0) errno = static_cast<int>(-r);
    return r < 0 ? -1 : 0;
}

static void set_signal_stack(void* p) {
    static std::atomic<bool> old{pretend_old_linux()};
    stack_t ss{};
    ss.ss_sp = p;
    ss.ss_size = kAltStack;
    ss.ss_flags = SS_AUTODISARM;
    if (!old && sigaltstack(&ss, nullptr) == 0) return;
    if (!old && errno != EINVAL) fatal("sigaltstack: %s", strerror(errno));
    old = true;
    ss.ss_flags = 0;
    if (set_signal_stack_old(ss) != 0) fatal("sigaltstack: %s", strerror(errno));
}

NTSTATUS user_callback(Call& c, u32 api, const void* in, u32 len, std::vector<u8>* out) {
    Thread* th = c.th;
    if (!th || !g_ntdll.KiUserCallbackDispatcher) return st::NOT_SUPPORTED;
    size_t depth = th->callouts.size();
    if (depth >= 64) return st::STACK_OVERFLOW;
    // Signals land on the stack for the next depth while the callback runs. The handler
    // that is running now was entered with its stack disarmed (SS_AUTODISARM), which is
    // what lets us register another; its sigreturn brings its own back.
    while (th->callout_stacks.size() <= depth) {
        void* p = mmap(nullptr, kAltStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return st::NO_MEMORY;
        th->callout_stacks.push_back(p);
    }
    u64 sp = align_down(c.sp() - 0x100 - align_up(len, 16), 16);
    if (!AddressSpace::get().writable(sp, 0x100 + len)) return st::STACK_OVERFLOW;
    u64 buf = sp + 0x20;
    if (len) std::memcpy(gp<void>(buf), in, len);
    *gp<u64>(sp) = buf;      // KiUserCallbackDispatcher reads InputBuffer, InputLength, ApiNumber
    *gp<u32>(sp + 8) = len;
    *gp<u32>(sp + 12) = api;

    Thread::Callout co;
    th->callouts.push_back(&co);
    u32 locked = win32k::user_unlock_all();  // user code runs without the user lock
    ucontext_t* call = th->in_call.exchange(nullptr);  // it is in its program for as long
    if (sigsetjmp(co.back, 1) == 0) {
        set_signal_stack(th->callout_stacks[depth]);
        u64 regs[33] = {};
        regs[18] = th->teb;
        regs[29] = c.x(29);
        regs[31] = sp;
        regs[32] = g_ntdll.KiUserCallbackDispatcher;
        pn_enter(regs);
    }
    ENTER_HOST();
    th->in_call.store(call);
    win32k::user_relock(locked);
    th->callouts.pop_back();
    if (out) *out = std::move(co.out);
    return co.status;
}

// The return address of a guest_call: hands x0 back through NtCallbackReturn.
static u64 guest_return_stub() {
    static u64 stub = [] {
        u64 base = 0, size = kPage;
        auto& as = AddressSpace::get();
        if (!nt_success(as.allocate(base, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)))
            fatal("no memory for the guest call stub");
        u32* p = gp<u32>(base);
        p[0] = 0xF81F0FE0;  // str x0, [sp, #-16]!
        p[1] = 0x910003E0;  // mov x0, sp
        p[2] = 0xD2800101;  // mov x1, #8
        p[3] = 0xD2800002;  // mov x2, #0
        p[4] = (g_untrapped ? kHvc : kSvc) | syscall_number("NtCallbackReturn") << 5;  // svc. Not read from ntdll: programs put hooks there
        p[5] = 0xD4200000;  // brk #0
        // An x64 function returns to p[7], with its result in rax. The translator only goes back to what follows a call.
        p[6] = 0xD63F0200;  // blr x16
        p[7] = 0xAA0803E0;  // mov x0, x8
        p[8] = 0x17FFFFF8;  // b to the first
        u32 old = 0;
        as.protect(base, size, PAGE_EXECUTE_READ, old);
        ec_mark(base, size, true);
        __builtin___clear_cache(gp<char>(base), gp<char>(base + 36));
        return base;
    }();
    return stub;
}

u64 guest_call(Call& c, u64 fn, std::initializer_list<u64> args) {
    Thread* th = c.th;
    if (!th || !fn) return 0;
    size_t depth = th->callouts.size();
    if (depth >= 64) return 0;
    while (th->callout_stacks.size() <= depth) {
        void* p = mmap(nullptr, kAltStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return 0;
        th->callout_stacks.push_back(p);
    }
    u64 sp = align_down(c.sp() - 0x100, 16);
    u64 ret = guest_return_stub();
    Thread::Callout co;
    th->callouts.push_back(&co);
    u32 locked = win32k::user_unlock_all();  // user code runs without the user lock
    if (sigsetjmp(co.back, 1) == 0) {
        set_signal_stack(th->callout_stacks[depth]);
        u64 regs[33] = {};
        int i = 0;
        for (u64 a : args) if (i < 8) regs[i++] = a;
        regs[18] = th->teb;
        regs[29] = c.x(29);
        regs[30] = ret;
        regs[31] = sp;
        regs[32] = fn;
        if (!ec_native(fn)) {  // the translator goes there, with the first four arguments in the same registers
            sp -= 0x30;        // room for them on the stack, and the return address
            *gp<u64>(sp + 8) = ret + 7 * 4;
            Context ctx;
            std::memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_FULL;
            std::memcpy(ctx.X, regs, sizeof ctx.X);
            ctx.Sp = sp + 8;
            ctx.Pc = fn;
            sp -= sizeof ctx;
            std::memcpy(gp<void>(sp), &ctx, sizeof ctx);
            regs[31] = sp;
            regs[32] = g_ntdll.KiUserEmulationDispatcher;
        }
        pn_enter(regs);
    }
    ENTER_HOST();
    win32k::user_relock(locked);
    th->callouts.pop_back();
    u64 r = 0;
    if (co.out.size() >= 8) std::memcpy(&r, co.out.data(), 8);
    return r;
}

NTSYS(NtCallbackReturn) {
    Thread* th = c.th;
    if (!th || th->callouts.empty()) return st::NO_CALLBACK_ACTIVE;
    Thread::Callout* co = th->callouts.back();
    u64 p = c.arg(0);
    u32 n = c.arg32(1);
    co->status = static_cast<NTSTATUS>(c.arg32(2));
    if (p && n && AddressSpace::get().readable(p, n)) co->out.assign(gp<u8>(p), gp<u8>(p) + n);
    siglongjmp(co->back, 1);
}

extern "C" char __executable_start;

// Where this thread is in the kernel's own code, as offsets for llvm-symbolizer. Sent by a
// thread that waits too long for a lock this one holds.
// Runs in a signal handler, on a thread that may hold any lock: it takes none and allocates nothing.
void log_own_stack(ucontext_t* uc) {
    char out[26 * 18];
    int n = 0;
    auto add = [&](u64 a) {
        a = (a & 0xFFFFFFFFFFull) - (reinterpret_cast<u64>(&__executable_start) & 0xFFFFFFFFFFull);
        n += std::snprintf(out + n, sizeof out - n, " %llx", static_cast<unsigned long long>(a));
    };
    add(uc->uc_mcontext.pc);
    add(uc->uc_mcontext.regs[30]);
    u64 fp = uc->uc_mcontext.regs[29];
    for (int i = 0; i < 24 && fp && !(fp & 7); ++i) {
        u64 frame[2];
        iovec to{frame, sizeof frame}, from{reinterpret_cast<void*>(fp), sizeof frame};
        if (process_vm_readv(getpid(), &to, 1, &from, 1, 0) != static_cast<ssize_t>(sizeof frame)) break;
        add(frame[1]);
        if (frame[0] <= fp) break;
        fp = frame[0];
    }
    logf("[session] thread %d is at%s", gettid(), out);
}

// ---- the end of the process ---------------------------------------------------------------

static std::atomic<int> g_stop_seen{0};
static bool stopped() {
    u64 by = process().exiting.load(std::memory_order_relaxed);
    return by && t_self && t_self->tid != by;
}
[[noreturn]] static void park() {
    for (;;) pause();
}

void stop_other_threads() {
    u64 none = 0;
    if (!process().exiting.compare_exchange_strong(none, t_self->tid) && none != t_self->tid) park();
    int asked = 0;
    auto all = live_threads();
    for (auto& th : all)
        if (th.get() != t_self && !th->remote && syscall(SYS_tkill, static_cast<pid_t>(th->tid / 8), SIGUSR1) == 0) ++asked;
    for (int i = 0; i < 200 && g_stop_seen.load() < asked; ++i) usleep(500);
    for (auto& th : all) {
        if (th.get() == t_self || th->remote) continue;
        ke::thread_ended(th->tid);
        std::lock_guard lk(wait_mutex());
        th->exit_status = process().exit_status;
        th->exited = true;
        wake_waiters();
    }
}

// ---- threads that others suspend, look at and terminate --------------------------------------

static void merge_context(const Context& from, Context& to) {
    u32 fl = from.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER) std::memcpy(to.X, from.X, 29 * sizeof(u64));
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        to.X[29] = from.X[29];
        to.X[30] = from.X[30];
        to.Sp = from.Sp;
        to.Pc = from.Pc;
        to.Cpsr = from.Cpsr;
    }
    const bool all = (fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
    if (all || (fl & CONTEXT_FLOATING_POINT_X64) == CONTEXT_FLOATING_POINT_X64) {
        std::memcpy(to.V, from.V, all ? sizeof to.V : sizeof to.V / 2);
        to.Fpcr = from.Fpcr;
        to.Fpsr = from.Fpsr;
    }
}

// wait_mutex() held.
static void update_control(Thread& th) { th.control.store(th.suspend_count > 0 || th.ending || th.set_context ? 1 : 0); }

// ---- threads in x64 code ------------------------------------------------------------------
// While a thread is in translated code, only the translator knows its x64 registers. Windows' interface for this is in the
// thread's CHPEV2_CPUAREA_INFO (ntdll's public type information): who wants to stop such a thread writes 1 to its doorbell.
// The translator then goes on to an x64 instruction it can stop at, and asks the kernel with NtContinue to go on there.
static u32* doorbell(const Thread& th) {
    const u64 area = g_ec && th.teb ? *gp<u64>(th.teb + kTebChpeV2CpuAreaInfo) : 0;
    return area ? *gp<u32*>(area + 0x20) : nullptr;
}

// The thread is in translated code, or in the translator, where it may hold locks: not a place to stop it.
static bool translating(const Thread& th, const ucontext_t* uc) {
    if (!doorbell(th) || !ec_native(uc->uc_mcontext.pc)) return false;
    auto ours = [](u64 at) { return at >= g_translator && at < g_translator_end; };
    const bool entering = uc->uc_mcontext.pc - g_ntdll.KiUserEmulationDispatcher < 0x40;
    return *gp<u8>(*gp<u64>(th.teb + kTebChpeV2CpuAreaInfo)) || entering || ours(uc->uc_mcontext.pc) || ours(uc->uc_mcontext.regs[30]);
}

// This thread is about to run its program again at uc: what others asked for happens first.
static void obey(Thread* th, ucontext_t* uc) {
    {
        std::unique_lock lk(wait_mutex());
        if (g_ec && uc->uc_mcontext.pc == g_ntdll.KiUserEmulationDispatcher) {  // on its way there: still where it was
            Context ctx;
            std::memcpy(&ctx, gp<void>(uc->uc_mcontext.sp), sizeof ctx);
            context_to_uc(ctx, uc);
        }
        if (translating(*th, uc) && ++th->rings < (th->ending ? 80 : 500)) {  // who wants it to stop asks again soon
            __atomic_store_n(doorbell(*th), 1, __ATOMIC_SEQ_CST);
            return;
        }
        th->halted = uc;
        wait_cv().notify_all();
        while (th->suspend_count > 0 && !th->ending) wait_cv().wait(lk);
        th->halted = nullptr;
        if (th->set_context) {
            u64 x18 = uc->uc_mcontext.regs[18];
            context_to_uc(*th->set_context, uc);
            uc->uc_mcontext.regs[18] = x18;
            th->set_context.reset();
        }
        if (u32* bell = doorbell(*th); bell && *bell) __atomic_store_n(bell, 0, __ATOMIC_SEQ_CST);
        th->rings = 0;
        update_control(*th);
    }
    if (th->ending) exit_current_thread(th->ending_status);
}

// Until the thread is where it cannot run its program any more. wait_mutex() held; false if it did not get there.
static bool stop_thread(Thread& th, std::unique_lock<std::mutex>& lk, int ms) {
    for (int i = 0; i < ms; ++i) {
        // A thread that is suspended from the start has not registered a context yet.
        const ucontext_t* call = th.in_call.load();
        if (th.exited || th.halted || (call && !translating(th, call)) || !th.started) return true;
        // Between two system calls: the signal finds it in its program, or misses and is sent again.
        syscall(SYS_tkill, static_cast<pid_t>(th.tid / 8), SIGUSR1);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    return th.exited || th.halted || th.in_call.load();
}

NTSTATUS suspend_thread(Thread& th, u32& previous) {
    std::unique_lock lk(wait_mutex());
    if (th.exited || th.ending) return st::THREAD_IS_TERMINATING;
    previous = static_cast<u32>(th.suspend_count);
    if (th.suspend_count >= 127) return st::SUSPEND_COUNT_EXCEEDED;
    ++th.suspend_count;
    update_control(th);
    // The caller itself stops at the end of this call.
    if (&th != t_self && !stop_thread(th, lk, 1000)) PN_INFO("[thread] %llu does not stop", (unsigned long long)th.tid);
    return st::SUCCESS;
}

NTSTATUS resume_thread(Thread& th, u32& previous) {
    std::lock_guard lk(wait_mutex());
    previous = static_cast<u32>(th.suspend_count);
    if (th.suspend_count > 0 && --th.suspend_count == 0) {
        update_control(th);
        if (u32* bell = doorbell(th); bell && !th.halted) __atomic_store_n(bell, 0, __ATOMIC_SEQ_CST);  // it did not get there
        wake_waiters();
    }
    return st::SUCCESS;
}

static bool current_context(Thread& th, Context& out) {
    const ucontext_t* uc = th.halted ? th.halted : th.in_call.load();
    if (uc) context_from_uc(uc, out);
    else if (!th.started) out = th.first;
    else return false;
    if (th.set_context) merge_context(*th.set_context, out);
    out.X[18] = th.teb;
    return true;
}

// The registers of a thread that runs are what they were at some moment, as on Windows.
NTSTATUS thread_context(Thread& th, Context& out) {
    std::unique_lock lk(wait_mutex());
    if (th.exited) return st::THREAD_IS_TERMINATING;
    bool running = th.suspend_count == 0;
    if (running) ++th.suspend_count, update_control(th);
    bool ok = stop_thread(th, lk, 1000) && current_context(th, out);
    if (running && --th.suspend_count == 0) {
        update_control(th);
        if (u32* bell = doorbell(th); bell && !th.halted) __atomic_store_n(bell, 0, __ATOMIC_SEQ_CST);  // it did not get there
        wake_waiters();
    }
    return ok ? st::SUCCESS : st::UNSUCCESSFUL;
}

NTSTATUS set_thread_context(Thread& th, const Context& in) {
    Context now;
    if (NTSTATUS s = thread_context(th, now); !nt_success(s)) return s;
    std::lock_guard lk(wait_mutex());
    if (!th.set_context) {
        th.set_context = std::make_unique<Context>();
        std::memset(th.set_context.get(), 0, sizeof(Context));
        th.set_context->ContextFlags = CONTEXT_FULL;
        merge_context(now, *th.set_context);
    }
    merge_context(in, *th.set_context);
    update_control(th);
    return st::SUCCESS;
}

void terminate_thread(const std::shared_ptr<Thread>& th, u32 status) {
    std::unique_lock lk(wait_mutex());
    if (th->exited || th->ending) return;
    th->ending = true;
    th->ending_status = status;
    update_control(*th);
    wake_waiters();
    for (int i = 0; i < 100 && !th->exited; ++i) {
        if (!th->in_call.load()) syscall(SYS_tkill, static_cast<pid_t>(th->tid / 8), SIGUSR1);
        wait_cv().wait_for(lk, std::chrono::milliseconds(1));
    }
    if (th->exited) return;
    // It is in a system call that nothing ends. It stays there and never returns to its program.
    th->exit_status = status;
    th->exited = true;
    wake_waiters();
    lk.unlock();
    ke::thread_ended(th->tid);
}

// Where the test in install_seccomp() makes a system call; 0 once it was seen.
static volatile u64 g_probe;

static void on_sigsys(int, siginfo_t* si, void* ucv) {
    ENTER_HOST();
    auto* uc = static_cast<ucontext_t*>(ucv);
    if (g_probe && uc->uc_mcontext.pc == g_probe) {
        g_probe = 0;
        return;
    }
    if (t_self) t_self->in_call.store(uc);
    u64 pc = uc->uc_mcontext.pc;
    u32 insn = *gp<u32>(pc - 4);
    if (!is_service_call(insn)) dump_and_die("unexpected system call", si, uc);
    if (g_untrapped && (insn & 0xFFE0001F) == kSvc) {  // it came here by chance
        static std::atomic<int> told;
        if (told++ < 5) logf("[trap] a system call that was not replaced, at %llx", (unsigned long long)(pc - 4));
    }
    Call c{uc, t_self};
    dispatch_syscall((insn >> 5) & 0xFFFF, c);
    if (stopped()) park();
    if (Thread* th = t_self) {
        // Whoever suspends it takes in_call for a sign that it will look here.
        th->in_call.store(nullptr);
        if (th->control.load()) obey(th, uc);
        tell_translator(uc);
        to_emulator(uc);
    }
}

static void on_stop(int, siginfo_t*, void* ucv) {
    ENTER_HOST();
    auto* uc = static_cast<ucontext_t*>(ucv);
    bool in_program = !host_pc(uc->uc_mcontext.pc);
    if (process().exiting.load(std::memory_order_relaxed)) g_stop_seen.fetch_add(1);
    if (!in_program) return;
    leave_piece(uc);
    leave_detour(uc, false);
    if (stopped()) park();
    if (t_self && t_self->control.load()) obey(t_self, uc), to_emulator(uc);
}

// ---- seccomp ------------------------------------------------------------------------------

// Does the filter see calls with any number? The Android side of newer Huawei tablets answers those that it has none for with ENOSYS,
// before the filter, and Windows' own calls have whatever is in x8 (#471).
static bool untrapped() {
    void* page = mmap(nullptr, kPage, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return false;
    const u32 code[] = {0xAA0003E8, kSvc, 0xD65F03C0};  // mov x8, x0; svc #0; ret
    std::memcpy(page, code, sizeof code);
    bool missed = false;
    if (mprotect(page, kPage, PROT_READ | PROT_EXEC) == 0) {
        __builtin___clear_cache(static_cast<char*>(page), static_cast<char*>(page) + sizeof code);
        for (u64 number : {0x5000ull, 0x12345678ull, 0x20FB8DEA00ull}) {
            g_probe = reinterpret_cast<u64>(page) + 8;
            reinterpret_cast<u64 (*)(u64)>(page)(number);
            missed |= g_probe != 0;
        }
        g_probe = 0;
    }
    munmap(page, kPage);
    return missed;
}

static void install_seccomp() {
    FILE* f = std::fopen("/proc/self/maps", "re");
    if (!f) fatal("cannot read /proc/self/maps");
    char line[512];
    while (std::fgets(line, sizeof(line), f)) {
        unsigned long long a, b;
        char perms[8] = {};
        if (std::sscanf(line, "%llx-%llx %7s", &a, &b, perms) == 3 && perms[2] == 'x') g_host_text.emplace_back(a, b);
    }
    std::fclose(f);

    // Split ranges so each lies within one 4 GiB window; BPF compares 32 bits at a time.
    std::vector<std::pair<u64, u64>> parts;
    for (auto [a, b] : g_host_text) {
        while (a < b) {
            u64 win_end = (a | 0xFFFFFFFFull) + 1;
            u64 e = std::min(b, win_end);
            parts.emplace_back(a, e);
            a = e;
        }
    }
    constexpr u32 kIpLo = offsetof(seccomp_data, instruction_pointer);
    constexpr u32 kIpHi = kIpLo + 4;
    std::vector<sock_filter> prog;
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0));
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpHi));
    for (auto [a, e] : parts) {
        u32 hi = static_cast<u32>(a >> 32);
        u32 lo = static_cast<u32>(a);
        u32 last = static_cast<u32>(e - 1);
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 0, 5));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpLo));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 2));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, last, 1, 0));
        prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpHi));
    }
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));

    sock_fprog fp{static_cast<unsigned short>(prog.size()), prog.data()};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) fatal("PR_SET_NO_NEW_PRIVS failed");
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &fp) != 0) fatal("seccomp filter rejected: %s", strerror(errno));
    PN_INFO("[trap] seccomp active: %zu host code ranges pass, every other svc traps", g_host_text.size());
    g_untrapped = untrapped();
    if (g_untrapped) PN_INFO("[trap] this Linux does not pass every svc to the filter: Windows' DLLs get another instruction");
    if (std::getenv("POCKETNT_UNTRAPPED")) g_untrapped = true;  // for tests
}

// Without the handler the question where a thread is would end its process.
void trap_report_init() {
    struct sigaction sa{};
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = [](int, siginfo_t*, void* uc) {
        int e = errno;
        log_own_stack(static_cast<ucontext_t*>(uc));
        errno = e;
    };
    sigaction(SIGUSR2, &sa, nullptr);
}

void trap_init() {
    struct sigaction sa{};
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = on_sigsys;
    sigaction(SIGSYS, &sa, nullptr);
    trap_report_init();
    sa.sa_sigaction = on_stop;
    sa.sa_flags |= SA_RESTART;
    sigaction(SIGUSR1, &sa, nullptr);
    sa.sa_flags &= ~SA_RESTART;
    sa.sa_sigaction = on_fault;
    for (int s : {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE}) sigaction(s, &sa, nullptr);
    install_seccomp();
}

void trap_thread_init(Thread* th) {
    void* p = mmap(nullptr, kAltStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) fatal("no memory for a signal stack");
    set_signal_stack(p);
    th->altstack = p;
    sigset_t all;
    sigemptyset(&all);
    pthread_sigmask(SIG_SETMASK, &all, nullptr);
}

// ---- threads -----------------------------------------------------------------------------

static std::mutex g_threads_mu;
static std::unordered_map<u64, std::weak_ptr<Thread>> g_threads;

void register_thread(const std::shared_ptr<Thread>& th) {
    std::lock_guard lk(g_threads_mu);
    g_threads[th->tid] = th;
}

void unregister_thread(Thread* th) {
    std::lock_guard lk(g_threads_mu);
    g_threads.erase(th->tid);
}

std::shared_ptr<Thread> find_thread(u64 tid) {
    std::lock_guard lk(g_threads_mu);
    auto it = g_threads.find(tid);
    return it == g_threads.end() ? nullptr : it->second.lock();
}

std::vector<std::shared_ptr<Thread>> live_threads() {
    std::vector<std::shared_ptr<Thread>> out;
    {
        std::lock_guard lk(g_threads_mu);
        for (auto& [tid, w] : g_threads)
            if (auto t = w.lock()) out.push_back(std::move(t));
    }
    std::sort(out.begin(), out.end(), [](auto& a, auto& b) { return a->tid < b->tid; });
    return out;
}

size_t live_thread_count() {
    std::lock_guard lk(g_threads_mu);
    return g_threads.size();
}

u64 next_client_id() {
    static std::atomic<u64> next{0x100};
    return next.fetch_add(4);
}

[[noreturn]] void run_initial_thread(Thread* th, const Context& ctx) {
    t_self = th;
    trap_thread_init(th);
    // The thread starts in LdrInitializeThunk with a CONTEXT on its stack that NtContinue
    // later resumes at RtlUserThreadStart.
    u64 sp = align_down(ctx.Sp - sizeof(Context), 16);
    std::memcpy(gp<void>(sp), &ctx, sizeof(Context));
    if (sigsetjmp(th->exit_jmp, 1) == 0) {
        u64 regs[33] = {};
        regs[0] = sp;
        regs[1] = g_ntdll.base;  // LdrInitializeThunk(Context, NtdllBase)
        regs[18] = th->teb;
        regs[31] = sp;
        regs[32] = g_ntdll.LdrInitializeThunk;
        pn_enter(regs);
    }
    // NtTerminateThread jumped back here.
    if (th->win32) win32k::thread_gone(static_cast<u32>(th->tid));
    power_thread_gone(*th);
    unregister_thread(th);
    ke::thread_ended(th->tid);
    {
        std::lock_guard lk(wait_mutex());
        th->exited = true;
        wake_waiters();
    }
    // Linux shows a process whose main thread has ended as dead, though the rest of it lives on:
    // that thread stays, asleep.
    bool main_thread = gettid() == getpid();
    if (main_thread) {
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, nullptr);
    }
    stack_t ss{};
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, nullptr);
    munmap(th->altstack, kAltStack);
    for (void* s : th->callout_stacks) munmap(s, kAltStack);
    u64 b = th->stack_alloc, z = 0;
    if (b) AddressSpace::get().free(b, z, MEM_RELEASE);
    if (g_ec) {  // what the translator had for it, its stack too
        u64 area;
        {
            std::lock_guard lk(wait_mutex());  // for who looks for the doorbell
            area = std::exchange(*gp<u64>(th->teb + kTebChpeV2CpuAreaInfo), 0);
        }
        if (area) AddressSpace::get().free(area, z = 0, MEM_RELEASE);
    }
    while (main_thread) pause();
    pthread_exit(nullptr);
}

void exit_current_thread(u32 status) {
    Thread* th = t_self;
    if (!th) exit_process(status);
    th->exit_status = status;
    siglongjmp(th->exit_jmp, 1);
}

void exit_process(u32 status) {
    if (t_self) stop_other_threads();
    {
        std::lock_guard lk(wait_mutex());
        process().exit_status = status;
        wake_waiters();
    }
    PN_INFO("[process] exit status 0x%x", status);
    win32k::leaving();
    win32k::process_gone(static_cast<u32>(getpid()) * 8);
    release_files();
    ke::detach(status);
    console_shutdown();
    child_report_exit(status);
    win32k::last_thread();
    _exit(static_cast<int>(status & 0xFF ? status & 0xFF : (status ? 1 : 0)));
}

namespace {
struct StartInfo {
    std::shared_ptr<Thread> th;
    Context ctx;
    sem_t started;
    bool suspended;
};
}  // namespace

static void* host_thread_main(void* p) {
    auto* si = static_cast<StartInfo*>(p);
    std::shared_ptr<Thread> th = si->th;
    Context ctx = si->ctx;
    bool suspended = si->suspended;
    // Thread ids come from the host thread id, so they are unique across processes.
    th->tid = static_cast<u64>(gettid()) * 8 + 4;
    *gp<u64>(th->teb + 0x48) = th->tid;   // ClientId.UniqueThread
    *gp<u64>(th->teb + 0x7E0) = th->tid;  // RealClientId.UniqueThread
    if (g_wow) for (u32 at : {0x24, 0x6B8}) *gp<u32>(th->teb + kWowTeb + at) = static_cast<u32>(th->tid);  // the same two
    register_thread(th);
    sem_post(&si->started);
    if (suspended) {
        std::unique_lock lk(wait_mutex());
        wait_cv().wait(lk, [&] { return th->suspend_count == 0 || th->exited || th->ending; });
    }
    {
        std::lock_guard lk(wait_mutex());
        if (th->set_context) merge_context(*th->set_context, ctx), th->set_context.reset();
        th->started = true;
        update_control(*th);
    }
    run_initial_thread(th.get(), ctx);
}

NTSTATUS create_thread(u64 start, u64 param, bool suspended, u64 reserve, u64 commit, std::shared_ptr<Thread>& out) {
    auto th = std::make_shared<Thread>();
    th->start = start;
    th->param = param;
    th->suspend_count = suspended ? 1 : 0;
    NTSTATUS s = setup_thread_memory(th.get(), reserve, commit);
    if (!nt_success(s)) return s;
    StartInfo si;
    si.th = th;
    update_control(*th);
    std::memset(&si.ctx, 0, sizeof(Context));
    si.ctx.ContextFlags = CONTEXT_FULL;
    si.ctx.Pc = g_ntdll.RtlUserThreadStart;
    si.ctx.X[0] = start;
    si.ctx.X[1] = param;
    si.ctx.X[18] = th->teb;
    si.ctx.Sp = th->stack_base;
    si.ctx.Fpcr = 0;
    si.suspended = suspended;
    th->first = si.ctx;
    th->started = false;
    sem_init(&si.started, 0, 0);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    pthread_t t;
    int rc = pthread_create(&t, &attr, host_thread_main, &si);
    pthread_attr_destroy(&attr);
    if (rc != 0) return st::INSUFFICIENT_RESOURCES;
    sem_wait(&si.started);
    sem_destroy(&si.started);
    out = th;
    return st::SUCCESS;
}

}  // namespace pn
