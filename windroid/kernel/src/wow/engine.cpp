// The 32-bit processor. wowarmhw.dll loads the 32-bit registers into w0..w17 and q0..q15 and executes `svc #0xffff`;
// Windows' kernel goes on in AArch32 from there, and comes back behind the svc with the registers as they are when the
// program calls a service. Here the code is translated meanwhile (third_party/dynarmic).
//
// A thread needs a translator only while it runs 32-bit code, and there are as many as threads that did so at one
// moment. The first one that is free is taken, so most of the time one of them has all the code. Each translates for
// itself, so that another one costs seconds in a large program: once there is one for every core, a thread waits for one
// to be given back. Not for long, since the one that has it may be spinning until this thread does something.
//
// To the rest of the kernel a thread in here is in its program: it holds nothing of the session, and whoever ends the
// process does not wait for it.
#include <dynarmic/interface/A32/a32.h>
#include <dynarmic/interface/A32/config.h>
#include <dynarmic/interface/A32/coprocessor.h>
#include <dynarmic/interface/A32/pocketnt.h>
#include <asm/hwcap.h>
#include <linux/futex.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <optional>

#include "../calls.hpp"
#include "../debug.hpp"
#include "../image.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "wow.hpp"

extern "C" {
extern const char pn_guest_access[], pn_guest_access_end[], pn_guest_access_failed[];
uint32_t pn_guest_read32(uint64_t address);
}

namespace pn::wow {

namespace jit = Dynarmic::A32;
using Dynarmic::HaltReason;

namespace {

// ---- which code has been translated ----

// A bit for every page below 4 GB that a translator has read code from. It is set before the code is read, and taken
// away before the translators are told to forget the page.
std::atomic<u64> g_code_pages[(1u << 20) / 64];
std::atomic<u32> g_code_changes{0};

struct Cpu;

// Bytes of code for each translator: address space, its memory is used as it fills up. When it is full all of it goes, and
// a large program then translates most of it again: with 32 MB that was half of the work. 128 MB is the most there can be,
// the reach of a branch. POCKETNT_WOWCACHE=MB, from 5, makes it smaller, to test what happens then.
const size_t kCodeCache = [] {
    const char* wish = std::getenv("POCKETNT_WOWCACHE");
    return static_cast<size_t>(std::clamp(wish ? std::atoi(wish) : 128, 5, 128)) << 20;
}();

// The thread's stay in 32-bit code. The signal handlers write here.
struct Stay {
    Cpu* cpu = nullptr;
    std::atomic<bool> stop{false};  // somebody wants to stop this thread
    bool ends = false;              // because the process ends
    bool faulted = false;           // an access of the program's went wrong: rec
    bool no_code = false;           // the kernel's read of the program's code did
    bool raised = false;            // an instruction at `pc` that ends translated code
    jit::Exception exception{};
    u8 it = 0;                      // its IT state
    u32 pc = 0;
    ExceptionRecord rec{};
};
thread_local Stay* t_stay = nullptr;
std::atomic<u64> g_entry{0};

// ---- the translator's view of the program ----

struct Memory final : jit::UserCallbacks {
    Cpu* cpu = nullptr;
    u32 page = ~0u, changes = 0;  // the last page that code was read from

    std::optional<u32> MemoryReadCode(u32 at) override;
    // Translated code reads and writes memory itself, and is left if that faults (fault()).
    [[noreturn]] static void never() { fatal("[wow64] translated code asks for a memory access"); }
    u8 MemoryRead8(u32) override { never(); }
    u16 MemoryRead16(u32) override { never(); }
    u32 MemoryRead32(u32) override { never(); }
    u64 MemoryRead64(u32) override { never(); }
    void MemoryWrite8(u32, u8) override { never(); }
    void MemoryWrite16(u32, u16) override { never(); }
    void MemoryWrite32(u32, u32) override { never(); }
    void MemoryWrite64(u32, u64) override { never(); }
    void InterpreterFallback(u32 pc, size_t) override { fatal("[wow64] no translation for the code at %08x", pc); }
    void CallSVC(u32) override {}
    void ExceptionRaised(u32 pc, jit::Exception e) override;
    void AddTicks(u64) override {}
    u64 GetTicksRemaining() override { return ~0ull >> 1; }
};

// The coprocessor registers that user mode can use.
struct System final : jit::Coprocessor {
    using CR = jit::CoprocReg;
    u32 thread = 0;  // TPIDRURW, the 32-bit TEB
    u32 nothing = 0;

    static u64 barrier(void*, u32, u32) {
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        return 0;
    }
    static u64 cycles(void*, u32, u32) {
        u64 v;
        asm volatile("mrs %0, cntvct_el0" : "=r"(v));
        return v;
    }
    std::optional<Callback> CompileInternalOperation(bool, unsigned, CR, CR, CR, unsigned) override { return std::nullopt; }
    CallbackOrAccessOneWord CompileSendOneWord(bool two, unsigned op1, CR n, CR m, unsigned op2) override {
        if (!two && !op1 && n == CR::C7 && ((m == CR::C10 && (op2 == 4 || op2 == 5)) || (m == CR::C5 && op2 == 4)))
            return Callback{barrier, std::nullopt};  // the barriers from before ARMv7
        if (!two && !op1 && n == CR::C13 && m == CR::C0 && op2 == 2) return &thread;
        return {};
    }
    CallbackOrAccessTwoWords CompileSendTwoWords(bool, unsigned, CR) override { return {}; }
    CallbackOrAccessOneWord CompileGetOneWord(bool two, unsigned op1, CR n, CR m, unsigned op2) override {
        if (!two && !op1 && n == CR::C13 && m == CR::C0 && op2 == 2) return &thread;
        if (!two && !op1 && n == CR::C13 && m == CR::C0 && op2 == 3) return &nothing;
        if (!two && !op1 && n == CR::C9 && m == CR::C13 && !op2) return Callback{cycles, std::nullopt};  // PMCCNTR
        return {};
    }
    CallbackOrAccessTwoWords CompileGetTwoWords(bool two, unsigned op, CR m) override {
        if (!two && !op && m == CR::C9) return Callback{cycles, std::nullopt};
        return {};
    }
    std::optional<Callback> CompileLoadWords(bool, bool, CR, std::optional<u8>) override { return std::nullopt; }
    std::optional<Callback> CompileStoreWords(bool, bool, CR, std::optional<u8>) override { return std::nullopt; }
};

// ---- translators ----

struct Cpu {
    Memory memory;
    std::shared_ptr<System> system = std::make_shared<System>();
    std::unique_ptr<jit::Jit> jit;
    std::atomic<u64> stays{0};
    int index;

    explicit Cpu(int i) : index(i) {
        memory.cpu = this;
        jit::UserConfig c{};
        c.callbacks = &memory;
        c.coprocessors[15] = system;
        c.arch_version = jit::ArchVersion::v8;
        c.define_unpredictable_behaviour = true;
        c.always_little_endian = true;
        c.enable_cycle_counting = false;
        c.code_cache_size = kCodeCache;
        c.fastmem_pointer = 0;  // the program's addresses are ours
        c.recompile_on_fastmem_failure = false;
        c.leave_on_fastmem_failure = true;
        c.check_halt_on_memory_access = true;  // the registers are right at every access that faults
        const u64 has = getauxval(AT_HWCAP);  // what the kernel tells programs is of this too (ProcessorFeatures)
        c.host = {!!(has & HWCAP_CRC32), !!(has & HWCAP_AES), !!(has & HWCAP_PMULL), !!(has & HWCAP_SHA1), !!(has & HWCAP_SHA2)};
        jit = std::make_unique<jit::Jit>(c);
    }
};

constexpr int kCpus = 256;
std::atomic<Cpu*> g_cpus[kCpus];
std::atomic<u64> g_taken[kCpus / 64];

std::atomic<u32> g_given_back{0};  // counts, for those who wait
std::atomic<u64> g_moved{0};       // when one of those who wait has last seen something happen, in ns
std::atomic<int> g_waiting{0};

u64 now_ns() {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1'000'000'000ull + t.tv_nsec;
}

Cpu* take_cpu_of(int limit) {
    for (int w = 0; w * 64 < limit; ++w) {
        u64 taken = g_taken[w].load();
        while (~taken) {
            const int bit = __builtin_ctzll(~taken), i = w * 64 + bit;
            if (i >= limit) return nullptr;
            if (!g_taken[w].compare_exchange_weak(taken, taken | 1ull << bit)) continue;
            Cpu* cpu = g_cpus[i].load();
            if (!cpu) {
                g_cpus[i].store(cpu = new Cpu(i));
                PN_INFO("[wow64] translator %d", i);
            }
            return cpu;
        }
    }
    return nullptr;
}

Cpu* take_cpu() {
    static std::atomic<int> allowed{std::clamp(static_cast<int>(sysconf(_SC_NPROCESSORS_ONLN)), 2, kCpus)};
    if (Cpu* cpu = take_cpu_of(allowed.load())) return cpu;
    constexpr u64 kPatience = 50'000'000;  // ns in which nobody has given one back
    if (g_waiting.fetch_add(1) == 0) g_moved.store(now_ns());
    Cpu* cpu;
    for (;;) {
        const u32 seen = g_given_back.load();
        if ((cpu = take_cpu_of(allowed.load()))) break;
        u64 moved = g_moved.load();
        const u64 now = now_ns(), waited = now > moved ? now - moved : 0;
        if (waited >= kPatience) {
            if (g_moved.compare_exchange_strong(moved, now) && allowed.load() < kCpus) allowed.fetch_add(1);
            continue;
        }
        timespec rest{0, static_cast<long>(kPatience - waited)};
        syscall(SYS_futex, &g_given_back, FUTEX_WAIT_PRIVATE, seen, &rest, nullptr, 0);
    }
    g_waiting.fetch_sub(1);
    return cpu;
}

void give_back(Cpu* cpu) {
    g_taken[cpu->index / 64].fetch_and(~(1ull << cpu->index % 64));
    g_given_back.fetch_add(1);
    if (!g_waiting.load()) return;
    g_moved.store(now_ns());
    syscall(SYS_futex, &g_given_back, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
}

std::optional<u32> Memory::MemoryReadCode(u32 at) {
    if (const u32 now = g_code_changes.load(); at >> 12 != page || now != changes) {
        MemInfo mi;
        page = ~0u;
        if (!AddressSpace::get().query(at, mi) || mi.State != MEM_COMMIT || !(mi.Protect & 0xF0) || mi.Protect & PAGE_GUARD) return std::nullopt;
        // Full: all of it goes, but only when the translator is left. While it runs it remembers where to return to.
        if (cpu->jit->Done().bytes > kCodeCache - (3u << 20)) cpu->jit->ClearCache();
        g_code_pages[at >> 18].fetch_or(1ull << (at >> 12 & 63));
        page = at >> 12;
        changes = now;
    }
    const u32 code = pn_guest_read32(at);
    if (!t_stay->no_code) return code;
    page = ~0u;
    t_stay->no_code = false;
    return std::nullopt;
}

void Memory::ExceptionRaised(u32 pc, jit::Exception e) {
    t_stay->raised = true;
    t_stay->pc = pc;
    t_stay->exception = static_cast<jit::Exception>(static_cast<u32>(e) & 0xFF);  // see IREmitter::ExceptionRaised
    t_stay->it = static_cast<u8>(static_cast<u32>(e) >> 8);
    cpu->jit->HaltExecution(HaltReason::UserDefined1);
}

// ---- a stay in 32-bit code ----

enum class Left { Call, Stopped, Exception };

fpsimd_context* fpsimd_of(ucontext_t* uc) {  // always the first record
    auto* h = reinterpret_cast<_aarch64_ctx*>(uc->uc_mcontext.__reserved);
    return h->magic == FPSIMD_MAGIC ? reinterpret_cast<fpsimd_context*>(h) : nullptr;
}

constexpr u32 kItBits = 0x0600FC00;
u32 it_bits(u8 it) { return u32(it & 3) << 25 | u32(it & 0xFC) << 8; }

void load(jit::Jit& j, const ucontext_t* uc, const fpsimd_context* fp) {
    const auto* x = uc->uc_mcontext.regs;
    for (int i = 0; i < 15; ++i) j.Regs()[i] = static_cast<u32>(x[i]);
    j.Regs()[15] = static_cast<u32>(x[15]) & ~1u;
    u32 flags = static_cast<u32>(x[16]);
    // wow64.dll starts the dispatcher of exceptions with the flags of the instruction that failed. After one in an IT block
    // half of the dispatcher's first instructions would be left out, and after a call of address 0, which has no Thumb bit,
    // all of them would be ARM code. The program gets the flags as they were: they are in the context on its stack.
    if (j.Regs()[15] == exception_dispatcher()) flags = (flags & ~kItBits) | 0x20;
    j.SetCpsr((flags & 0xFE0FFC20) | 0x10);
    j.SetFpscr(static_cast<u32>(x[17]));
    std::memcpy(j.ExtRegs().data(), fp->vregs, 256);
    j.ClearExclusiveState();
}

void store(const jit::Jit& j, u32 pc, ucontext_t* uc, fpsimd_context* fp) {
    auto* x = uc->uc_mcontext.regs;
    for (int i = 0; i < 15; ++i) x[i] = j.Regs()[i];
    x[15] = pc;
    x[16] = j.Cpsr() | 0x10;
    x[17] = j.Fpscr();
    std::memcpy(fp->vregs, j.ExtRegs().data(), 256);
}

// An instruction that the engine does not know, or the processor neither. Whoever looks for what is missing begins here.
void log_unknown(const Stay& s, bool thumb) {
    static std::atomic<int> told{0};  // a program may try them on purpose
    if (told.fetch_add(1) >= 20) return;
    const auto half = [&](u32 at) {
        const auto word = s.cpu->memory.MemoryReadCode(at & ~3u);
        return word ? *word >> (at & 2 ? 16 : 0) & 0xFFFF : 0;
    };
    const u32 first = half(s.pc), second = half(s.pc + 2);
    char what[24];
    if (!thumb) std::snprintf(what, sizeof what, "ARM %04x%04x", second, first);
    else if (first >> 11 < 0x1D) std::snprintf(what, sizeof what, "Thumb %04x", first);
    else std::snprintf(what, sizeof what, "Thumb %04x %04x", first, second);
    const auto name = [](const std::u16string& path) { return narrow(path.substr(path.find_last_of(u'\\') + 1)); };
    MemInfo mi{};
    const auto file = AddressSpace::get().section_at(s.pc);
    const u32 base = file && AddressSpace::get().query(s.pc, mi) ? static_cast<u32>(mi.AllocationBase) : 0;
    logf("[wow64] %s: %s instruction %s at %08x (%s+%x)", name(process().image_path).c_str(),
         s.exception == jit::Exception::UnpredictableInstruction ? "unpredictable" : "unknown", what, s.pc, file ? name(file->nt_path).c_str() : "no file", s.pc - base);
}

// The instruction that ended translated code. True: the program goes on.
bool undefined(Stay& s, jit::Jit& j, Left& how) {
    how = Left::Exception;
    s.rec = {};
    s.rec.ExceptionAddress = s.pc;
    if (s.exception == jit::Exception::NoExecuteFault) {
        s.rec.ExceptionCode = st::ACCESS_VIOLATION;
        s.rec.NumberParameters = 2;
        s.rec.ExceptionInformation[0] = 8;
        s.rec.ExceptionInformation[1] = s.pc;
        return false;
    }
    u32 code = 0;
    if (auto word = s.cpu->memory.MemoryReadCode(s.pc & ~3u)) code = (*word >> (s.pc & 2 ? 16 : 0)) & 0xFFFF;
    if (!(j.Cpsr() & 0x20)) code = 0;  // Windows has nothing in ARM state
    if (s.exception == jit::Exception::Breakpoint) code = 0xDEFE;
    switch (code) {
        case 0xDEF8:  // a service, or a call of the 64-bit side
            how = Left::Call;
            return false;
        case 0xDEFA: {  // __rdpmccntr64
            const u64 now = System::cycles(nullptr, 0, 0);
            j.Regs()[0] = static_cast<u32>(now);
            j.Regs()[1] = static_cast<u32>(now >> 32);
            return true;  // the PC is behind it already
        }
        case 0xDEFD:  // a service of the debugger, a breakpoint after it: r12 1 prints (text r0, bytes r1)
            if (j.Regs()[12] == 1 && AddressSpace::get().readable(j.Regs()[0], j.Regs()[1] & 0xFFFF)) {
                std::string text(gp<const char>(j.Regs()[0]), j.Regs()[1] & 0xFFFF);
                while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
                logf("[debug] %s", text.c_str());
            }
            j.Regs()[0] = 0;
            j.Regs()[15] = s.pc + 4;
            return true;
        case 0xDEFB:  // __fastfail(code in r0)
            logf("[fastfail] code %u at pc=%x (ARM32)%s on thread %d, called from%s", j.Regs()[0], s.pc, place_of(s.pc).c_str(), gettid(), callers(j.Regs()[11]).c_str());
            s.rec.ExceptionCode = 0xC0000409;
            return false;
        case 0xDEF9: s.rec.ExceptionCode = st::INTEGER_DIVIDE_BY_ZERO; return false;
        case 0xDEFC: s.rec.ExceptionCode = 0xC0000420; return false;  // STATUS_ASSERTION_FAILURE
        case 0xDEFE:
            s.rec.ExceptionCode = st::BREAKPOINT;
            s.rec.NumberParameters = 1;
            return false;
        default:
            log_unknown(s, j.Cpsr() & 0x20);
            s.rec.ExceptionCode = st::ILLEGAL_INSTRUCTION;
            return false;
    }
}

Left stay(Stay& s, ucontext_t* uc) {
    auto* fp = fpsimd_of(uc);
    if (!fp) fatal("[wow64] no floating point registers in the signal frame");
    s.cpu = take_cpu();
    jit::Jit& j = *s.cpu->jit;
    s.cpu->stays.fetch_add(1, std::memory_order_relaxed);
    s.cpu->system->thread = static_cast<u32>(t_self->teb + kTeb32);
    load(j, uc, fp);
    t_stay = &s;
    std::atomic_signal_fence(std::memory_order_seq_cst);
    // Whoever asked before that got no answer from this thread.
    if (process_ending() || t_self->control.load()) s.stop = true;
    Left how = Left::Stopped;
    while (!s.stop.load()) {
        j.Run();
        if (s.faulted) {
            s.pc = j.Regs()[15];
            s.rec.ExceptionAddress = s.pc;
            how = Left::Exception;
            break;
        }
        if (s.raised) {
            s.raised = false;
            if (!undefined(s, j, how)) break;
            how = Left::Stopped;
        }
    }
    store(j, how == Left::Stopped ? j.Regs()[15] : s.pc, uc, fp);
    if (how == Left::Exception && !s.faulted) uc->uc_mcontext.regs[16] = (uc->uc_mcontext.regs[16] & ~u64{kItBits}) | it_bits(s.it);
    t_stay = nullptr;
    std::atomic_signal_fence(std::memory_order_seq_cst);
    j.ClearHalt(HaltReason::UserDefined1 | HaltReason::UserDefined2);
    give_back(s.cpu);
    return how;
}

// svc #0xffff
u64 enter(Call& c) {
    if (!active() || !c.th) return st::INVALID_SYSTEM_SERVICE;
    c.replaced = true;
    g_entry.store(c.uc->uc_mcontext.pc - 4, std::memory_order_relaxed);
    ucontext_t* call = c.th->in_call.exchange(nullptr);
    const u32 doing = call_leaves();
    Stay s;
    const Left how = stay(s, c.uc);
    if (s.ends && process_ending()) park_from_program();
    call_returns(doing);
    switch (how) {
        case Left::Call:
            // As for the 64-bit stack (dispatch_syscall): what the service writes there may be in a guard page.
            if (const u32 sp = static_cast<u32>(c.x(13)); sp < *gp<u32>(teb_of(*c.th) + teb32::StackLimit)) grow_stack(sp);
            break;
        case Left::Stopped: c.uc->uc_mcontext.pc -= 4; break;  // it goes on from here, with the svc again
        case Left::Exception: {
            if (s.rec.ExceptionCode == 0xC0000409) exit_process(s.rec.ExceptionCode);
            if (g_verbose >= 1) {
                std::string regs;
                char one[16];
                for (int i = 0; i < 15; ++i) std::snprintf(one, sizeof one, " %x", static_cast<u32>(c.x(i))), regs += one;
                char head[64];
                std::snprintf(head, sizeof head, "%08x %llx %llx at pc=%x (ARM32)", s.rec.ExceptionCode, (unsigned long long)s.rec.ExceptionInformation[0],
                              (unsigned long long)s.rec.ExceptionInformation[1], s.pc);
                log_exception(head + place_of(s.pc) + ", called from" + callers(static_cast<u32>(c.x(11))));
                logf("[exception]   r0-r14%s, cpsr %x", regs.c_str(), static_cast<u32>(c.x(16)));
            }
            // The registers of 32-bit code in the 64-bit context. wowarmhw.dll knows them by the mode in Cpsr, puts them
            // where it keeps them, and goes on from x30 (BTCpuResetToConsistentState).
            Context at;
            context_from_uc(c.uc, at);
            at.Pc = s.pc;
            at.Cpsr = static_cast<u32>(at.X[16]);
            at.X[30] = c.uc->uc_mcontext.pc;
            const u32 fpscr = static_cast<u32>(at.X[17]);
            at.Fpcr = fpscr & 0x07F70000;  // with LEN and STRIDE, which mean nothing to 64-bit code
            at.Fpsr = fpscr & 0xF800009F;
            raise_exception(c.uc, s.rec, &at);
            break;
        }
    }
    c.th->in_call.store(call);  // from here on others may look at the registers
    return 0;
}

const SyscallRegistration g_enter(kEnter, enter, SyscallRegistration::OwnLocks);

}  // namespace

// ---- for the signal handlers ----

bool stopping() {
    Stay* s = t_stay;
    if (!s) return false;
    s->stop.store(true);
    s->ends |= process().exiting.load() != 0;
    s->cpu->jit->HaltExecution(HaltReason::UserDefined2);
    return true;
}

u64 entry() { return g_entry.load(std::memory_order_relaxed); }

bool in_guest_access(u64 pc) {
    return pc >= reinterpret_cast<u64>(pn_guest_access) && pc < reinterpret_cast<u64>(pn_guest_access_end);
}

bool fault(ucontext_t* uc, const ExceptionRecord& rec) {
    Stay* s = t_stay;
    if (!s) return false;
    const u64 pc = uc->uc_mcontext.pc;
    if (in_guest_access(pc)) {
        s->no_code = true;
        uc->uc_mcontext.pc = reinterpret_cast<u64>(pn_guest_access_failed);
        return true;
    }
    const u64 next = jit::AfterFault(pc);
    if (!next && jit::IsTranslatedCode(pc)) fatal("[wow64] translated code failed at %llx (%08x, %llx)", (unsigned long long)pc, rec.ExceptionCode,
                                                  (unsigned long long)rec.ExceptionInformation[1]);
    if (!next) return false;
    s->rec = rec;
    s->faulted = true;
    uc->uc_mcontext.pc = next;
    return true;
}

// ---- code that changes ----

void code_changed(u64 start, u64 size) {
    if (!active() || start >= 1ull << 32 || !size) return;
    const u64 end = std::min<u64>(start + size, 1ull << 32);
    bool any = false;
    for (u64 page = start >> 12, last = (end - 1) >> 12; page <= last;) {
        if (!(page & 63) && last - page >= 63) {
            if (g_code_pages[page / 64].load() && g_code_pages[page / 64].exchange(0)) any = true;
            page += 64;
            continue;
        }
        const u64 bit = 1ull << (page & 63);
        if (g_code_pages[page / 64].load() & bit && g_code_pages[page / 64].fetch_and(~bit) & bit) any = true;
        ++page;
    }
    if (!any) return;
    PN_TRACE("    [wow64] code at %llx, %llx bytes, may be another now", (unsigned long long)start, (unsigned long long)size);
    g_code_changes.fetch_add(1);
    const u32 from = static_cast<u32>(start) & ~0xFFFu;
    const u64 len = ((end + 0xFFF) & ~0xFFFull) - from;
    for (auto& p : g_cpus)
        if (Cpu* cpu = p.load()) cpu->jit->InvalidateCacheRange(from, len);
}

void log_engine() {
    u32 pages = 0;
    for (auto& w : g_code_pages) pages += static_cast<u32>(__builtin_popcountll(w.load()));
    for (auto& p : g_cpus)
        if (Cpu* cpu = p.load()) {
            const auto w = cpu->jit->Done();
            logf("[wow64] translator %d: entered %llu times, %llu blocks in %llu ms, %llu KB, emptied %llu times", cpu->index, (unsigned long long)cpu->stays.load(),
                 (unsigned long long)w.blocks, (unsigned long long)w.nanoseconds / 1000000, (unsigned long long)w.bytes >> 10,
                 (unsigned long long)w.cleared);
        }
    logf("[wow64] of %u pages of code", pages);
}

}  // namespace pn::wow
