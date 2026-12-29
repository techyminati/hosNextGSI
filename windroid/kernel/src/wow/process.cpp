#include <unistd.h>
#include <cstring>
#include <mutex>
#include <string>

#include "../win32k/session.hpp"
#include "../win32k/win32k.hpp"
#include "../boot.hpp"
#include "../debug.hpp"
#include "../image.hpp"
#include "../log.hpp"
#include "../nt.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "wow.hpp"

namespace pn::wow {

bool g_active = false;
static u64 g_peb32 = 0, g_params32 = 0;
static u64 g_thread_start32 = 0;  // SysArm32\ntdll.dll!RtlUserThreadStart
static u32 g_exceptions32 = 0;    // KiUserExceptionDispatcher

u64 peb32() { return g_peb32; }
u64 params32() { return g_params32; }

void begin() { g_active = true; }

static u64 low_memory(u64 size) {
    u64 base = 0;
    if (!nt_success(AddressSpace::get().allocate(base, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, {kZeroBits})))
        fatal("no memory below 2 GB for a 32-bit program");
    return base;
}

// Into an image, whatever its protection.
static void write_image(u64 at, const void* data, u64 size) {
    auto& as = AddressSpace::get();
    u64 b = at, n = size;
    u32 old = 0, now;
    MemInfo mi;
    const bool code = as.query(at, mi) && mi.Protect & 0xF0;
    if (!nt_success(as.protect(b, n, code ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE, old))) fatal("cannot write to %llx", (unsigned long long)at);
    std::memcpy(gp<void>(at), data, size);
    if (code) __builtin___clear_cache(gp<char>(at), gp<char>(at + size));
    as.protect(b, n, old, now);
}

// ---- 32-bit structures (public symbols of ntdll.dll 15254, _PEB, _TEB, _RTL_USER_PROCESS_PARAMETERS) ----

namespace peb64 {
constexpr u32 BitField = 0x3, ApiSetMap = 0x68, AnsiCodePageData = 0xA0, OemCodePageData = 0xA8, UnicodeCaseTableData = 0xB0,
              NumberOfProcessors = 0xB8, NtGlobalFlag = 0xBC, CriticalSectionTimeout = 0xC0, OSMajorVersion = 0x118,
              OSMinorVersion = 0x11C, OSBuildNumber = 0x120, OSPlatformId = 0x124, ImageSubsystem = 0x128, SessionId = 0x2C0;
}
namespace peb {
constexpr u32 BitField = 0x3, Mutant = 0x4, ImageBaseAddress = 0x8, ProcessParameters = 0x10, ApiSetMap = 0x38,
              AnsiCodePageData = 0x58, OemCodePageData = 0x5C, UnicodeCaseTableData = 0x60, NumberOfProcessors = 0x64,
              NtGlobalFlag = 0x68, CriticalSectionTimeout = 0x70, HeapSegmentReserve = 0x78, HeapSegmentCommit = 0x7C,
              HeapDeCommitTotalFreeThreshold = 0x80, HeapDeCommitFreeBlockThreshold = 0x84, MaximumNumberOfHeaps = 0x8C,
              ProcessHeaps = 0x90, OSMajorVersion = 0xA4, OSMinorVersion = 0xA8, OSBuildNumber = 0xAC, OSPlatformId = 0xB0,
              ImageSubsystem = 0xB4, ImageSubsystemMajorVersion = 0xB8, ImageSubsystemMinorVersion = 0xBC,
              ActiveProcessAffinityMask = 0xC0, SessionId = 0x1D4;
constexpr u32 kHeaps = 0x800;  // our choice; wow64.dll keeps its WOW64INFO behind the PEB, at 0x460
}

static void put(u64 at, u32 v) { *gp<u32>(at) = v; }

// The parameters once more: numbers and handles half as wide, and each string behind them.
static u64 make_params(u64 from) {
    struct Str { u32 to, from; };
    constexpr Str strings[] = {{0x24, 0x38}, {0x30, 0x50}, {0x38, 0x60}, {0x40, 0x70}, {0x70, 0xB0}, {0x78, 0xC0}, {0x80, 0xD0}, {0x88, 0xE0}};
    constexpr Str words[] = {{0x8, 0x8}, {0xC, 0xC}, {0x10, 0x10}, {0x14, 0x18}, {0x18, 0x20}, {0x1C, 0x28}, {0x20, 0x30}, {0x2C, 0x48},
                             {0x4C, 0x88}, {0x50, 0x8C}, {0x54, 0x90}, {0x58, 0x94}, {0x5C, 0x98}, {0x60, 0x9C}, {0x64, 0xA0},
                             {0x68, 0xA4}, {0x6C, 0xA8}, {0x290, 0x3F0}, {0x294, 0x3F8}, {0x29C, 0x408}, {0x2A0, 0x40C}};
    constexpr u32 kSize = 0x2A4, kEnvironment64 = 0x80, kEnvironmentSize64 = 0x3F0, kEnvironment = 0x48;
    u64 room = align_up(kSize, 16);
    for (auto& s : strings) room += align_up(gp<UnicodeString>(from + s.from)->MaximumLength + 2u, 8);
    const u64 env = *gp<u64>(from + kEnvironmentSize64), all = align_up(room, 16);
    const u64 to = low_memory(all + env);
    for (auto& w : words) put(to + w.to, *gp<u32>(from + w.from));
    u64 pool = to + align_up(kSize, 16);
    for (auto& s : strings) {
        const auto* us = gp<UnicodeString>(from + s.from);
        *gp<u16>(to + s.to) = us->Length;
        *gp<u16>(to + s.to + 2) = us->MaximumLength;
        put(to + s.to + 4, us->Buffer ? static_cast<u32>(pool) : 0);
        if (us->Buffer) std::memcpy(gp<void>(pool), gp<void>(us->Buffer), us->Length);
        pool += align_up(us->MaximumLength + 2u, 8);
    }
    put(to + 0x0, static_cast<u32>(all));  // MaximumLength, Length
    put(to + 0x4, static_cast<u32>(all));
    std::memcpy(gp<void>(to + all), gp<void>(*gp<u64>(from + kEnvironment64)), env);
    put(to + kEnvironment, static_cast<u32>(to + all));
    return to;
}

static void make_peb(u64 from, u64 image_base, const ImageInfo& exe) {
    const u64 p = g_peb32 = low_memory(0x1000);
    *gp<u8>(p + peb::BitField) = *gp<u8>(from + peb64::BitField);
    put(p + peb::Mutant, ~0u);
    put(p + peb::ImageBaseAddress, static_cast<u32>(image_base));
    put(p + peb::ProcessParameters, static_cast<u32>(g_params32));
    for (auto [to, at] : {std::pair{peb::ApiSetMap, peb64::ApiSetMap}, {peb::AnsiCodePageData, peb64::AnsiCodePageData},
                          {peb::OemCodePageData, peb64::OemCodePageData}, {peb::UnicodeCaseTableData, peb64::UnicodeCaseTableData},
                          {peb::NumberOfProcessors, peb64::NumberOfProcessors}, {peb::NtGlobalFlag, peb64::NtGlobalFlag},
                          {peb::CriticalSectionTimeout, peb64::CriticalSectionTimeout}, {peb::CriticalSectionTimeout + 4, peb64::CriticalSectionTimeout + 4},
                          {peb::OSMajorVersion, peb64::OSMajorVersion}, {peb::OSMinorVersion, peb64::OSMinorVersion},
                          {peb::OSBuildNumber, peb64::OSBuildNumber}, {peb::OSPlatformId, peb64::OSPlatformId},
                          {peb::ImageSubsystem, peb64::ImageSubsystem}, {peb::SessionId, peb64::SessionId}})
        put(p + to, *gp<u32>(from + at));
    put(p + peb::HeapSegmentReserve, 0x100000);
    put(p + peb::HeapSegmentCommit, 0x2000);
    put(p + peb::HeapDeCommitTotalFreeThreshold, 0x10000);
    put(p + peb::HeapDeCommitFreeBlockThreshold, 0x1000);
    put(p + peb::MaximumNumberOfHeaps, (0x1000 - peb::kHeaps) / 4);
    put(p + peb::ProcessHeaps, static_cast<u32>(p + peb::kHeaps));
    put(p + peb::ImageSubsystemMajorVersion, exe.subsystem_major);
    put(p + peb::ImageSubsystemMinorVersion, exe.subsystem_minor);
    put(p + peb::ActiveProcessAffinityMask, static_cast<u32>((1ull << g_config.cpus) - 1));
}

// Both ntdlls learn from their LdrSystemDllInitBlock where the 32-bit one is, and wow64.dll reads the 64-bit one's.
static void map_ntdll32() {
    NTSTATUS s;
    auto sec = open_image_section(u"\\??\\C:\\Windows\\SysArm32\\ntdll.dll", s);
    u64 base = 0;
    if (!sec || !nt_success(s = map_image(sec, base))) fatal("cannot map SysArm32\\ntdll.dll (0x%x)", s);
    // Relocation of the 32-bit ntdll and of the 64-bit one, then what _WOW64_SHARED_INFORMATION counts up.
    u64 block[10] = {base - sec->img.image_base, 0};
    int i = 2;
    for (const char* n : {"LdrInitializeThunk", "KiUserExceptionDispatcher", "KiUserApcDispatcher", "KiUserCallbackDispatcher",
                          "RtlUserThreadStart", "RtlpQueryProcessDebugInformationRemote"})
        if (!(block[i++] = pe_export(base, n))) fatal("SysArm32\\ntdll.dll has no %s", n);
    block[i++] = base;
    const u64 own = block[i++] = pe_export(base, "LdrSystemDllInitBlock");
    if (!own || !g_ntdll.LdrSystemDllInitBlock) fatal("no LdrSystemDllInitBlock");
    write_image(g_ntdll.LdrSystemDllInitBlock + 8, block, sizeof block);
    write_image(own + 8, block, sizeof block);
    g_thread_start32 = block[6], g_exceptions32 = static_cast<u32>(block[3]) & ~1u;
    PN_INFO("[wow64] 32-bit ntdll at %llx", (unsigned long long)base);
}

u32 exception_dispatcher() { return g_exceptions32; }

void setup_process(u64 peb, u64 params, u64 image_base, const ImageInfo& exe) {
    bind_service(0xFFFF, kEnter);
    map_ntdll32();
    g_params32 = make_params(params);
    make_peb(peb, image_base, exe);
}

// ---- threads ----

// WOW64_CPURESERVED at the top of the 64-bit stack: {u16 flags, u16 machine}, then the 32-bit registers while the
// thread runs 64-bit code (CONTEXT, for ARM 0x1A0 bytes), then a pointer to more of them, which ARM does not have.
constexpr u64 kCpuArea = 0x200, kCpuContext = 8;
constexpr u64 kTlsCpuReserved = 0x1488;  // in the 64-bit TEB: slot 1
constexpr u32 kWowTebOffset = 0x180C;

NTSTATUS setup_thread(Thread& th, u64 reserve) {
    auto& as = AddressSpace::get();
    if (!reserve) {  // as the program's file says
        const u64 image = *gp<u64>(process().peb + 0x10);  // ImageBaseAddress
        reserve = image ? *gp<u32>(image + *gp<u32>(image + 0x3C) + 0x60) : 0;  // SizeOfStackReserve
        if (!reserve) reserve = 1 << 20;
    }
    u64 stack = 0, size = align_up(reserve, kAllocationGranularity);
    if (NTSTATUS s = as.allocate(stack, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, {kZeroBits}); !nt_success(s)) return s;
    th.wow_stack = stack;

    const u64 t64 = th.teb, t = t64 + kTeb32;
    *gp<u64>(t64) = t;  // ExceptionList: Windows keeps the 32-bit TEB's address there too
    *gp<i32>(t64 + kWowTebOffset) = static_cast<i32>(kTeb32);
    *gp<i32>(t + teb32::WowTebOffset) = -static_cast<i32>(kTeb32);
    put(t + teb32::GdiBatchCount, static_cast<u32>(t64));
    put(t + teb32::ExceptionList, ~0u);
    put(t + teb32::StackBase, static_cast<u32>(stack + size));
    put(t + teb32::StackLimit, static_cast<u32>(stack));
    put(t + teb32::DeallocationStack, static_cast<u32>(stack));
    put(t + teb32::Self, static_cast<u32>(t));
    put(t + teb32::Peb, static_cast<u32>(g_peb32));
    put(t + teb32::CurrentLocale, g_config.lcid);
    // As in the 64-bit TEB (boot.cpp): an empty list, a stack that is not the heap's, a full batch.
    const u32 cache = static_cast<u32>(t + teb32::ActivationStack + 4);
    put(cache, cache);
    put(cache + 4, cache);
    put(t + teb32::ActivationStack + 0xC, 2);
    put(t + teb32::ActivationContextStackPointer, static_cast<u32>(t + teb32::ActivationStack));
    put(t + teb32::GdiTebBatch, 0x4D8);
    *gp<u16>(t + teb32::StaticUnicodeString + 2) = 261 * 2;
    put(t + teb32::StaticUnicodeString + 4, static_cast<u32>(t + teb32::StaticUnicodeBuffer));
    thread_id(th);

    const u64 area = th.stack_base - kCpuArea;
    std::memset(gp<void>(area), 0, kCpuArea);
    *gp<u16>(area + 2) = IMAGE_FILE_MACHINE_ARMNT;
    *gp<u64>(t64 + kTlsCpuReserved) = area;
    th.stack_base = area;  // where the thread starts
    return st::SUCCESS;
}

void thread_id(Thread& th) {
    for (u32 at : {teb32::ClientId, teb32::RealClientId}) {
        put(th.teb + kTeb32 + at, static_cast<u32>(process().pid));
        put(th.teb + kTeb32 + at + 4, static_cast<u32>(th.tid));
    }
}

void start_context(Thread& th, u64 start, u64 param) {
    const u64 c = *gp<u64>(th.teb + kTlsCpuReserved) + kCpuContext, t = th.teb + kTeb32;
    put(c + 0x00, 0x200007);  // CONTEXT_FULL of ARM
    put(c + 0x04, static_cast<u32>(start));
    put(c + 0x08, static_cast<u32>(param));
    put(c + 0x38, *gp<u32>(t + teb32::StackBase));
    put(c + 0x40, static_cast<u32>(g_thread_start32));
    put(c + 0x44, 0x30);  // user mode, Thumb
}

// What the kernel can tell: while the thread runs 32-bit code, or is about to, the registers are those of the processor
// (stay in engine.cpp has put them there), otherwise they wait where wowarmhw.dll has them.
static bool in_code(const Context& now) { return entry() && (now.Pc == entry() || now.Pc == entry() + 4); }

namespace arm {
constexpr u32 kFlags = 0x200000, kControl = 1, kInteger = 2, kFloat = 4;
constexpr u32 R0 = 0x4, Sp = 0x38, Lr = 0x3C, Pc = 0x40, Cpsr = 0x44, Fpscr = 0x48, D0 = 0x50, Size = 0x1A0;
}

NTSTATUS get_context(Thread& th, u64 out, u32 len, u32* ret) {
    if (ret) *ret = arm::Size;
    if (len != arm::Size) return st::INFO_LENGTH_MISMATCH;
    const u32 want = *gp<u32>(out);
    if (!(want & arm::kFlags)) return st::INVALID_PARAMETER;
    Context now;
    if (NTSTATUS s = thread_context(th, now); !nt_success(s)) return s;
    const bool processor = in_code(now);
    const u64 kept = *gp<u64>(th.teb + kTlsCpuReserved) + kCpuContext;
    auto reg = [&](u32 at, int i) { return processor ? static_cast<u32>(now.X[i]) : *gp<u32>(kept + at); };
    if (want & arm::kInteger)
        for (int i = 0; i < 13; ++i) put(out + arm::R0 + 4 * i, reg(arm::R0 + 4 * i, i));
    if (want & arm::kControl) {
        put(out + arm::Sp, reg(arm::Sp, 13));
        put(out + arm::Lr, reg(arm::Lr, 14));
        put(out + arm::Pc, reg(arm::Pc, 15) & ~1u);
        put(out + arm::Cpsr, reg(arm::Cpsr, 16));
    }
    if (want & arm::kFloat) {
        put(out + arm::Fpscr, reg(arm::Fpscr, 17));
        std::memcpy(gp<void>(out + arm::D0), processor ? static_cast<const void*>(now.V) : gp<void>(kept + arm::D0), 256);
    }
    return st::SUCCESS;
}

std::string callers(u32 r11) {
    std::string all;
    for (int i = 0; i < 24 && r11 && r11 % 4 == 0 && AddressSpace::get().readable(r11, 8); ++i) {
        all += place_of(gp<u32>(r11)[1] & ~1u);
        const u32 next = *gp<u32>(r11);
        if (next <= r11) break;
        r11 = next;
    }
    return all;
}

std::string callers() {
    auto& as = AddressSpace::get();
    if (!t_self || !as.readable(t_self->teb + kTlsCpuReserved, 8)) return {};
    const u64 area = *gp<u64>(t_self->teb + kTlsCpuReserved);
    if (!area) return {};
    const u64 kept = area + kCpuContext;
    if (!as.readable(kept + arm::R0, arm::Pc - arm::R0 + 4)) return {};
    return place_of(*gp<u32>(kept + arm::Pc) & ~1u) + callers(*gp<u32>(kept + arm::R0 + 4 * 11));
}

NTSTATUS set_context(Thread& th, u64 in, u32 len) {
    if (len != arm::Size) return st::INFO_LENGTH_MISMATCH;
    const u32 what = *gp<u32>(in);
    if (!(what & arm::kFlags)) return st::INVALID_PARAMETER;
    Context now;
    if (NTSTATUS s = thread_context(th, now); !nt_success(s)) return s;
    const bool processor = in_code(now);
    const u64 kept = *gp<u64>(th.teb + kTlsCpuReserved) + kCpuContext;
    auto set = [&](u32 at, int i, u32 v) {
        if (processor) now.X[i] = v;
        else put(kept + at, v);
    };
    if (what & arm::kInteger)
        for (int i = 0; i < 13; ++i) set(arm::R0 + 4 * i, i, *gp<u32>(in + arm::R0 + 4 * i));
    if (what & arm::kControl) {
        const u32 pc = *gp<u32>(in + arm::Pc);
        set(arm::Sp, 13, *gp<u32>(in + arm::Sp));
        set(arm::Lr, 14, *gp<u32>(in + arm::Lr));
        set(arm::Pc, 15, pc);
        set(arm::Cpsr, 16, (*gp<u32>(in + arm::Cpsr) & 0xFE0FFC20) | 0x10 | (pc & 1 ? 0x20 : 0));
    }
    if (what & arm::kFloat) {
        set(arm::Fpscr, 17, *gp<u32>(in + arm::Fpscr));
        std::memcpy(processor ? static_cast<void*>(now.V) : gp<void>(kept + arm::D0), gp<void>(in + arm::D0), 256);
    }
    if (!processor) return st::SUCCESS;
    now.Pc = entry();  // again, also if it was on its way back: with these registers
    now.ContextFlags = CONTEXT_FULL;
    return set_thread_context(th, now);
}

// ---- changes to the system's code in memory ----

u64 shared_view(std::initializer_list<std::pair<u64, u64>> parts) {
    static std::mutex mu;
    static u64 delta = 0;
    std::lock_guard lk(mu);
    if (delta) return delta;
    u64 from = ~0ull, to = 0;
    for (auto [at, size] : parts) from = std::min(from, at), to = std::max(to, at + size);
    from = align_down(from, kAllocationGranularity);
    u64 base = 0, size = align_up(to - from, kPage);
    // They are made one after the other when the session begins.
    if (size > 64 << 20) fatal("the shared part of win32k is spread over %llu MB", (unsigned long long)(size >> 20));
    NTSTATUS s = AddressSpace::get().map_view(base, size, MEM_MAPPED, PAGE_READONLY, win32k::kSessionFd, from - win32k::kSessionBase, true,
                                              nullptr, kZeroBits);
    if (!nt_success(s)) fatal("no room for win32k's shared memory (0x%x)", s);
    PN_INFO("[wow64] win32k's shared memory at %llx, %llu KB", (unsigned long long)base, (unsigned long long)(size >> 10));
    return delta = from - base;
}

// wow64win.dll calls win32k by itself, in stubs that have no names. The numbers are those of the 64-bit win32u.dll, which
// this process never loads: its export table is read here and thrown away.
static void bind_win32k() {
    NTSTATUS s;
    auto sec = open_image_section(u"\\??\\C:\\Windows\\System32\\win32u.dll", s);
    if (!sec) return logf("[wow64] no win32u.dll (0x%x): no windows", s);
    const ImageInfo& img = sec->img;
    std::vector<u8> copy(img.size_of_image);
    auto part = [&](u32 at, u32 from, u32 n) { return at + u64{n} > copy.size() || pread(sec->fd, &copy[at], n, from) >= 0; };
    bool ok = part(0, 0, std::min<u32>(img.size_of_headers, copy.size()));
    for (auto& p : img.sections) ok &= part(p.va, p.raw_off, std::min(p.vsize, p.raw_size));
    if (!ok) return logf("[wow64] cannot read win32u.dll: no windows");
    win32k::bind(reinterpret_cast<u64>(copy.data()));
}

void image_mapped(const Section& sec, u64 base) {
    // wowarmhw.dll puts the 32-bit TEB in TPIDR_EL0, which is TPIDRURW to 32-bit code. Here it is the host thread's own
    // pointer, and what 32-bit code reads comes from the engine. This is the one place where Microsoft's code is changed.
    constexpr u32 kWrite = 0xD51BD040, kNop = 0xD503201F;  // msr tpidr_el0, x?
    const std::u16string name = upcase(sec.nt_path);
    if (sec.img.machine == IMAGE_FILE_MACHINE_ARM64 && name.ends_with(u"\\WOW64WIN.DLL")) return bind_win32k();
    if (sec.img.machine != IMAGE_FILE_MACHINE_ARM64 || !name.ends_with(u"\\WOWARMHW.DLL")) return;
    int n = 0;
    for (auto& s : sec.img.sections) {
        if (!(s.chars & 0x20000000)) continue;
        for (u64 at = base + s.va; at + 4 <= base + s.va + std::min(s.vsize, s.raw_size); at += 4)
            if ((*gp<u32>(at) & ~0x1Fu) == kWrite) write_image(at, &kNop, 4), ++n;
    }
    PN_INFO("[wow64] wowarmhw.dll: %d write of TPIDR_EL0 left out", n);
    if (n != 1) logf("[wow64] wowarmhw.dll is not the one that is known (%d writes of TPIDR_EL0)", n);
}

}  // namespace pn::wow
