// Loads win32kbase.sys, and finds the driver's exception handlers.
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string_view>
#include <unordered_map>

#include "../image.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "state.hpp"

namespace pn::dcomp {

u64 g_image = 0;

static std::unordered_map<std::string_view, const void*>& imports() {
    static auto* m = new std::unordered_map<std::string_view, const void*>;
    return *m;
}
Import::Import(const char* name, const void* what) { imports()[name] = what; }
const void* find_import(const char* name) {
    auto it = imports().find(name);
    return it == imports().end() ? nullptr : it->second;
}

namespace {

template <typename T>
T& at(u64 base, u32 offset) {
    return *reinterpret_cast<T*>(base + offset);
}

struct SectionHeader {
    char name[8];
    u32 size, rva, raw_size, raw, unused[3], flags;
    bool writable() const { return flags & 0x80000000; }
    bool code() const { return flags & 0x20000000; }
};

struct Headers {
    u64 base;
    explicit Headers(u64 b) : base(b) {}
    u32 pe() const { return at<u32>(base, 0x3C); }
    u32 optional() const { return pe() + 24; }
    bool good() const {
        return at<u16>(base, 0) == 0x5A4D && at<u32>(base, pe()) == 0x4550 && at<u16>(base, pe() + 4) == 0xAA64 &&
               at<u16>(base, optional()) == 0x20B;
    }
    u64 preferred() const { return at<u64>(base, optional() + 24); }
    u32 size() const { return at<u32>(base, optional() + 56); }
    u32 header_size() const { return at<u32>(base, optional() + 60); }
    u32 directory(int i) const { return at<u32>(base, optional() + 112 + 8 * i); }
    u32 directory_size(int i) const { return at<u32>(base, optional() + 116 + 8 * i); }
    int sections() const { return at<u16>(base, pe() + 6); }
    const SectionHeader& section(int i) const {
        return reinterpret_cast<const SectionHeader*>(base + optional() + at<u16>(base, pe() + 20))[i];
    }
};

// The file as it is on disk.
struct File {
    u64 base = 0;
    size_t size = 0;
    explicit File(const std::string& path) {
        int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        struct stat sb;
        if (fd >= 0 && fstat(fd, &sb) == 0 && sb.st_size > 0x1000) {
            void* p = mmap(nullptr, static_cast<size_t>(sb.st_size), PROT_READ, MAP_PRIVATE, fd, 0);
            if (p != MAP_FAILED) base = reinterpret_cast<u64>(p), size = static_cast<size_t>(sb.st_size);
        }
        if (fd >= 0) ::close(fd);
    }
    ~File() {
        if (base) munmap(reinterpret_cast<void*>(base), size);
    }
    File(const File&) = delete;
};

// Imports nobody wrote yet: each has a few instructions of its own that say which one it is.
constexpr int kMostImports = 2048;
struct Missing {
    const char *dll, *name;
};
Missing* missing() { return reinterpret_cast<Missing*>(state().image + state().size); }
u32* stubs() { return reinterpret_cast<u32*>(state().image + state().size + kMostImports * sizeof(Missing)); }
constexpr u32 kStub = 6;  // instructions
constexpr u32 kExtra = kMostImports * (sizeof(Missing) + kStub * 4);

[[gnu::no_stack_protector]] void missing_import(u64 a, u64 b, u64 c, u64 d) {
    u64 index;
    asm volatile("mov %0, x16" : "=r"(index));
    const Missing& m = missing()[index];
    stop("the driver wants %s!%s(%llx, %llx, %llx, %llx), which is not there", m.dll, m.name, (unsigned long long)a, (unsigned long long)b,
         (unsigned long long)c, (unsigned long long)d);
}

// Variables that the driver imports and nobody has yet. They are where nothing can ever be: who reads one gets there.
constexpr u64 kNoData = 0x1000;
constexpr const char* kData[] = {"ExCoreMessagingObjectType", "ExWindowStationObjectType", "ExDesktopObjectType", "SeExports",
                                 "InitSafeBootMode", "IoDriverObjectType", "NlsMbCodePageTag", "NlsAnsiCodePage", "NlsOemCodePage",
                                 "ExRawInputManagerObjectType", "IoFileObjectType", "ExTimerObjectType", "KdDebuggerEnabled"};

// The presence tests of the contracts that belong to win32kmin.sys and win32kfull.sys.
NTSTATUS absent() { return st::NOT_IMPLEMENTED; }

u64 missing_function(int index, const char* dll, const char* name);

// What win32kmin.sys, the rest of win32k on a phone, has only as "return a constant": for what a phone does not have.
constexpr struct Answer {
    const char* name;
    u32 value;
} kAnswers[] = {
#define ANSWER(name, value) {#name, value},
#include "answers.inc"
#undef ANSWER
};
u64 answer(int index, u32 value) {
    u32* p = stubs() + static_cast<u32>(index) * kStub;
    p[0] = 0x52800000u | (value & 0xFFFF) << 5;  // mov w0, #low
    p[1] = 0x72A00000u | (value >> 16) << 5;     // movk w0, #high, lsl 16
    p[2] = 0xD65F03C0u;                          // ret
    return reinterpret_cast<u64>(p);
}

u64 bind(int index, const char* dll, const char* name) {
    if (const void* p = find_import(name)) return reinterpret_cast<u64>(p);
    for (const char* const& d : kData)
        if (std::strcmp(d, name) == 0) return kNoData + static_cast<u64>(&d - &kData[0]) * 8;
    // A contract that nobody has, as far as the driver can tell.
    size_t n = std::strlen(name);
    if (std::strncmp(dll, "ext-ms", 6) == 0 && std::strncmp(name, "Is", 2) == 0 && n > 9 && std::strcmp(name + n - 9, "Supported") == 0)
        return reinterpret_cast<u64>(absent);
    for (const Answer& a : kAnswers)
        if (std::strcmp(a.name, name) == 0) return answer(index, a.value);
    return missing_function(index, dll, name);
}

// Code that stops with the name of what is not there.
u64 missing_function(int index, const char* dll, const char* name) {
    missing()[index] = {dll, name};
    u32* p = stubs() + static_cast<u32>(index) * kStub;
    p[0] = 0xD2800010u | static_cast<u32>(index) << 5;  // mov x16, #index
    p[1] = 0x58000051;                                  // ldr x17, .+8
    p[2] = 0xD61F0220;                                  // br x17, over the next one
    u64 to = reinterpret_cast<u64>(missing_import);
    std::memcpy(p + 3, &to, 8);
    return reinterpret_cast<u64>(p);
}

u32 function_start(u32 rva);

}  // namespace

bool in_image(u64 a) { return g_image && a >= g_image && a < g_image + state().size; }

void fill_table(u32 from, u32 to, const char* whose) {
    for (u32 rva = from; rva < to; rva += 8) {
        auto* name = gp<char>(win32k::shm_alloc(8));
        std::snprintf(name, 8, "%x", rva);
        at<u64>(state().image, rva) = missing_function(kMostImports - 1 - static_cast<int>((rva - from) / 8), whose, name);
    }
}

bool image_size(const std::string& path, u32& size) {
    File f(path);
    if (!f.base || !Headers(f.base).good()) return false;
    size = Headers(f.base).size() + kExtra;
    return true;
}

u32 image_stamp(const std::string& path) {
    File f(path);
    return f.base ? at<u32>(f.base, Headers(f.base).pe() + 8) : 0;
}

bool load_image(const std::string& path, u64 base) {
    File f(path);
    if (!f.base) return false;
    Headers from(f.base);
    std::memcpy(gp<void>(base), gp<void>(f.base), from.header_size());
    for (int i = 0; i < from.sections(); ++i) {
        const SectionHeader& s = from.section(i);
        std::memcpy(gp<void>(base + s.rva), gp<void>(f.base + s.raw), std::min(s.raw_size, s.size));
    }
    Headers h(base);
    state().image = base;
    state().size = h.size();
    const u64 delta = base - h.preferred();
    for (u32 r = h.directory(5), end = r + h.directory_size(5); r + 8 <= end;) {
        u32 page = at<u32>(base, r), n = at<u32>(base, r + 4);
        if (n < 8) break;
        for (u32 k = r + 8; k < r + n; k += 2) {
            u16 x = at<u16>(base, k);
            if (x >> 12 == 10) at<u64>(base, page + (x & 0xFFF)) += delta;
            else if (x >> 12) return false;
        }
        r += n;
    }
    int index = 0;
    for (u32 d = h.directory(1); d && at<u32>(base, d + 12); d += 20) {
        const char* dll = &at<const char>(base, at<u32>(base, d + 12));
        u32 names = at<u32>(base, d) ? at<u32>(base, d) : at<u32>(base, d + 16), slots = at<u32>(base, d + 16);
        for (; at<u64>(base, names); names += 8, slots += 8, ++index) {
            u64 v = at<u64>(base, names);
            if (index >= kMostImports) return false;
            at<u64>(base, slots) = bind(index, dll, v >> 63 ? "an ordinal" : &at<const char>(base, static_cast<u32>(v) + 2));
        }
    }
    return true;
}

void protect_image(u64 base) {
    Headers h(base);
    for (int i = 0; i < h.sections(); ++i) {
        const SectionHeader& s = h.section(i);
        if (s.writable()) continue;
        if (mprotect(gp<void>(base + s.rva), align_up(s.size, kPage), PROT_READ | (s.code() ? PROT_EXEC : 0)) != 0)
            fatal("[dcomp] cannot protect the driver's code: %s", strerror(errno));
        if (s.code()) __builtin___clear_cache(gp<char>(base + s.rva), gp<char>(base + s.rva + s.size));
    }
    u64 extra = align_down(reinterpret_cast<u64>(stubs()), kPage), end = align_up(base + state().size + kExtra, kPage);
    if (mprotect(gp<void>(extra), end - extra, PROT_READ | PROT_EXEC) != 0) fatal("[dcomp] cannot protect the driver's stubs");
    __builtin___clear_cache(gp<char>(extra), gp<char>(end));
    g_image = base;
}

u64 image_export(const char* name) { return pe_export(g_image, name); }

namespace {
u32 function_start(u32 rva) {
    Headers h(g_image);
    const u32* p = gp<u32>(g_image + h.directory(3));
    u32 lo = 0, hi = h.directory_size(3) / 8, found = 0;
    while (lo < hi) {
        u32 m = (lo + hi) / 2;
        if (p[2 * m] <= rva) found = p[2 * m], lo = m + 1;
        else hi = m;
    }
    return found;
}
}  // namespace

// ---- reports ------------------------------------------------------------------------------

void log_stack(u64 fp, u64 lr) {
    auto line = [](u64 a) {
        if (!in_image(a)) return;
        u32 rva = static_cast<u32>(a - g_image);
        logf("[dcomp]   win32kbase+%x, in the function at %x", rva, function_start(rva));
    };
    line(lr);
    for (int i = 0; i < 40 && fp && !(fp & 7); ++i) {
        u64 frame[2];
        iovec to{frame, sizeof frame}, from{gp<void>(fp), sizeof frame};
        if (process_vm_readv(getpid(), &to, 1, &from, 1, 0) != static_cast<ssize_t>(sizeof frame)) break;
        line(frame[1]);
        if (frame[0] <= fp) break;
        fp = frame[0];
    }
}

void stop(const char* fmt, ...) {
    char text[512];
    va_list v;
    va_start(v, fmt);
    std::vsnprintf(text, sizeof text, fmt, v);
    va_end(v);
    logf("[dcomp] STOP: %s", text);
    if (t_self && t_self->in_call.load()) dump_state(t_self->in_call.load(), 0);
    log_stack(reinterpret_cast<u64>(__builtin_frame_address(0)), 0);
    log_recent_syscalls(8);
    leave_whole();
    fatal("[dcomp] the driver cannot go on");
}

// ---- structured exceptions ----------------------------------------------------------------

namespace {

u32 word(u32 rva) { return at<u32>(g_image, rva); }
template <typename T>
T on_stack(u64 a) {
    return *gp<T>(a);
}

// Undoes the prologue of a function: r is then in its caller, after the call. Only for places in a function's
// body, which is where all handlers cover.
bool leave_function(Registers& r, u32 unwind, bool leaf) {
    auto& x = r.x;
    if (leaf) {
        r.pc = x[30];
        return true;
    }
    if (unwind & 3) {  // packed: RegF, RegI, H, CR, FrameSize
        u32 floats = unwind >> 13 & 7, ints = unwind >> 16 & 15, home = unwind >> 20 & 1, chain = unwind >> 21 & 3, frame = (unwind >> 23) * 16;
        u32 int_bytes = ints * 8 + (chain == 1 ? 8 : 0), float_bytes = floats ? floats * 8 + 8 : 0;
        u32 saved = (int_bytes + float_bytes + home * 64 + 15) & ~15u;
        u64 sp = r.sp;
        if (chain >= 2) x[29] = on_stack<u64>(sp), x[30] = on_stack<u64>(sp + 8);
        sp += frame - saved;
        for (u32 i = 0; i < ints; ++i) x[19 + i] = on_stack<u64>(sp + 8 * i);
        if (chain == 1) x[30] = on_stack<u64>(sp + 8 * ints);
        if (floats)
            for (u32 i = 0; i <= floats; ++i) r.d[i] = on_stack<double>(sp + int_bytes + 8 * i);
        r.sp = sp + saved;
        r.pc = x[30];
        return true;
    }
    u32 h = word(unwind), epilogues = h >> 22 & 31, words = h >> 27, at_code = unwind + 4;
    if (!epilogues && !words) {
        epilogues = word(at_code) & 0xFFFF;
        words = word(at_code) >> 16 & 0xFF;
        at_code += 4;
    }
    if (!(h >> 21 & 1)) at_code += 4 * epilogues;
    const u8 *p = gp<u8>(g_image + at_code), *end = p + 4 * words;
    u64& sp = r.sp;
    auto pair = [&](u32 n, u64 a) { x[n] = on_stack<u64>(a), x[n + 1] = on_stack<u64>(a + 8); };
    while (p < end) {
        u32 b = p[0], w = b << 8 | (p + 1 < end ? p[1] : 0), n;
        if (b < 0x20) sp += b * 16, p += 1;                                          // alloc_s
        else if (b < 0x40) pair(19, sp), sp += (b & 31) * 8, p += 1;                 // save_r19r20_x
        else if (b < 0x80) pair(29, sp + (b & 63) * 8), p += 1;                      // save_fplr
        else if (b < 0xC0) pair(29, sp), sp += ((b & 63) + 1) * 8, p += 1;           // save_fplr_x
        else if (b < 0xC8) sp += (w & 0x7FF) * 16, p += 2;                           // alloc_m
        else if (b < 0xCC) pair(19 + (w >> 6 & 15), sp + (w & 63) * 8), p += 2;      // save_regp
        else if (b < 0xD0) pair(19 + (w >> 6 & 15), sp), sp += ((w & 63) + 1) * 8, p += 2;               // save_regp_x
        else if (b < 0xD4) x[19 + (w >> 6 & 15)] = on_stack<u64>(sp + (w & 63) * 8), p += 2;             // save_reg
        else if (b < 0xD6) x[19 + (w >> 5 & 15)] = on_stack<u64>(sp), sp += ((w & 31) + 1) * 8, p += 2;  // save_reg_x
        else if (b < 0xD8) {                                                                             // save_lrpair
            x[19 + 2 * (w >> 6 & 7)] = on_stack<u64>(sp + (w & 63) * 8);
            x[30] = on_stack<u64>(sp + (w & 63) * 8 + 8), p += 2;
        } else if (b < 0xDC) {  // save_fregp, save_fregp_x
            n = w >> 6 & 7;
            u64 a = b < 0xDA ? sp + (w & 63) * 8 : sp;
            r.d[n] = on_stack<double>(a);
            if (n < 7) r.d[n + 1] = on_stack<double>(a + 8);
            if (b >= 0xDA) sp += ((w & 63) + 1) * 8;
            p += 2;
        } else if (b < 0xDE) r.d[w >> 6 & 7] = on_stack<double>(sp + (w & 63) * 8), p += 2;       // save_freg
        else if (b == 0xDE) r.d[w >> 5 & 7] = on_stack<double>(sp), sp += ((w & 31) + 1) * 8, p += 2;  // save_freg_x
        else if (b == 0xE0) sp += (u64(p[1]) << 16 | p[2] << 8 | p[3]) * 16, p += 4;              // alloc_l
        else if (b == 0xE1) sp = x[29], p += 1;                                                   // set_fp
        else if (b == 0xE2) sp = x[29] - p[1] * 8, p += 2;                                        // add_fp
        else if (b == 0xE3) p += 1;                                                               // nop
        else if (b == 0xE4 || b == 0xE5) break;                                                   // end
        else {
            logf("[dcomp] unwind code %02x", b);
            return false;
        }
    }
    r.pc = x[30];
    return true;
}

}  // namespace

bool find_handler(Registers& r, u32 code, u64 address, bool called) {
    Headers h(g_image);
    const u32* table = gp<u32>(g_image + h.directory(3));
    const u64 fault_pc = r.pc;
    for (int depth = 0; depth < 32; ++depth) {
        if (!in_image(r.pc)) return false;
        u32 pc = static_cast<u32>(r.pc - g_image) - (depth || called ? 4 : 0), start = 0, unwind = 0;
        for (u32 lo = 0, hi = h.directory_size(3) / 8; lo < hi;) {
            u32 m = (lo + hi) / 2;
            if (table[2 * m] <= pc) start = table[2 * m], unwind = table[2 * m + 1], lo = m + 1;
            else hi = m;
        }
        u32 length = !start ? 0 : (unwind & 3 ? unwind >> 2 & 0x7FF : word(unwind) & 0x3FFFF) * 4;
        bool leaf = !start || pc >= start + length;
        if (leaf && (depth || called)) return false;
        if (!leaf && !(unwind & 3) && word(unwind) >> 20 & 1) {  // a handler, and its table of scopes behind the codes
            u32 head = word(unwind), epilogues = head >> 22 & 31, words = head >> 27, o = unwind + 4;
            if (!epilogues && !words) {
                epilogues = word(o) & 0xFFFF;
                words = word(o) >> 16 & 0xFF;
                o += 4;
            }
            if (!(head >> 21 & 1)) o += 4 * epilogues;
            o += 4 * words + 4;
            for (u32 n = word(o), i = 0; i < n && n < 256; ++i) {
                const u32* scope = gp<u32>(g_image + o + 4 + 16 * i);  // {from, to, filter, target}
                if (pc < scope[0] || pc >= scope[1]) continue;
                if (!scope[3]) {  // a __finally block: {.., handler, 0}, called as (1, frame)
                    call(g_image + scope[2], 1, r.x[29]);
                    continue;
                }
                i32 answer = 1;
                if (scope[2] != 1) {
                    ExceptionRecord record{};
                    record.ExceptionCode = code;
                    record.ExceptionAddress = fault_pc;
                    record.NumberParameters = 2;
                    record.ExceptionInformation[0] = 1;
                    record.ExceptionInformation[1] = address;
                    Context context{};
                    u64 pointers[2] = {reinterpret_cast<u64>(&record), reinterpret_cast<u64>(&context)};
                    answer = static_cast<i32>(call(g_image + scope[2], reinterpret_cast<u64>(pointers), r.x[29]));
                }
                if (answer < 0) return false;  // to go on where it was: nobody here does that
                if (answer > 0) {
                    r.x[0] = code;
                    r.pc = g_image + scope[3];
                    return true;
                }
            }
        }
        if (!leave_function(r, unwind, leaf)) return false;
    }
    return false;
}

}  // namespace pn::dcomp
