#include <algorithm>
#include <array>
#include <atomic>
#include <unistd.h>


#include "syscall.hpp"
#include <unistd.h>


#include "win32k/session.hpp"
#include "win32k/win32k.hpp"
#include "vm.hpp"

#include <cstdlib>
#include <chrono>
#include <cstring>
#include <exception>
#include <utility>
#include <string>
#include <unordered_map>
#include <deque>
#include <vector>

#include "boot.hpp"
#include "image.hpp"
#include "log.hpp"

namespace pn {

namespace {
struct Slot {
    const char* name = nullptr;
    Handler fn = nullptr;
};

std::unordered_map<std::string, Handler>& registry() {
    static std::unordered_map<std::string, Handler> r;
    return r;
}

Slot g_table[0x10000];
std::deque<std::string> g_names;  // owns the names of unimplemented services (never moves them)
}  // namespace

SyscallRegistration::SyscallRegistration(const char* name, Handler h) { registry()[name] = h; }

void bind_syscalls(u64 base, const char* image_name) {
    if (g_ec) {  // the numbers are the ones of the ARM64 view
        g_ec = false;
        NTSTATUS s;
        const std::string n = image_name;
        auto sec = open_image_section(u"\\??\\C:\\Windows\\System32\\" + std::u16string(n.begin(), n.end()), s);
        u64 at = 0;
        if (sec && nt_success(map_image(sec, at))) bind_syscalls(at, image_name);
        g_ec = true;
        return;
    }
    int bound = 0, total = 0;
    pe_exports(base, [&](const char* name, u64 va) {
        if (name[0] != 'N' || name[1] != 't') return;
        u32 insn = *gp<u32>(va);
        if (!is_service_call(insn)) return;
        u32 ssn = (insn >> 5) & 0xFFFF;
        ++total;
        auto it = registry().find(name);
        Slot& s = g_table[ssn];
        if (it != registry().end()) {
            s.name = it->first.c_str();
            s.fn = it->second;
            ++bound;
        } else if (!s.name) {
            g_names.emplace_back(name);
            s.name = g_names.back().c_str();
        }
    });
    PN_INFO("[syscall] %s: %d services, %d implemented", image_name, total, bound);
}

u32 syscall_number(std::string_view name) {
    for (u32 n = 0; n < 0x10000; ++n)
        if (g_table[n].name && name == g_table[n].name) return n;
    fatal("ntdll.dll has no %s", std::string(name).c_str());
}

const char* syscall_name(u32 ssn) { return ssn < 0x10000 && g_table[ssn].name ? g_table[ssn].name : "?"; }

// ---- the last services called, for a report of what went wrong ----
namespace {
struct Recent {
    u32 ssn, tid, result;
    u64 a[4];
};
constexpr u32 kRecent = 1024;
Recent g_recent[kRecent];
std::atomic<u32> g_recent_at{0};
}  // namespace

void log_recent_syscalls(u32 count) {
    u32 end = g_recent_at.load();
    for (u32 i = end > count ? end - count : 0; i != end; ++i) {
        const Recent& r = g_recent[i % kRecent];
        logf("  %6u %s(%llx, %llx, %llx, %llx) -> %x", r.tid, syscall_name(r.ssn), (unsigned long long)r.a[0], (unsigned long long)r.a[1],
             (unsigned long long)r.a[2], (unsigned long long)r.a[3], r.result);
    }
}

// Who issued a system call: the return addresses along the guest's frame pointers, PAC bits stripped.
static std::string callers(Call& c) {
    u64 mask = AddressSpace::get().limit() - 1;
    u64 fp = c.uc->uc_mcontext.regs[29];
    char b[24];
    std::snprintf(b, sizeof(b), " %llx", (unsigned long long)(c.uc->uc_mcontext.regs[30] & mask));
    std::string bt = b;
    for (int k = 0; k < 16 && fp && AddressSpace::get().readable(fp, 16); ++k) {
        std::snprintf(b, sizeof(b), " %llx", (unsigned long long)(*gp<u64>(fp + 8) & mask));
        bt += b;
        fp = *gp<u64>(fp);
    }
    return bt;
}

// POCKETNT_COUNT=10 logs every that many seconds which services this process called most, and for how long.
static void count_call(u32 ssn, u64 ns) {
    struct Count { std::atomic<u32> calls; std::atomic<u64> ns; };
    static auto* all = new Count[0x10000]();
    static const u64 every = [] {
        const u64 s = std::strtoull(std::getenv("POCKETNT_COUNT"), nullptr, 10);
        return (s ? s : 10) * 1000000000ull;
    }();
    static std::atomic<u64> since{0};
    auto& n = all[ssn & 0xFFFF];
    n.calls.fetch_add(1, std::memory_order_relaxed);
    n.ns.fetch_add(ns, std::memory_order_relaxed);
    const u64 now = std::chrono::steady_clock::now().time_since_epoch().count();
    u64 from = since.load();
    if (!from) since.compare_exchange_strong(from, now);
    if (!from || now - from < every || !since.compare_exchange_strong(from, now)) return;
    std::vector<std::array<u64, 3>> top;
    u64 calls = 0;
    for (u32 i = 0; i < 0x10000; ++i)
        if (u32 k = all[i].calls.exchange(0)) top.push_back({k, all[i].ns.exchange(0), i}), calls += k;
    std::sort(top.rbegin(), top.rend());
    const double s = (now - from) / 1e9;
    std::string line;
    char b[96];
    for (size_t i = 0; i < top.size() && i < 16; ++i) {
        std::snprintf(b, sizeof(b), " %s %.0f/s %.1f us,", syscall_name(u32(top[i][2])), top[i][0] / s, top[i][1] / 1e3 / top[i][0]);
        line += b;
    }
    logf("[count] %.0f calls a second:%s", calls / s, line.c_str());
}

// The entry and return can be separated by other threads or nested callbacks.
// Keep arguments out of this stream. A return value is not always an NTSTATUS.
enum class NtTrace { Off, Errors, All };

static NtTrace nt_trace_mode() {
    const char* mode = std::getenv("POCKETNT_NTTRACE");
    if (mode && !std::strcmp(mode, "all")) return NtTrace::All;
    if (mode && !std::strcmp(mode, "errors")) return NtTrace::Errors;
    return NtTrace::Off;
}

void dispatch_syscall(u32 ssn, Call& c) {
    const Slot& s = g_table[ssn & 0xFFFF];
    static const NtTrace mode = nt_trace_mode();
    const bool trace = mode != NtTrace::Off && !(ssn & 0x1000) && log_details();
    static std::atomic<u64> sequence{0};
    unsigned long long id = 0, tid = 0;
    if (trace) {
        id = sequence.fetch_add(1, std::memory_order_relaxed) + 1;
        tid = c.th ? c.th->tid : 0;
        if (mode == NtTrace::All)
            logf("[nt1] %d %llu %llu %04x %s enter", getpid(), tid, id, ssn, syscall_name(ssn));
    }
    u64 r;
    // A thread becomes a GUI thread on its first win32k call.
    // One lock guards win32k's state, for the length of a service (graphics kernel calls apart).
    bool user = (ssn & 0x1000) && !(s.name && std::strncmp(s.name, "NtGdiDdDDI", 10) == 0);
    // Windows code never runs with the user lock held; if it did, the desktop would soon stop.
    if (win32k::user_lock_held()) {
        logf("[session] thread %d came into %s with the user lock", gettid(), syscall_name(ssn));
        win32k::user_unlock_all();
    }
    if (ssn & 0x1000) win32k::show_composition(true);
    if (user) {
        if (c.th && !c.th->win32) win32k::thread_attach(c);
        win32k::user_lock_for(ssn);
    }
    if (s.fn) {
        if (g_verbose >= 2) {
            logf("[%llu] %s(%llx, %llx, %llx, %llx, %llx, %llx)", static_cast<unsigned long long>(c.th ? c.th->tid : 0),
                 s.name, (unsigned long long)c.x(0), (unsigned long long)c.x(1), (unsigned long long)c.x(2),
                 (unsigned long long)c.x(3), (unsigned long long)c.x(4), (unsigned long long)c.x(5));
            // POCKETNT_STACK=NtSomething logs who calls that service.
            static const char* stack = std::getenv("POCKETNT_STACK");
            if (stack && std::strcmp(stack, s.name) == 0) dump_state(c.uc, 0);
        }
        Recent* recent = nullptr;
        if (g_verbose >= 1) {
            recent = &g_recent[g_recent_at.fetch_add(1) % kRecent];
            *recent = {ssn, static_cast<u32>(c.th ? c.th->tid : 0), 0x103, {c.x(0), c.x(1), c.x(2), c.x(3)}};
        }
        // POCKETNT_SLOW=300 logs the services that take that many milliseconds, and who called them.
        static const u64 slow = std::getenv("POCKETNT_SLOW") ? std::strtoull(std::getenv("POCKETNT_SLOW"), nullptr, 10) : 0;
        static const bool count = std::getenv("POCKETNT_COUNT") != nullptr;
        u64 args[4]{};
        std::chrono::steady_clock::time_point began;
        if (slow || count) {
            for (int i = 0; i < 4; ++i) args[i] = c.x(i);
            began = std::chrono::steady_clock::now();
        }
        const u32 bad_before = c.th ? std::exchange(c.th->bad_pointer, 0) : 0;  // of the service that called back to here
        try {
            r = s.fn(c);
        } catch (const std::exception& e) {  // a length that cannot be
            PN_INFO("[syscall] %s: %s", s.name, e.what());
            r = (ssn & 0x1000) ? 0 : st::ACCESS_VIOLATION;
        }
        if (c.th && std::exchange(c.th->bad_pointer, bad_before) && !c.replaced) {
            PN_INFO("[syscall] %s: access violation", s.name);
            r = (ssn & 0x1000) ? 0 : st::ACCESS_VIOLATION;
        }
        if (count) count_call(ssn, (std::chrono::steady_clock::now() - began).count());
        if (slow) {
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - began).count();
            if (u64(ms) >= slow)
                logf("[slow] %llu: %s(%llx, %llx, %llx, %llx) took %lld ms -> %x from%s", (unsigned long long)(c.th ? c.th->tid : 0), s.name, (unsigned long long)args[0],
                     (unsigned long long)args[1], (unsigned long long)args[2], (unsigned long long)args[3], static_cast<long long>(ms), static_cast<u32>(r), callers(c).c_str());
        }
        if (user && win32k::watched_pixel_changed()) {
            logf("[watch] %s(%llx, %llx, %llx, %llx, %llx) by %llu", s.name, (unsigned long long)c.x(0), (unsigned long long)c.x(1),
                 (unsigned long long)c.x(2), (unsigned long long)c.x(3), (unsigned long long)c.x(4), (unsigned long long)c.th->tid);
            dump_state(c.uc, 0);
        }
        if (recent) recent->result = static_cast<u32>(r);
        if (static_cast<NTSTATUS>(r) == st::ACCESS_DENIED && !(ssn & 0x1000)) PN_INFO("[syscall] %s: access denied", s.name);
        if (g_verbose >= 2 && !c.replaced) logf("    -> %08llx", (unsigned long long)r);
        if (g_verbose >= 3 && !(ssn & 0x1000) && !nt_success(static_cast<NTSTATUS>(r))) {
            logf("    from%s", callers(c).c_str());
        }
    } else {
        // A program may ask many times a second: a few lines of each say it all.
        static std::atomic<u8> said[0x2000];
        if (g_verbose >= 2 || said[ssn & 0x1FFF].load(std::memory_order_relaxed) < 3) {
            said[ssn & 0x1FFF].fetch_add(1, std::memory_order_relaxed);
            PN_INFO("[syscall] %s (0x%x) is not implemented (%llx, %llx, %llx, %llx)", s.name ? s.name : "unknown service",
                    ssn, (unsigned long long)c.x(0), (unsigned long long)c.x(1), (unsigned long long)c.x(2),
                    (unsigned long long)c.x(3));
        }
        // win32k services return BOOLs, handles and counts: 0 is their failure.
        r = (ssn & 0x1000) ? 0 : st::NOT_IMPLEMENTED;
    }
    if (user) win32k::user_unlock();
    if (trace && (mode == NtTrace::All || (!c.replaced && (!s.fn || (u32(r) >> 30) == 3)))) {
        if (c.replaced)
            logf("[nt1] %d %llu %llu %04x %s replaced", getpid(), tid, id, ssn, syscall_name(ssn));
        else
            logf("[nt1] %d %llu %llu %04x %s %s %08x", getpid(), tid, id, ssn, syscall_name(ssn),
                 s.fn ? "return" : "missing", u32(r));
    }
    if (!c.replaced) c.x(0) = r;
}

}  // namespace pn
