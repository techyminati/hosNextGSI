#include <atomic>
#include <unistd.h>


#include "syscall.hpp"
#include <unistd.h>


#include "win32k/session.hpp"
#include "win32k/win32k.hpp"
#include "vm.hpp"
#include "wow/wow.hpp"

#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_map>
#include <deque>
#include <mutex>
#include <vector>

#include "callcheck.hpp"
#include "image.hpp"
#include "ke.hpp"
#include "log.hpp"

namespace pn {

namespace {
struct Slot {
    const char* name = nullptr;
    Handler fn = nullptr;
    bool own_locks = false;
};

std::unordered_map<std::string, Slot>& registry() {
    static std::unordered_map<std::string, Slot> r;
    return r;
}

Slot g_table[0x10000];
std::atomic<bool> g_refused[0x10000];  // which services that are not implemented have been logged
std::deque<std::string> g_names;  // owns the names of unimplemented services (never moves them)
}  // namespace

SyscallRegistration::SyscallRegistration(const char* name, Handler h, Locks l) { registry()[name] = {name, h, l == OwnLocks}; }

void bind_syscalls(u64 base, const char* image_name) {
    static std::mutex mu;  // win32u.dll is bound when it is mapped, and two threads may do that at once
    std::lock_guard<std::mutex> lock(mu);
    int bound = 0, total = 0;
    pe_exports(base, [&](const char* name, u64 va) {
        if (name[0] != 'N' || name[1] != 't') return;
        u32 insn = *gp<u32>(va);
        if ((insn & 0xFFE0001F) != 0xD4000001) return;  // svc #imm16
        u32 ssn = (insn >> 5) & 0xFFFF;
        ++total;
        auto it = registry().find(name);
        Slot& s = g_table[ssn];
        if (it != registry().end()) {
            s = it->second;
            ++bound;
        } else if (!s.name) {
            g_names.emplace_back(name);
            s.name = g_names.back().c_str();
        }
    });
    PN_INFO("[syscall] %s: %d services, %d implemented", image_name, total, bound);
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

void bind_service(u32 ssn, const char* name) { g_table[ssn & 0xFFFF] = registry().at(name); }

void dispatch_syscall(u32 ssn, Call& c) {
    const Slot& s = g_table[ssn & 0xFFFF];
    u64 r;
    // A buffer on the stack may be in a guard page that nothing has touched, and Linux would refuse to write there.
    if (c.th && c.th->teb && c.sp() < *gp<u64>(c.th->teb + 0x10)) grow_stack(c.sp());
    // A thread becomes a GUI thread on its first win32k call.
    // One lock guards win32k's state, for the length of a service (graphics kernel calls apart).
    bool user = (ssn & 0x1000) && !s.own_locks && !(s.name && std::strncmp(s.name, "NtGdiDdDDI", 10) == 0);
    // Windows code never runs with the user lock held; if it did, the desktop would soon stop.
    if (win32k::user_lock_held()) {
        logf("[session] thread %d came into %s with the user lock", gettid(), syscall_name(ssn));
        win32k::user_unlock_all();
    }
    if (ssn & 0x1000) win32k::show_composition(true);
    if (user) {
        if (c.th && !c.th->win32) win32k::thread_attach(c);
        win32k::user_lock();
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
        r = g_check_calls ? checked_call(s.fn, s.name, c) : s.fn(c);
        if (user && win32k::watched_pixel_changed()) {
            logf("[watch] %s(%llx, %llx, %llx, %llx, %llx) by %llu", s.name, (unsigned long long)c.x(0), (unsigned long long)c.x(1),
                 (unsigned long long)c.x(2), (unsigned long long)c.x(3), (unsigned long long)c.x(4), (unsigned long long)c.th->tid);
            dump_state(c.uc, 0);
        }
        if (recent) recent->result = static_cast<u32>(r);
        if (static_cast<NTSTATUS>(r) == st::ACCESS_DENIED && !(ssn & 0x1000)) PN_REFUSED("[syscall] %s: access denied", s.name);
        // On Windows an exception, in a program that has asked for it (NtSetInformationProcess, class 0x36)
        if (static_cast<NTSTATUS>(r) == st::INVALID_HANDLE && process().cell && process().cell->kept.strict_handles)
            PN_REFUSED("[syscall] %s: the handle %llx, or another it was given, is not valid", s.name, (unsigned long long)c.x(0));
        if (g_verbose >= 2 && !c.replaced) logf("    -> %08llx", (unsigned long long)r);
        if (g_verbose >= 3 && !(ssn & 0x1000) && !nt_success(static_cast<NTSTATUS>(r))) {
            // Guest frame-pointer chain, PAC bits stripped, to find who issued a failing call.
            u64 mask = AddressSpace::get().limit() - 1;
            u64 fp = c.uc->uc_mcontext.regs[29];
            std::string bt;
            for (int k = 0; k < 10 && fp && AddressSpace::get().readable(fp, 16); ++k) {
                char b[24];
                std::snprintf(b, sizeof(b), " %llx", (unsigned long long)(*gp<u64>(fp + 8) & mask));
                bt += b;
                fp = *gp<u64>(fp);
            }
            logf("    from lr=%llx%s", (unsigned long long)(c.uc->uc_mcontext.regs[30] & mask), bt.c_str());
        }
    } else {
        const char* name = s.name ? s.name : "unknown service";
        const bool status = !(ssn & 0x1000) || win32k::returns_status(name);
        if (!g_refused[ssn & 0xFFFF].exchange(true))  // once in each process
            PN_INFO("[syscall] %s (0x%x) is not implemented (%llx, %llx, %llx, %llx): refused with %s", name, ssn, (unsigned long long)c.x(0),
                    (unsigned long long)c.x(1), (unsigned long long)c.x(2), (unsigned long long)c.x(3), status ? "a status" : "0");
        // The failure of the other win32k services, which return BOOLs, handles and counts, is 0 (win32k/returns.cpp).
        r = status ? st::NOT_IMPLEMENTED : 0;
        if (!status && c.th && c.th->teb) *gp<u32>(c.th->teb + 0x68) = 120;  // LastErrorValue: ERROR_CALL_NOT_IMPLEMENTED
    }
    if (user) win32k::user_unlock();
    c.result = r;
}

}  // namespace pn
