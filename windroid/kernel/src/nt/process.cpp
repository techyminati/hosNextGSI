// Process, thread, context and token services.
#include <sched.h>
#include <signal.h>
#include <unistd.h>

#include "../win32k/gpu.hpp"
#include "../boot.hpp"
#include "../debug.hpp"
#include "../image.hpp"
#include "../hostinfo.hpp"
#include "../fs.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../owner.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"
#include "protection.hpp"
#include "security.hpp"
#include "token.hpp"

namespace pn {

bool is_self_process(u64 h) {
    if (h == kCurrentProcess) return true;
    auto o = handles().get(h);
    return o && o.get() == &process();
}
NTSTATUS not_this_process(u64 h) {
    if (h == kCurrentThread) return st::OBJECT_TYPE_MISMATCH;
    const auto o = handles().get(h);
    return !o ? st::INVALID_HANDLE : o->type != ObjType::Process ? st::OBJECT_TYPE_MISMATCH : st::NOT_SUPPORTED;
}

static std::shared_ptr<Thread> thread_of(Call& c, u64 h, NTSTATUS& s) {
    s = st::SUCCESS;
    if (h == kCurrentThread) return find_thread(c.th->tid);
    return ref_as<Thread>(h, ObjType::Thread, s);
}


// ---- process information --------------------------------------------------------------------

// What a parent can ask about a child process.
// What the phone accounts for a process: the same for this one and others.
static NTSTATUS query_usage(int host_pid, u32 cls, u64 buf, u32 len, u32* ret) {
    HostProcess h;
    if (host_pid) host_process(host_pid, h, false);
    switch (cls) {
        case 1: {  // ProcessQuotaLimits (EX): {two pools, the least and most working set, page file, time, ...}. No limits
            // are set here; the working set is what every Windows process starts with.
            u64 v[11] = {~0ull, ~0ull, 0x32000, 0x159000, ~0ull, ~0ull};
            const u32 n = len == 0x30 ? 0x30 : 0x58;
            if (ret) *ret = n;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            std::memcpy(gp<void>(buf), v, n);
            return st::SUCCESS;
        }
        case 2: {  // ProcessIoCounters {read, write, other operations; the bytes of each}
            u64 v[6] = {h.read_ops, h.write_ops, 0, h.read_bytes, h.write_bytes, 0};
            return put_fixed(buf, len, ret, v);
        }
        case 3: {  // ProcessVmCounters, and with PrivateUsage and more (EX, EX2)
            u64 v[14] = {h.virtual_size, h.virtual_size, h.faults, h.working_set, h.working_set, 0, 0, 0, 0,
                         h.private_size, h.private_size, h.private_size, h.private_size, 0};
            u32 n = len >= 0x70 ? 0x70 : len >= 0x60 ? 0x60 : 0x58;
            if (ret) *ret = n;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            std::memcpy(gp<void>(buf), v, n);
            return st::SUCCESS;
        }
        case 4: {  // ProcessTimes {created, exited, kernel, user}
            u64 v[4] = {h.created, 0, h.kernel, h.user};
            return put_fixed(buf, len, ret, v);
        }
        case 0x13: return put_fixed<u32>(buf, len, ret, 0);  // ProcessWx86Information
        case 0x26: {  // ProcessCycleTime {accumulated, current}
            u64 v[2] = {(h.user + h.kernel) * 200, 0};
            return put_fixed(buf, len, ret, v);
        }
        case 0x45: {  // ProcessJobMemoryInformation {shared, private, its peak; the job's limits for private memory and in all}
            // RMClient.dll asks for it when an app goes to the background, and the app ends if it gets no answer. Jobs have
            // no limits for memory here.
            u64 v[5] = {0, h.private_size, h.private_size, ~0ull, ~0ull};
            return put_fixed(buf, len, ret, v);
        }
    }
    return st::INVALID_INFO_CLASS;
}

static bool is_usage(u32 cls) { return cls >= 1 && cls <= 4 || cls == 0x13 || cls == 0x26 || cls == 0x45; }

// What NtSetInformationProcess keeps, of any process.
static bool is_kept(u32 cls) { return cls == 0xC || cls == 0x12 || cls == 0x1D || cls == 0x21 || cls == 0x27 || cls == 0x31 || cls == 0x34; }

static NTSTATUS query_kept(const Process& p, u32 cls, u64 buf, u32 len, u32* ret) {
    const auto kept = p.cell ? p.cell->kept : decltype(ke::Cell::kept){};
    switch (cls) {
        case 0x0C: return put_fixed<u32>(buf, len, ret, kept.error_mode);        // ProcessDefaultHardErrorMode
        case 0x12: return put_fixed<u16>(buf, len, ret, kept.priority_class << 8);  // ProcessPriorityClass {Foreground, class}
        case 0x1D: return put_fixed<u32>(buf, len, ret, kept.critical);          // ProcessBreakOnTermination
        case 0x21: return put_fixed<u32>(buf, len, ret, kept.io_priority);       // ProcessIoPriority
        case 0x27: return put_fixed<u32>(buf, len, ret, kept.page_priority);     // ProcessPagePriority
        case 0x31: return put_fixed<u64>(buf, len, ret, kept.console_host);      // ProcessConsoleHostProcess
    }
    if (len < 8) return st::INFO_LENGTH_MISMATCH;  // ProcessMitigationPolicy {Policy: in, Flags: out}
    const u32 policy = *gp<u32>(buf);
    if (policy >= std::size(kept.mitigations)) return st::INVALID_PARAMETER;
    *gp<u32>(buf + 4) = kept.mitigations[policy];
    if (ret) *ret = 8;
    return st::SUCCESS;
}

// ProcessBasicInformation, also in its long form: its size in front, flags behind.
template <typename T>
static NTSTATUS put_basic(u64 buf, u32 len, u32* ret, const T& pbi, const Process& p) {
    if (len != 0x40 || *gp<u64>(buf) < 0x40) return put_fixed(buf, len, ret, pbi);
    std::memcpy(gp<void>(buf + 8), &pbi, 0x30);
    *gp<u64>(buf + 0x38) = protection_of(p) ? 1 : 0;  // IsProtectedProcess
    if (ret) *ret = 0x40;
    return st::SUCCESS;
}

static NTSTATUS query_remote_process(Process& p, u32 cls, u64 buf, u32 len, u32* ret) {
    std::unique_lock lk(wait_mutex());
    u32 status = p.status();
    lk.unlock();
    if (is_usage(cls)) return query_usage(p.host_pid, cls, buf, len, ret);
    if (is_kept(cls)) return query_kept(p, cls, buf, len, ret);
    switch (cls) {
        case 0: {  // ProcessBasicInformation
            struct {
                u32 ExitStatus, pad0;
                u64 PebBaseAddress, AffinityMask;
                int32_t BasePriority;
                u32 pad1;
                u64 UniqueProcessId, InheritedFromUniqueProcessId;
            } pbi{status, 0, p.peb, (1ull << g_config.cpus) - 1, p.cell ? p.cell->kept.base_priority : 8, 0, p.pid, p.cell ? p.cell->parent : process().pid};
            return put_basic(buf, len, ret, pbi, p);
        }
        case 0x1B: return put_ustring_info(buf, len, ret, device_path(p.image_path));
        case 0x2B: {
            std::u16string dos = p.image_path.rfind(u"\\??\\", 0) == 0 ? p.image_path.substr(4) : p.image_path;
            return put_ustring_info(buf, len, ret, dos);
        }
        case 0x25: return put_fixed(buf, len, ret, p.image);  // ProcessImageInformation
        case 0x3C: return put_ustring_info(buf, len, ret, p.command_line);  // ProcessCommandLineInformation
        case 0x1A: return put_fixed<u64>(buf, len, ret, p.peb32);  // ProcessWow64Information
        case 0x18: return put_fixed<u32>(buf, len, ret, p.stand_in ? p.session : owner().session);  // ProcessSessionInformation
        case 0x14: return put_fixed<u32>(buf, len, ret, 32);
        case 0x3D: return put_fixed<u8>(buf, len, ret, protection_of(p));  // ProcessProtectionInformation
    }
    PN_REFUSED("[process] NtQueryInformationProcess class 0x%x on a child not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtQueryInformationProcess) {
    if (auto rp = remote_process(c.arg(0))) return query_remote_process(*rp, c.arg32(1), c.arg(2), c.arg32(3), out_ptr<u32>(c.arg(4)));
    if (!is_self_process(c.arg(0))) return not_this_process(c.arg(0));
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32* ret = out_ptr<u32>(c.arg(4));
    auto& p = process();
    if (is_usage(cls)) return query_usage(getpid(), cls, buf, len, ret);
    if (is_kept(cls)) return query_kept(p, cls, buf, len, ret);
    switch (cls) {
        case 0: {  // ProcessBasicInformation
            struct {
                u32 ExitStatus, pad0;
                u64 PebBaseAddress, AffinityMask;
                int32_t BasePriority;
                u32 pad1;
                u64 UniqueProcessId, InheritedFromUniqueProcessId;
            } pbi{p.exit_status, 0, p.peb, (1ull << g_config.cpus) - 1, p.cell ? p.cell->kept.base_priority : 8, 0, p.pid, p.cell ? p.cell->parent : 0};
            return put_basic(buf, len, ret, pbi, p);
        }
        case 7: return put_fixed<u64>(buf, len, ret, 0);            // ProcessDebugPort
        case 0x17: {  // ProcessDeviceMap (query form): {DriveMap, DriveType[32]}
            struct {
                u32 DriveMap;
                u8 DriveType[32];
            } dm{};
            for (auto& v : volumes()) {
                if (!v.listed) continue;
                dm.DriveMap |= 1u << (v.letter - u'A');
                dm.DriveType[v.letter - u'A'] = v.removable ? 2 : 3;  // DRIVE_REMOVABLE, DRIVE_FIXED
            }
            return put_fixed(buf, len, ret, dm);
        }
        case 0x14: return put_fixed<u32>(buf, len, ret, static_cast<u32>(handles().snapshot().size()));  // ProcessHandleCount
        case 0x33: {  // ProcessHandleInformation
            auto all = handles().snapshot();
            u64 need = 16 + 40 * all.size();
            if (ret) *ret = static_cast<u32>(need);
            if (len < need) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, need);
            *gp<u64>(buf) = all.size();
            u64 at = buf + 16;
            for (auto& [h, e] : all) {
                gp<u64>(at)[0] = h;
                gp<u64>(at)[1] = 1;
                gp<u64>(at)[2] = static_cast<u64>(e.obj.use_count());
                gp<u32>(at)[6] = e.access;
                gp<u32>(at)[7] = static_cast<u32>(e.obj->type) + 2;  // the index of its type
                gp<u32>(at)[8] = e.attributes;
                at += 40;
            }
            return st::SUCCESS;
        }
        case 0x3A: {  // ProcessHandleTable: their values
            auto all = handles().snapshot();
            u32 need = static_cast<u32>(4 * all.size());
            if (ret) *ret = need;
            if (len < need) return st::INFO_LENGTH_MISMATCH;
            for (size_t i = 0; i < all.size(); ++i) gp<u32>(buf)[i] = static_cast<u32>(all[i].first);
            return st::SUCCESS;
        }
        case 0x15: return put_fixed<u64>(buf, len, ret, (1ull << g_config.cpus) - 1);  // ProcessAffinityMask
        case 0x18: return put_fixed<u32>(buf, len, ret, owner().session);  // ProcessSessionInformation
        case 0x1A: return put_fixed<u64>(buf, len, ret, wow::peb32());  // ProcessWow64Information
        case 0x1B: return put_ustring_info(buf, len, ret, device_path(p.image_path));  // ProcessImageFileName
        case 0x1E: return st::PORT_NOT_SET;                         // ProcessDebugObjectHandle
        case 0x1F: return put_fixed<u32>(buf, len, ret, 1);         // ProcessDebugFlags: not debugged
        case 0x22: return put_fixed<u32>(buf, len, ret, 0x0A);      // ProcessExecuteFlags: NX enabled, permanent
        case 0x24: return put_fixed<u32>(buf, len, ret, static_cast<u32>(p.pid * 0x9E3779B1u));  // ProcessCookie
        case 0x25: {  // ProcessImageInformation
            auto sec = AddressSpace::get().section_at(p.image_base);
            if (!sec) return st::UNSUCCESSFUL;
            auto info = image_information(sec->img);
            info.TransferAddress = p.image_base + sec->img.entry_rva;
            return put_fixed(buf, len, ret, info);
        }
        case 0x2B: {  // ProcessImageFileNameWin32
            std::u16string dos = p.image_path.rfind(u"\\??\\", 0) == 0 ? p.image_path.substr(4) : p.image_path;
            return put_ustring_info(buf, len, ret, dos);
        }
        case 0x3D: return put_fixed<u8>(buf, len, ret, protection_of(p));  // ProcessProtectionInformation
        case 0x3C: {  // ProcessCommandLineInformation
            u64 pp = *gp<u64>(p.peb + 0x20);
            return put_ustring_info(buf, len, ret, read_ustr(pp + 0x70));
        }
        case 0x2D: return put_fixed<u32>(buf, len, ret, 0);         // ProcessAffinityUpdateMode: not updated
    }
    PN_REFUSED("[process] NtQueryInformationProcess class 0x%x not supported", cls);
    return st::INVALID_INFO_CLASS;
}

// ProcessTlsInformation: a DLL with implicit TLS was loaded, and the loader hands us a new
// TLS block (ReplaceIndex) or a longer TLS vector (ReplaceVector) for every thread.
// {Flags, OperationType, ThreadDataCount, TlsIndex or PreviousCount} and then one
// {Flags, TlsData, ThreadId} per thread. An entry that was used comes back with Flags 2 and the
// data the thread had before, which the loader then frees.
// With bit 0 of Flags they are those of 32-bit code, whose vector has 32-bit pointers.
template <class Address>
static NTSTATUS replace_tls(u64 buf, u32 len, u32 pointer) {  // where in the 64-bit TEB
    if (len < 16) return st::INFO_LENGTH_MISMATCH;
    u32 op = *gp<u32>(buf + 4);
    u32 count = std::min<u32>(*gp<u32>(buf + 8), (len - 16) / 24);
    u32 index = *gp<u32>(buf + 12);
    if (op > 1) return st::INVALID_PARAMETER;
    u32 used = 0;
    for (auto& th : live_threads()) {
        if (used == count) break;
        u64 vec = th->teb ? *gp<Address>(th->teb + pointer) : 0;  // ThreadLocalStoragePointer
        if (!vec) continue;  // this thread never had TLS: it builds its own when it starts
        u64 e = buf + 16 + 24ull * used++;
        u64 fresh = *gp<u64>(e + 8);
        if (op == 0) {
            *gp<u64>(e + 8) = gp<Address>(vec)[index];
            gp<Address>(vec)[index] = static_cast<Address>(fresh);
        } else {
            std::memcpy(gp<void>(fresh), gp<void>(vec), sizeof(Address) * u64{index});
            *gp<Address>(th->teb + pointer) = static_cast<Address>(fresh);
            // A thread's first vector is empty and lies in its TEB: nothing for the loader to free.
            *gp<u64>(e + 8) = vec == th->teb + pointer ? 0 : vec;
        }
        *gp<u64>(e + 16) = th->tid;
        *gp<u32>(e) = 2;
    }
    for (u32 i = used; i < count; ++i) *gp<u32>(buf + 16 + 24ull * i) = 0;  // the loader frees these
    PN_TRACE("    tls %s %u: %u of %u threads", op ? "vector" : "index", index, used, count);
    return st::SUCCESS;
}

// ProcessThreadStackAllocation: RtlCreateUserStack has the address space for a stack reserved, of a fiber for one, and
// commits the top of it itself. {SIZE_T size, SIZE_T zero bits, void* address: out}, behind 16 bytes in the longer form.
static NTSTATUS reserve_stack(u64 buf, u32 len) {
    if (len != 0x18 && len != 0x28) return st::INFO_LENGTH_MISMATCH;
    u64* info = gp<u64>(buf + (len - 0x18));
    u64 base = 0, size = info[0];
    VmPlacement where;
    where.zero_bits = info[1] ? info[1] : wow::zero_bits();
    NTSTATUS s = AddressSpace::get().allocate(base, size, MEM_RESERVE, PAGE_READWRITE, where);
    if (nt_success(s)) info[2] = base;
    return s;
}

// SeDebugPrivilege, which it takes to make a process or thread critical.
static bool may_debug() {
    auto t = effective_token();
    return t && t->enabled >> 20 & 1;
}

// (ProcessHandle, Class, Information, Length)
NTSYS(NtSetInformationProcess) {
    const u32 cls = c.arg32(1), len = c.arg32(3);
    const u64 in = c.arg(2);
    const bool self = is_self_process(c.arg(0));
    auto p = self ? process_ref() : remote_process(c.arg(0));
    if (!p) return st::INVALID_HANDLE;
    if (NTSTATUS s = handle_rights(c.arg(0), PROCESS_SET_INFORMATION); !nt_success(s)) return s;
    if (cls == 0x23 && self)
        return wow::active() && len >= 16 && *gp<u32>(in) & 1 ? replace_tls<u32>(in, len, wow::kTeb32 + wow::teb32::ThreadLocalStoragePointer)
                                                              : replace_tls<u64>(in, len, 0x58);
    if (cls == 0x29 && self) return reserve_stack(in, len);
    // ProcessDynamicFunctionTableInformation {table, whether it goes}: from RtlAddGrowableFunctionTable, for code that was made at run
    // time. ntdll has the table for exceptions; the kernel's own list is for its walks along user stacks, which are not made here.
    if (cls == 0x35 && self) return len == 0x10 ? st::SUCCESS : st::INFO_LENGTH_MISMATCH;
    if (!p->cell) return st::ACCESS_DENIED;  // we only stand in for it
    auto& kept = p->cell->kept;
    auto sized = [&](u32 size) { return len == size; };
    switch (cls) {
        case 5: {  // ProcessBasePriority, with a flag at the top. Who runs when is for Linux to decide.
            if (!sized(4)) return st::INFO_LENGTH_MISMATCH;
            const u32 v = *gp<u32>(in) & 0x7FFFFFFF;
            if (!v || v > 31) return st::INVALID_PARAMETER;
            kept.base_priority = static_cast<i32>(v);
            return st::SUCCESS;
        }
        case 0xC:  // ProcessDefaultHardErrorMode: kernelbase looks here whether a crash is to be reported
            if (!sized(4)) return st::INFO_LENGTH_MISMATCH;
            kept.error_mode = *gp<u32>(in);
            return st::SUCCESS;
        case 0x12: {  // ProcessPriorityClass {Foreground, class}
            static constexpr u8 kBase[] = {8, 4, 8, 13, 24, 6, 10};  // -, idle, normal, high, realtime, below, above normal
            if (!sized(2)) return st::INFO_LENGTH_MISMATCH;
            const u8 v = gp<u8>(in)[1];
            if (v >= std::size(kBase)) return st::INVALID_PARAMETER;
            kept.priority_class = v;
            kept.base_priority = kBase[v];
            return st::SUCCESS;
        }
        case 0x19:  // ProcessForegroundInformation {Foreground}: longer turns on the processor. That is for Linux to decide, too.
            return sized(1) ? st::SUCCESS : st::INFO_LENGTH_MISMATCH;
        case 0x1D: {  // ProcessBreakOnTermination: when it ends, Windows has to start again (critical_end in ke.cpp)
            if (!sized(4)) return st::INFO_LENGTH_MISMATCH;
            if (!may_debug()) return st::PRIVILEGE_NOT_HELD;
            const bool on = *gp<u32>(in) != 0;
            PN_INFO("[process] %llu is %s critical", (unsigned long long)p->pid, on ? "now" : "no longer");
            kept.critical = on;
            return st::SUCCESS;
        }
        case 0x21:  // ProcessIoPriority, and
        case 0x27:  // ProcessPagePriority, as for threads. The resource manager (psmserviceexthost.dll) sets both for a
                    // program in the background, and ends it before its first instruction when that is refused.
            if (!sized(4)) return st::INFO_LENGTH_MISMATCH;
            if (cls == 0x21 ? *gp<u32>(in) > 4 : !*gp<u32>(in) || *gp<u32>(in) > 5) return st::INVALID_PARAMETER;
            (cls == 0x21 ? kept.io_priority : kept.page_priority) = static_cast<u8>(*gp<u32>(in));
            return st::SUCCESS;
        case 0x31:  // ProcessConsoleHostProcess: its id, with bit 0
            if (!sized(8)) return st::INFO_LENGTH_MISMATCH;
            if (!self || (*gp<u64>(in) & 3) != 1) return st::INVALID_PARAMETER;
            kept.console_host = *gp<u64>(in);
            return st::SUCCESS;
        case 0x34: {  // ProcessMitigationPolicy {Policy, Flags}. They forbid what only a program does that somebody has
                      // broken into: one that works as it was written does the same with and without them.
            if (!sized(8)) return st::INFO_LENGTH_MISMATCH;
            const u32 policy = *gp<u32>(in);
            if (!policy || policy >= std::size(kept.mitigations)) return st::INVALID_PARAMETER;
            kept.mitigations[policy] |= *gp<u32>(in + 4);
            return st::SUCCESS;
        }
        case 0x36:  // ProcessHandleCheckingMode: a bad handle raises an exception. The services ask for it to find their own
                    // mistakes. Here it would hit them for ours, so each goes to the log instead (syscall.cpp).
            if (!sized(4)) return st::INFO_LENGTH_MISMATCH;
            if (*gp<u32>(in) & ~1u) return st::INVALID_PARAMETER;
            kept.strict_handles = *gp<u32>(in);
            return st::SUCCESS;
        case 0x3E:  // ProcessMemoryExhaustion: {Version, Reserved, Type, Value} (16 bytes).
                    // HxTsr.exe (Outlook Mail & Calendar IPC server) enables commit-limit fail-fast on startup and
                    // __fastfail(7)s if rejected.
            return sized(16) ? st::SUCCESS : st::INFO_LENGTH_MISMATCH;
        case 0x47:  // ProcessRaiseUMExceptionOnInvalidHandleClose: CloseHandle switches it off, and it never is on
            if (!sized(4)) return st::INFO_LENGTH_MISMATCH;
            if (*gp<u32>(in)) break;
            return st::SUCCESS;
        case 0x52:  // ProcessEnergyTrackingState: the name under which a svchost's use of the battery is reported. Nobody
                    // measures it, and nothing else reads the name.
            return len < 8 ? st::INFO_LENGTH_MISMATCH : st::SUCCESS;
    }
    return refuse_class("NtSetInformationProcess", cls, len);
}

// ---- thread information ---------------------------------------------------------------------

static i32 priority_of(const Thread& th) {
    const Process& p = th.remote ? *th.remote : process();
    return std::clamp((p.cell ? p.cell->kept.base_priority : 8) + th.priority, 1, 15);
}

NTSYS(NtQueryInformationThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32* ret = out_ptr<u32>(c.arg(4));
    switch (cls) {
        case 0: {  // ThreadBasicInformation
            struct {
                u32 ExitStatus, pad0;
                u64 TebBaseAddress;
                u64 UniqueProcess, UniqueThread;
                u64 AffinityMask;
                int32_t Priority, BasePriority;
            } tbi{th->exit_status, 0, th->teb, th->remote ? th->remote->pid : process().pid, th->tid,
                  (1ull << g_config.cpus) - 1, priority_of(*th), th->priority};
            return put_fixed(buf, len, ret, tbi);
        }
        case 1: {  // ThreadTimes {created, exited, kernel, user}
            u64 v[4] = {};
            HostProcess h;
            host_process(th->remote ? th->remote->host_pid : getpid(), h, true);
            for (const HostThread& t : h.threads)
                if (t.tid == th->tid) v[0] = t.created, v[2] = t.kernel, v[3] = t.user;
            return put_fixed(buf, len, ret, v);
        }
        case 0x17: {  // ThreadCycleTime {accumulated, current}
            u64 v[2] = {};
            HostProcess h;
            host_process(th->remote ? th->remote->host_pid : getpid(), h, true);
            for (const HostThread& t : h.threads)
                if (t.tid == th->tid) v[0] = (t.kernel + t.user) * 200;
            return put_fixed(buf, len, ret, v);
        }
        case 9: return put_fixed<u64>(buf, len, ret, th->start);  // ThreadQuerySetWin32StartAddress
        case 0xC: return put_fixed<u32>(buf, len, ret, live_thread_count() <= 1);  // ThreadAmILastThread
        case 0x10: return put_fixed<u32>(buf, len, ret, 0);  // ThreadIsIoPending
        case 0x11: return put_fixed<u8>(buf, len, ret, 0);   // ThreadHideFromDebugger
        case 0x12: return put_fixed<u32>(buf, len, ret, th->critical);  // ThreadBreakOnTermination
        case 0x14: return put_fixed<u32>(buf, len, ret, th->signaled(nullptr));  // ThreadIsTerminated
        case 0x16: return put_fixed<u32>(buf, len, ret, th->io_priority);
        case 0x18: return put_fixed<u32>(buf, len, ret, th->page_priority);
        case 0x19: return put_fixed<i32>(buf, len, ret, priority_of(*th));  // ThreadActualBasePriority
        case 0x26: return put_ustring_info(buf, len, ret, th->name);        // ThreadNameInformation
        case 0x1E: return put_fixed<u32>(buf, len, ret, 0);  // ThreadDynamicCodePolicyInfo
        case 0x1D:  // ThreadWow64Context
            if (!wow::active() || th->remote) break;
            return wow::get_context(*th, buf, len, ret);
    }
    PN_REFUSED("[thread] NtQueryInformationThread class 0x%x not supported", cls);
    return st::INVALID_INFO_CLASS;
}

// (ThreadHandle, Class, Information, Length)
NTSYS(NtSetInformationThread) {
    const u32 cls = c.arg32(1), len = c.arg32(3);
    const u64 in = c.arg(2);
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    if (s = handle_rights(c.arg(0), THREAD_SET_LIMITED_INFORMATION); !nt_success(s)) return s;
    if ((cls == 3 || cls == 0xA || cls == 0x12 || cls == 0x16 || cls == 0x18 || cls == 0x19) && len != 4) return st::INFO_LENGTH_MISMATCH;
    switch (cls) {
        // Priorities are wishes: Linux decides who runs, and Android what a program may ask for.
        case 3:  // ThreadBasePriority, against the process's: -2..2, or the ends
            if (std::abs(*gp<i32>(in)) > 16) return st::INVALID_PARAMETER;
            th->priority = *gp<i32>(in);
            return st::SUCCESS;
        case 0x19:  // ThreadActualBasePriority
            if (*gp<u32>(in) - 1 > 30) return st::INVALID_PARAMETER;
            th->priority += *gp<i32>(in) - priority_of(*th);
            return st::SUCCESS;
        case 0x16:  // ThreadIoPriority: very low, low, normal, high, critical
            if (*gp<u32>(in) > 4) return st::INVALID_PARAMETER;
            th->io_priority = *gp<u32>(in);
            return st::SUCCESS;
        case 0x18:  // ThreadPagePriority: which pages go first when memory is short
            if (*gp<u32>(in) > 7) return st::INVALID_PARAMETER;
            th->page_priority = *gp<u32>(in);
            return st::SUCCESS;
        case 5: {  // ThreadImpersonationToken, or 0
            if (len != 8) return st::INFO_LENGTH_MISMATCH;
            if (th->remote) break;
            std::shared_ptr<Object> t;
            if (const u64 h = *gp<u64>(in)) {
                t = handles().get(h);
                if (!t) return st::INVALID_HANDLE;
                if (t->type != ObjType::Token) return st::OBJECT_TYPE_MISMATCH;
                if (!static_cast<Token*>(t.get())->impersonation) return st::BAD_TOKEN_TYPE;
            }
            set_thread_token(*th, t);
            return st::SUCCESS;
        }
        case 0xA: {  // ThreadZeroTlsCell: a slot is given to somebody new, who expects 0 in every thread
            const u32 i = *gp<u32>(in);
            if (i >= 64 + 1024) return st::INVALID_PARAMETER;
            for (auto& t : live_threads()) {
                if (!t->teb || !AddressSpace::get().readable(t->teb, 0x1788)) continue;
                if (wow::active()) {  // 32-bit code has slots of its own; the 64-bit kernelbase.dll, with TlsFree, is never here
                    u64 cells = wow::teb_of(*t) + wow::teb32::TlsSlots;
                    if (i >= 64) cells = *gp<u32>(wow::teb_of(*t) + wow::teb32::TlsExpansionSlots), cells -= cells ? 64 * 4 : 0;
                    if (cells) *gp<u32>(cells + u64(i) * 4) = 0;
                    continue;
                }
                u64 cells = t->teb + 0x1480;  // TlsSlots; the rest in TlsExpansionSlots
                if (i >= 64) cells = *gp<u64>(t->teb + 0x1780), cells -= cells ? 64 * 8 : 0;
                if (cells) *gp<u64>(cells + u64(i) * 8) = 0;
            }
            return st::SUCCESS;
        }
        case 0x1D:  // ThreadWow64Context
            if (!wow::active() || th->remote) break;
            return wow::set_context(*th, in, len);
        case 0x11:  // ThreadHideFromDebugger: there is no debugger
            return len ? st::INFO_LENGTH_MISMATCH : st::SUCCESS;
        case 0x12: {  // ThreadBreakOnTermination: as for a process
            if (len != 4) return st::INFO_LENGTH_MISMATCH;
            if (!may_debug()) return st::PRIVILEGE_NOT_HELD;
            if (th->remote) return st::NOT_SUPPORTED;
            const bool on = *gp<u32>(in) != 0;
            ke::Guard g;
            if (on == th->critical) return st::SUCCESS;
            PN_INFO("[process] thread %llu is %s critical", (unsigned long long)th->tid, on ? "now" : "no longer");
            th->critical = on;
            if (process().cell) process().cell->kept.critical_threads += on ? 1 : -1;
            return st::SUCCESS;
        }
        case 0x26:  // ThreadNameInformation
            if (len != 16) return st::INFO_LENGTH_MISMATCH;
            th->name = read_ustr(in);
            return st::SUCCESS;
    }
    return refuse_class("NtSetInformationThread", cls, len);
}

// ---- contexts and exceptions ----------------------------------------------------------------

// False if another thread has sent this one somewhere else.
static bool load_context(Call& c, const Context& ctx) {
    c.replaced = true;
    if (leave_frame(c.uc)) return false;
    context_to_uc(ctx, c.uc);
    // x18 is the TEB and belongs to the kernel: no context a thread loads can change it.
    if (c.th) c.uc->uc_mcontext.regs[18] = c.th->teb;
    return true;
}

NTSYS(NtContinue) {
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(0)), sizeof(ctx));
    bool test_alert = c.arg(1) & 1;
    if (load_context(c, ctx) && test_alert) deliver_apc(c.uc, static_cast<u32>(ctx.X[0]));
    return st::SUCCESS;
}

NTSYS(NtContinueEx) {
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(0)), sizeof(ctx));
    u64 arg = c.arg(1);
    // A small value is a BOOLEAN TestAlert; otherwise a KCONTINUE_ARGUMENT {Type, Flags}.
    bool test_alert = arg < 0x10000 ? (arg & 1) : (*gp<u32>(arg + 4) & 1);
    if (load_context(c, ctx) && test_alert) deliver_apc(c.uc, static_cast<u32>(ctx.X[0]));
    return st::SUCCESS;
}

NTSYS(NtRaiseException) {
    ExceptionRecord rec;
    std::memcpy(&rec, gp<void>(c.arg(0)), sizeof(rec));
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(1)), sizeof(ctx));
    bool first_chance = c.flag(2);
    if (!first_chance) {
        logf("[exception] unhandled exception %08x at %llx, terminating", rec.ExceptionCode,
             (unsigned long long)rec.ExceptionAddress);
        win32k::gpu_program_crashed();
        exit_process(rec.ExceptionCode);
    }
    if (!load_context(c, ctx)) return st::SUCCESS;
    if (g_verbose >= 1) {
        char b[24];
        std::snprintf(b, sizeof b, "raised %08x", rec.ExceptionCode);
        std::string line = b;
        for (u32 i = 0; i < std::min(rec.NumberParameters, 4u); ++i) std::snprintf(b, sizeof b, " %llx", (unsigned long long)rec.ExceptionInformation[i]), line += b;
        std::string from = wow::active() ? wow::callers() : std::string();
        if (from.empty()) from = callers_of(*c.uc);
        log_exception(line + " at" + place_of(rec.ExceptionAddress) + ", called from" + from);
    }
    raise_exception(c.uc, rec);
    return st::SUCCESS;
}

NTSYS(NtGetContextThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    if (s = handle_rights(c.arg(0), THREAD_GET_CONTEXT); !nt_success(s)) return s;
    if (th->remote) return st::NOT_SUPPORTED;
    auto* out = gp<Context>(c.arg(1));
    u32 flags = out->ContextFlags;
    Context cur;
    if (th.get() != c.th) {
        s = thread_context(*th, cur);
        if (!nt_success(s)) return s;
        cur.ContextFlags = flags;
        std::memcpy(out, &cur, sizeof(cur));
        return st::SUCCESS;
    }
    context_from_uc(c.uc, cur);
    cur.X[0] = st::SUCCESS;  // what the caller sees after the call returns
    cur.ContextFlags = flags;
    std::memcpy(out, &cur, sizeof(cur));
    return st::SUCCESS;
}

NTSYS(NtSetContextThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    if (s = handle_rights(c.arg(0), THREAD_SET_CONTEXT); !nt_success(s)) return s;
    if (th->remote) return st::NOT_SUPPORTED;
    Context ctx;
    std::memcpy(&ctx, gp<void>(c.arg(1)), sizeof(ctx));
    if (th.get() != c.th) return set_thread_context(*th, ctx);
    load_context(c, ctx);
    return st::SUCCESS;
}

// ---- termination ----------------------------------------------------------------------------

NTSYS(NtTerminateProcess) {
    u64 h = c.arg(0);
    u32 status = c.arg32(1);
    // ntdll ends a process with STATUS_THREAD_IS_TERMINATING if it needs a critical section on the way out
    // that belonged to one of the threads ended before. What counts is what the program ended with.
    static std::atomic<u32> ends_with{0};
    if (h == 0) ends_with = status;
    else if (status == 0xC000004B && h == ~0ull) status = ends_with;
    if (status >= 0xC0000000u) {
        // A process that ends on an error: where it decided to.
        u64 mask = AddressSpace::get().limit() - 1;
        u64 fp = c.uc->uc_mcontext.regs[29];
        std::string bt;
        for (int k = 0; k < 16 && fp && AddressSpace::get().readable(fp, 16); ++k) {
            char b[24];
            std::snprintf(b, sizeof(b), " %llx", (unsigned long long)(*gp<u64>(fp + 8) & mask));
            bt += b;
            fp = *gp<u64>(fp);
        }
        logf("[process] terminating with 0x%x from%s", status, bt.c_str());
    }
    if (h == 0) {
        // Ends every other thread; the caller goes on to run DLL detach and exit.
        stop_other_threads();
        return st::SUCCESS;
    }
    if (auto rp = remote_process(h)) {
        if (rp->stand_in) return st::ACCESS_DENIED;
        if (NTSTATUS s = handle_rights(h, PROCESS_TERMINATE); !nt_success(s)) return s;
        PN_INFO("[process] ends <%d> with 0x%x, called from%s", rp->host_pid, status, callers_of(*c.uc).c_str());
        return ke::end_process(rp->host_pid, status) ? st::SUCCESS : st::PROCESS_IS_TERMINATING;
    }
    if (!is_self_process(h)) return not_this_process(h);
    if (status && status < 0xC0000000u) PN_INFO("[process] ends itself with 0x%x, called from%s", status, callers_of(*c.uc).c_str());
    const std::u16string program = upcase(process().image_path);
    const bool our_service = program.ends_with(u"\\PROGRAMS\\W10M\\SETUP.EXE");
    if (our_service || program.ends_with(u"\\WINDOWS\\SYSTEM32\\APPPREINSTALLER.EXE")) app_installer_ended(our_service);
    exit_process(status);
}

NTSYS(NtTerminateThread) {
    u64 h = c.arg(0);
    u32 status = c.arg32(1);
    if (h == 0 || h == kCurrentThread || (handles().get(h) && handles().get(h).get() == c.th)) {
        if (live_thread_count() <= 1 && h != 0) exit_process(status);
        exit_current_thread(status);
    }
    NTSTATUS s;
    auto th = thread_of(c, h, s);
    if (!th) return s;
    if (s = handle_rights(h, THREAD_TERMINATE); !nt_success(s)) return s;
    if (th->remote) return st::NOT_SUPPORTED;
    terminate_thread(th, status);
    return st::SUCCESS;
}

// ---- thread creation and APCs ---------------------------------------------------------------

constexpr u32 THREAD_CREATE_FLAGS_CREATE_SUSPENDED = 0x1;

NTSYS(NtCreateThreadEx) {
    if (NTSTATUS s = handle_rights(c.arg(3), PROCESS_CREATE_THREAD); !nt_success(s)) return s;
    if (!is_self_process(c.arg(3))) return not_this_process(c.arg(3));
    u64 start = c.arg(4), param = c.arg(5);
    u32 flags = c.arg32(6);
    u64 reserve = c.arg(9);
    std::shared_ptr<Thread> th;
    NTSTATUS s = create_thread(start, param, flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED, reserve, c.arg(8), th);
    if (!nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(th, c.arg32(1) ? c.arg32(1) : 0x1FFFFF, handle_attributes(c.arg(2)));
    // PS_ATTRIBUTE_LIST: report the client id and TEB when asked.
    if (u64 al = c.arg(10)) {
        u64 total = *gp<u64>(al);
        for (u64 a = al + 8; a + 32 <= al + total; a += 32) {
            u64 attr = *gp<u64>(a), size = *gp<u64>(a + 8), val = *gp<u64>(a + 16);
            if ((attr & 0xFFFF) == 3 && size >= 16) {  // PsAttributeClientId
                *gp<u64>(val) = process().pid;
                *gp<u64>(val + 8) = th->tid;
            } else if ((attr & 0xFFFF) == 4 && size >= 8) {  // PsAttributeTebAddress
                *gp<u64>(val) = th->teb;
            }
        }
    }
    PN_INFO("[thread] created %llu at %llx", (unsigned long long)th->tid, (unsigned long long)start);
    return st::SUCCESS;
}

NTSYS(NtResumeThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    if (s = handle_rights(c.arg(0), THREAD_RESUME); !nt_success(s)) return s;
    u32 previous = 0;
    s = th->remote ? control_remote(*th, false, previous) : resume_thread(*th, previous);
    if (nt_success(s) && c.arg(1)) *gp<u32>(c.arg(1)) = previous;
    return s;
}

NTSYS(NtAlertResumeThread) { return sys_NtResumeThread(c); }

NTSYS(NtSuspendThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    if (s = handle_rights(c.arg(0), THREAD_SUSPEND_RESUME); !nt_success(s)) return s;
    u32 previous = 0;
    s = th->remote ? control_remote(*th, true, previous) : suspend_thread(*th, previous);
    if (nt_success(s) && c.arg(1)) *gp<u32>(c.arg(1)) = previous;
    return s;
}

static NTSTATUS queue_apc(Call& c, u64 h, u64 routine, u64 a1, u64 a2, u64 a3) {
    NTSTATUS s;
    auto th = thread_of(c, h, s);
    if (!th) return s;
    if (s = handle_rights(h, THREAD_SET_CONTEXT); !nt_success(s)) return s;
    if (th->remote) {
        PN_INFO("[thread] an APC at %llx for thread %llu of process %llu is not delivered: it is another process's", (unsigned long long)routine, (unsigned long long)th->tid,
                (unsigned long long)th->remote->pid);
        return st::NOT_SUPPORTED;
    }
    std::lock_guard lk(wait_mutex());
    th->apcs.push_back(Apc{routine, a1, a2, a3});
    wake_waiters();
    return st::SUCCESS;
}

NTSYS(NtQueueApcThread) { return queue_apc(c, c.arg(0), c.arg(1), c.arg(2), c.arg(3), c.arg(4)); }
NTSYS(NtQueueApcThreadEx) { return queue_apc(c, c.arg(0), c.arg(2), c.arg(3), c.arg(4), c.arg(5)); }
NTSYS(NtQueueApcThreadEx2) { return queue_apc(c, c.arg(0), c.arg(3), c.arg(4), c.arg(5), c.arg(6)); }

NTSYS(NtTestAlert) {
    {
        std::lock_guard lk(wait_mutex());
        if (c.th->alerted) {
            c.th->alerted = false;
            return st::ALERTED;
        }
    }
    deliver_apc(c.uc, st::SUCCESS) && (c.replaced = true);
    return st::SUCCESS;
}

NTSYS(NtAlertThread) {
    NTSTATUS s;
    auto th = thread_of(c, c.arg(0), s);
    if (!th) return s;
    std::lock_guard lk(wait_mutex());
    th->alerted = true;
    wake_waiters();
    return st::SUCCESS;
}

NTSYS(NtGetCurrentProcessorNumber) { return static_cast<NTSTATUS>(std::max(0, sched_getcpu())); }
NTSYS(NtGetCurrentProcessorNumberEx) {
    int cpu = std::max(0, sched_getcpu());
    if (c.arg(0)) {
        *gp<u16>(c.arg(0)) = 0;
        gp<u8>(c.arg(0))[2] = static_cast<u8>(cpu);
        gp<u8>(c.arg(0))[3] = 0;
    }
    return static_cast<NTSTATUS>(cpu);
}

NTSYS(NtOpenProcess) {
    u64 cid = c.arg(3);
    if (cid && *gp<u64>(cid) == process().pid) {
        *gp<u64>(c.arg(0)) = handles().insert(process_ref(), c.arg32(1), handle_attributes(c.arg(2)));
        return st::SUCCESS;
    }
    if (!cid) return st::INVALID_PARAMETER;
    std::shared_ptr<Process> p;
    if (u64 pid = *gp<u64>(cid)) p = ke::open_process(pid);
    else if (auto t = open_thread(0, *gp<u64>(cid + 8))) p = t->remote ? t->remote : process_ref();
    if (!p) return st::INVALID_CID;
    u32 access = c.arg32(1);
    if (NTSTATUS s = may_open(*p, access); !nt_success(s)) return s;
    if (NTSTATUS s = open_rights(*p, access); !nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(p, access, handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtOpenThread) {
    u64 cid = c.arg(3);
    if (!cid) return st::INVALID_PARAMETER;
    auto th = open_thread(*gp<u64>(cid), *gp<u64>(cid + 8));
    if (!th) return st::INVALID_CID;
    u32 access = c.arg32(1);
    if (NTSTATUS s = may_open(*th, access); !nt_success(s)) return s;
    if (NTSTATUS s = open_rights(*th, access); !nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(th, access, handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

}  // namespace pn
