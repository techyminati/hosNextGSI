// Job objects: processes grouped to be limited, counted and ended together. The kernel ends them
// when asked or when the last handle goes, tells a completion port who comes and goes, stops and
// continues them (an app that is suspended is a frozen job), and adds up what they use. The other
// limits are kept for whoever asks; memory and time are Android's to limit.
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstring>
#include <thread>

#include "../debug.hpp"
#include "../hostinfo.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../spawn.hpp"
#include "../thread.hpp"
#include "alpc.hpp"
#include "protection.hpp"

namespace pn {

namespace {

constexpr u32 JOB_MSG_ACTIVE_PROCESS_LIMIT = 3;
constexpr u32 kLimitActiveProcess = 0x8;
constexpr u32 kCpuRateEnabled = 1, kCpuRateWeight = 2, kCpuRateHardCap = 4, kCpuRateMinMax = 0x10;
// What Windows gives the app in front, or one that works for it: 90 % of the processors (SoftCapHigh, of the policies below
// SYSTEM\ResourcePolicyStore). The next moment it is 1 % or a weight, and then the app is suspended.
constexpr u64 kCpuRateInFront = 9000ull << 32 | kCpuRateEnabled;

// JOBOBJECTINFOCLASS
enum Class : u32 {
    BasicAccounting = 1, BasicLimit = 2, ProcessIds = 3, UiRestrictions = 4, CompletionPort = 7, BasicAndIoAccounting = 8,
    ExtendedLimit = 9, NotificationLimit = 12, LimitViolation = 13, CpuRate = 15, CompletionFilter = 16, CompletionCounter = 17,
    Freeze = 18, ExtendedAccounting = 19, WakeInformation = 20, Background = 21, RankBias = 22, TimerVirtualization = 23,
    CycleTimeNotification = 24, ClearEvent = 25, Interference = 26, ClearPeakMemory = 27, MemoryUsage = 28, SharedCommit = 29,
    IoRate = 31, IoAttribution = 42, EnergyTracking = 46,
};

struct FreezeInformation {  // JOBOBJECT_FREEZE_INFORMATION
    u32 what;               // 1: the processes, 2: the filter, 4: their memory
    u8 freeze, swap;
    u16 reserved;
    u64 wake_filter;
};
static_assert(sizeof(FreezeInformation) == 0x10);

struct Accounting {  // JOBOBJECT_EXTENDED_ACCOUNTING_INFORMATION, which starts with the shorter forms
    u64 user, kernel, period_user, period_kernel;
    u32 faults, total, active, terminated;
    u64 read_ops, write_ops, other_ops, read_bytes, write_bytes, other_bytes;
    u8 not_counted[0x1B0 - 0x60];  // disk, context switches, cycles and energy
};
static_assert(sizeof(Accounting) == 0x1B0);

// Which lengths a class has, as the kernel wants them: to the byte. Empty: it has none of that kind.
std::vector<u32> lengths(u32 cls, bool set) {
    switch (cls) {
        case BasicAccounting: return set ? std::vector<u32>{} : std::vector<u32>{0x30};
        case BasicAndIoAccounting: return set ? std::vector<u32>{} : std::vector<u32>{0x60};
        case ExtendedAccounting: return set ? std::vector<u32>{} : std::vector<u32>{0x1B0};
        case BasicLimit: return {0x40};
        case ExtendedLimit: return {0x90, 0x98};
        case UiRestrictions: return {4};
        case CompletionPort: return set ? std::vector<u32>{0x10} : std::vector<u32>{};
        case NotificationLimit: return {0x30, 0x38};
        case LimitViolation: return set ? std::vector<u32>{} : std::vector<u32>{0x50, 0x58};
        case CpuRate: return {8};
        case CompletionFilter: return {4};
        case CompletionCounter: case Interference: case SharedCommit: return set ? std::vector<u32>{} : std::vector<u32>{8};
        case Freeze: return {0x10};
        case WakeInformation: return set ? std::vector<u32>{} : std::vector<u32>{0x28, 0x40};
        case MemoryUsage: return set ? std::vector<u32>{} : std::vector<u32>{0x10, 0x28};
        case Background: return {1};
        case RankBias: case TimerVirtualization: return set ? std::vector<u32>{1} : std::vector<u32>{};
        case CycleTimeNotification: return set ? std::vector<u32>{8} : std::vector<u32>{};
        case ClearEvent: case ClearPeakMemory: return set ? std::vector<u32>{0} : std::vector<u32>{};
        case IoRate: return {0x30, 0x60, 0x90};
        case IoAttribution: return {0x48};
        case EnergyTracking: return {8};
    }
    return {};
}
bool has_length(u32 cls, bool set, u32 len) {
    auto all = lengths(cls, set);
    return std::find(all.begin(), all.end(), len) != all.end();
}

std::vector<ke::Cell*> members(const ke::Job* job) {
    std::vector<ke::Cell*> all;
    for (ke::Cell* p : ke::processes())
        if (ke::in_job(p, job)) all.push_back(p);
    return all;
}

// JOBOBJECT_CPU_RATE_CONTROL_INFORMATION: flags, then a rate or a weight, or the lowest and the highest rate. Rates
// are in hundredths of a percent.
bool valid_cpu_rate(u32 flags, u32 value) {
    if (flags & ~0x1Fu) return false;
    if (!(flags & kCpuRateEnabled)) return true;
    if (flags & kCpuRateWeight) return !(flags & kCpuRateMinMax) && value >= 1 && value <= 9;
    if (!(flags & kCpuRateMinMax)) return value >= 1 && value <= 10000;
    const u32 low = value & 0xFFFF, high = value >> 16;
    return !(flags & kCpuRateHardCap) && high >= low && high <= 10000;
}

// What its processes use now. What those that have ended used is not known any more.
struct Used {
    Accounting times{};
    u64 memory = 0;
};
Used used(ke::Job* job) {
    Used u;
    for (ke::Cell* p : members(job)) {
        HostProcess h;
        if (!host_process(p->host_pid, h, false)) continue;
        u.times.user += h.user, u.times.kernel += h.kernel, u.times.faults += h.faults;
        u.times.read_ops += h.read_ops, u.times.write_ops += h.write_ops;
        u.times.read_bytes += h.read_bytes, u.times.write_bytes += h.write_bytes;
        u.memory += h.private_size;
    }
    u.times.period_user = u.times.user, u.times.period_kernel = u.times.kernel;
    u.times.total = job->total, u.times.active = job->active, u.times.terminated = job->terminated;
    job->peak_memory = std::max(job->peak_memory, u.memory);
    return u;
}

// Has the processes look whether they are in a frozen job. Without any lock held: it waits for them to stop.
void tell_members(const std::vector<i32>& processes) {
    bool self = false;
    for (i32 p : processes) {
        if (p == getpid()) {
            self = true;
            continue;
        }
        ke::Message q, a;
        q.op = RpcOp::JobChanged;
        if (!ke::call(p, q, a)) PN_INFO("[job] process %d does not answer", p);
    }
    if (self) freeze_threads();  // the caller stops at the end of its call
}

std::shared_ptr<Object> job_of(u64 h, NTSTATUS& s) {
    auto o = handles().get(h);
    s = !o ? st::INVALID_HANDLE : o->type != ObjType::Job ? st::OBJECT_TYPE_MISMATCH : st::SUCCESS;
    return nt_success(s) ? o : nullptr;
}

ke::Cell* cell_of(u64 process) {
    if (process == kCurrentProcess) return pn::process().cell;
    auto o = handles().get(process);
    return o && o->type == ObjType::Process ? o->cell : nullptr;
}

// Passes the job's messages on to its completion port, which is this process's.
// Until the job gets another one.
void tell(ke::Job* job, std::shared_ptr<Object> port, u32 number, u64 key, u32 seen) {
    block_signals();
    for (;;) {
        u32 now = job->posted.load();
        for (; seen != now && job->port == number; ++seen) {
            auto m = job->ring[seen % ke::Job::kRing];
            std::lock_guard lk(wait_mutex());  // other jobs tell the same port, and its owner reads it
            iocp_post(port.get(), key, m.pid, st::SUCCESS, m.message);
        }
        {
            ke::Guard g;
            if (job->port != number || (job->posted.load() == now && !job->cell && !job->active)) {
                ke::unref(job);
                return;
            }
        }
        timespec ts{1, 0};
        syscall(SYS_futex, reinterpret_cast<u32*>(&job->posted), FUTEX_WAIT, now, &ts, nullptr, 0);
    }
}

}  // namespace

// NtAssignProcessToJobObject(Job, Process)
NTSYS(NtAssignProcessToJobObject) {
    NTSTATUS s;
    auto o = job_of(c.arg(0), s);
    if (!o) return s;
    if (s = handle_rights(c.arg(1), PROCESS_SET_QUOTA | PROCESS_TERMINATE); !nt_success(s)) return s;
    std::vector<i32> stops;
    {
    ke::Guard g;
    ke::Cell* p = cell_of(c.arg(1));
    if (!p) return st::INVALID_HANDLE;
    if (p->ended) return st::PROCESS_IS_TERMINATING;
    ke::Job* job = o->cell->job;
    if (ke::in_job(p, job)) return st::SUCCESS;
    if (job->flags() & kLimitActiveProcess && job->active >= job->active_limit()) {
        ke::post(job, JOB_MSG_ACTIVE_PROCESS_LIMIT, 0);
        ke::end_process(p->host_pid, st::PROCESS_IS_TERMINATING);
        return 0xC0000044;  // STATUS_QUOTA_EXCEEDED
    }
    ke::join(p, job);
    if (ke::frozen(p)) stops.push_back(p->host_pid);
    }
    tell_members(stops);
    return st::SUCCESS;
}

// NtIsProcessInJob(Process, Job): a null job asks for any.
NTSYS(NtIsProcessInJob) {
    std::shared_ptr<Object> o;
    if (c.arg(1)) {
        NTSTATUS s;
        if (!(o = job_of(c.arg(1), s))) return s;
    }
    ke::Guard g;
    ke::Cell* p = cell_of(c.arg(0));
    if (!p) return c.arg(0) == kCurrentProcess || handles().get(c.arg(0)) ? st::PROCESS_NOT_IN_JOB : st::INVALID_HANDLE;
    return (o ? ke::in_job(p, o->cell->job) : p->job != nullptr) ? 0x124 /*STATUS_PROCESS_IN_JOB*/ : st::PROCESS_NOT_IN_JOB;
}

// NtTerminateJobObject(Job, ExitStatus)
NTSYS(NtTerminateJobObject) {
    NTSTATUS s;
    auto o = job_of(c.arg(0), s);
    if (!o) return s;
    PN_INFO("[job] ends every process in the job %s with 0x%x, called from%s", o->name.empty() ? "without a name" : narrow(o->name).c_str(),
            c.arg32(1), callers_of(*c.uc).c_str());
    bool self;
    {
        ke::Guard g;
        self = ke::in_job(process().cell, o->cell->job);
        ke::end_members(o->cell->job, c.arg32(1), getpid());
    }
    if (self) exit_process(c.arg32(1));
    return st::SUCCESS;
}

// NtSetInformationJobObject(Job, Class, Information, Length)
NTSYS(NtSetInformationJobObject) {
    const u32 cls = c.arg32(1), len = c.arg32(3);
    const u64 in = c.arg(2);
    if (lengths(cls, true).empty()) {
        PN_INFO("[job] information class %u cannot be set", cls);
        return st::INVALID_INFO_CLASS;
    }
    if (!has_length(cls, true, len)) return st::INFO_LENGTH_MISMATCH;
    NTSTATUS s;
    auto o = job_of(c.arg(0), s);
    if (!o) return s;
    ke::Job* job = o->cell->job;
    std::vector<i32> stops;
    {
        ke::Guard g;
        switch (cls) {
            case BasicLimit: case ExtendedLimit:  // of which the first is a part
                std::memcpy(job->limits, gp<void>(in), len);
                break;
            case UiRestrictions: job->ui = *gp<u32>(in); break;
            case CompletionPort: {  // {CompletionKey, CompletionPort}; without a port, no more messages
                if (!*gp<u64>(in + 8)) {
                    job->port = 0;
                    ke::post(job, 0, 0);
                    break;
                }
                auto port = handles().get(*gp<u64>(in + 8));
                if (!port) return st::INVALID_HANDLE;
                if (port->type != ObjType::IoCompletion) return st::OBJECT_TYPE_MISMATCH;
                if (job->port) return st::INVALID_PARAMETER;
                job->port = ++job->ports;
                ++job->refs;
                u32 seen = job->posted_before = job->posted.load();
                for (ke::Cell* p : members(job)) ke::post(job, ke::JOB_MSG_NEW_PROCESS, p->pid);  // those already in it
                std::thread(tell, job, port, job->port, *gp<u64>(in), seen).detach();
                break;
            }
            case NotificationLimit:
                std::memset(job->notify, 0, sizeof job->notify);
                std::memcpy(job->notify, gp<void>(in), len);
                PN_TRACE("    limits %x to be told of: nobody watches them", *gp<u32>(in + 0x28));
                break;
            case CpuRate: {  // {Flags, a rate or a weight}
                const u32 flags = *gp<u32>(in);
                if (!valid_cpu_rate(flags, *gp<u32>(in + 4))) return st::INVALID_PARAMETER;
                if (!(flags & kCpuRateEnabled) && !(job->cpu_rate & kCpuRateEnabled)) return st::INVALID_PARAMETER;
                if (job->cpu_rate == kCpuRateInFront) job->front_until = win32k::now_ms();
                job->cpu_rate = flags & kCpuRateEnabled ? *gp<u64>(in) : 0;
                break;
            }
            case CompletionFilter:
                if (*gp<u32>(in) & 0xFFFFC001) return st::INVALID_PARAMETER;
                job->filter = *gp<u32>(in);
                break;
            case Freeze: {
                auto f = *gp<FreezeInformation>(in);
                if (!f.what || f.what & ~7u) return st::INVALID_PARAMETER;
                if (f.what & 1 && static_cast<bool>(f.freeze) == job->frozen) return st::INVALID_PARAMETER;
                if (f.what & 2) job->wake_filter = f.wake_filter;
                if (f.what & 1) {
                    job->frozen = f.freeze;
                    job->frozen_since = win32k::now_ms();
                    for (ke::Cell* p : members(job)) {
                        stops.push_back(p->host_pid);
                        PN_INFO("[job] %d %s", p->host_pid, f.freeze ? "is suspended" : "goes on");
                    }
                }
                break;  // memory: Android decides what it writes out
            }
            case Background:
                if (static_cast<bool>(*gp<u8>(in)) == job->background) return st::INVALID_PARAMETER;
                job->background = *gp<u8>(in);
                break;
            case RankBias:
                if (!(job->cpu_rate & kCpuRateEnabled)) return st::INVALID_PARAMETER;
                job->rank_bias = *gp<u8>(in);
                break;
            case CycleTimeNotification:
                if (!(job->cpu_rate & kCpuRateEnabled)) return st::INVALID_PARAMETER;
                break;
            case TimerVirtualization:
                if (*gp<u8>(in) != 1) return st::INVALID_PARAMETER;
                break;
            case ClearPeakMemory: job->peak_memory = 0; break;
            case EnergyTracking: job->energy_tracking = *gp<u64>(in); break;
            case IoAttribution:
                if (!(*gp<u32>(in) & 3) || *gp<u32>(in) & ~3u) return st::INVALID_PARAMETER;
                break;
            case ClearEvent: case IoRate: break;  // the job is never signaled; Linux shares out the disk
        }
    }
    tell_members(stops);
    return st::SUCCESS;
}

// NtQueryInformationJobObject(Job, Class, Information, Length, ReturnLength): without a job, the caller's.
NTSYS(NtQueryInformationJobObject) {
    const u32 cls = c.arg32(1), len = c.arg32(3);
    const u64 out = c.arg(2);
    if (cls != ProcessIds && lengths(cls, false).empty()) {
        PN_REFUSED("[job] information class %u not supported", cls);
        return st::INVALID_INFO_CLASS;
    }
    if (cls == ProcessIds ? len < 16 : !has_length(cls, false, len)) return st::INFO_LENGTH_MISMATCH;
    std::shared_ptr<Object> o;
    if (c.arg(0)) {
        NTSTATUS s;
        if (!(o = job_of(c.arg(0), s))) return s;
    }
    ke::Guard g;
    ke::Job* job = o ? o->cell->job : process().cell->job;
    if (!job) return st::ACCESS_DENIED;
    std::vector<u8> b(len);
    auto put = [&](size_t at, auto v) { std::memcpy(&b[at], &v, sizeof v); };
    switch (cls) {
        case BasicAccounting: case BasicAndIoAccounting: case ExtendedAccounting: {
            const Used u = used(job);
            std::memcpy(b.data(), &u.times, len);
            break;
        }
        case BasicLimit: case ExtendedLimit: std::memcpy(b.data(), job->limits, len); break;
        case ProcessIds: {
            const auto all = members(job);
            const size_t fit = std::min<size_t>(all.size(), (len - 8) / 8);
            gp<u32>(out)[0] = static_cast<u32>(all.size());
            gp<u32>(out)[1] = static_cast<u32>(fit);
            for (size_t i = 0; i < fit; ++i) gp<u64>(out + 8)[i] = all[i]->pid;
            if (c.arg(4)) *gp<u32>(c.arg(4)) = static_cast<u32>(8 + fit * 8);
            return fit < all.size() ? st::BUFFER_OVERFLOW : st::SUCCESS;
        }
        case UiRestrictions: put(0, job->ui); break;
        case NotificationLimit: std::memcpy(b.data(), job->notify, len); break;
        case LimitViolation: {  // the limits to be told of, and what is used; none is ever reported as passed
            const Used u = used(job);
            u64 limit[4];
            std::memcpy(limit, job->notify, sizeof limit);
            std::memcpy(&b[0], job->notify + 0x28, 4);
            const u64 now[4] = {u.times.read_bytes, u.times.write_bytes, u.times.user, u.memory};
            for (size_t i = 0; i < 4; ++i) put(8 + 16 * i, now[i]), put(16 + 16 * i, limit[i]);
            break;
        }
        case CpuRate: put(0, job->cpu_rate); break;
        case CompletionFilter: put(0, job->filter); break;
        case CompletionCounter: put(0, static_cast<u64>(job->port ? job->posted.load() - job->posted_before : 0)); break;
        case Freeze: put(0, FreezeInformation{7, job->frozen, 0, 0, job->wake_filter}); break;
        case MemoryUsage: {
            put(0, used(job).memory);
            put(8, job->peak_memory);
            break;
        }
        case Background: put(0, static_cast<u8>(job->background)); break;
        case EnergyTracking: put(0, job->energy_tracking); break;
        // Nothing was woken, interfered with, shared, slowed or accounted to another.
        case WakeInformation: case Interference: case SharedCommit: case IoRate: case IoAttribution: break;
    }
    std::memcpy(gp<void>(out), b.data(), b.size());
    if (c.arg(4)) *gp<u32>(c.arg(4)) = len;
    return st::SUCCESS;
}

}  // namespace pn
