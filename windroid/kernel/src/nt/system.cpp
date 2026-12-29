// System information, time, locale, the object directory and miscellaneous services.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../boot.hpp"
#include "../debug.hpp"
#include "../fs.hpp"
#include "../hostinfo.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../owner.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "../timezone.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"
#include "../win32k/host.hpp"
#include "../win32k/session.hpp"
#include "security.hpp"
#include "token.hpp"

namespace pn {


struct SystemBasicInformation {
    u32 Reserved, TimerResolution, PageSize, NumberOfPhysicalPages, LowestPhysicalPageNumber,
        HighestPhysicalPageNumber, AllocationGranularity, pad;
    u64 MinimumUserModeAddress, MaximumUserModeAddress, ActiveProcessorsAffinityMask;
    u8 NumberOfProcessors;
    u8 pad2[7];
};
static_assert(sizeof(SystemBasicInformation) == 0x40);

static SystemBasicInformation basic_info(bool narrow) {  // as a 32-bit program sees it
    SystemBasicInformation b{};
    b.TimerResolution = 156250;
    b.PageSize = 4096;
    u64 pages = static_cast<u64>(sysconf(_SC_PHYS_PAGES)) * (sysconf(_SC_PAGESIZE) / 4096);
    b.NumberOfPhysicalPages = static_cast<u32>(pages);
    b.LowestPhysicalPageNumber = 1;
    b.HighestPhysicalPageNumber = static_cast<u32>(pages);
    b.AllocationGranularity = 0x10000;
    b.MinimumUserModeAddress = 0x10000;
    b.MaximumUserModeAddress = narrow ? wow::kEnd - 1 : AddressSpace::get().highest_user_address();
    b.ActiveProcessorsAffinityMask = (1ull << g_config.cpus) - 1;
    b.NumberOfProcessors = static_cast<u8>(g_config.cpus);
    return b;
}

// SystemProcessInformation (5) and, with more of each thread, SystemExtendedProcessInformation (0x39):
// the session's processes, after the idle process and System.
static NTSTATUS process_list(u64 buf, u32 len, u32* ret, bool extended) {
    struct Entry {
        std::u16string name;
        u64 pid, parent;
        HostProcess host;
        u32 session = 0;
    };
    std::vector<Entry> all;
    Entry idle{u"", 0, 0, {}};
    u32 cpus = 0;
    for (const CpuTimes& t : cpu_times()) {
        idle.host.kernel += t.idle;
        idle.host.threads.push_back({cpus++ * 8ull, 0, t.idle, 0, true});
    }
    all.push_back(std::move(idle));
    for (const ke::StandIn& s : ke::stand_ins) {
        Entry e{s.name, s.pid, s.parent, {}};
        e.session = s.session;
        e.host.created = system_time_100ns() - interrupt_time_100ns();
        e.host.threads.push_back({s.pid + 4, 0, 0, e.host.created, false});
        all.push_back(std::move(e));
    }
    const size_t first = all.size();
    std::vector<int> host;
    {
        ke::Guard g;
        for (ke::Cell* c : ke::processes()) {
            std::u16string path(c->nt_path.begin(), c->nt_path.end());
            all.push_back({path.substr(path.rfind(u'\\') + 1), c->pid, c->parent, {}, 1});
            host.push_back(c->host_pid);
        }
    }
    for (size_t i = 0; i < host.size(); ++i) host_process(host[i], all[i + first].host, true);
    std::erase_if(all, [](const Entry& e) { return e.pid && e.host.threads.empty(); });

    const u32 per_thread = extended ? 0x88 : 0x50;
    auto size_of = [&](const Entry& e) {
        return static_cast<u32>((0x100 + e.host.threads.size() * per_thread + (e.name.size() + 1) * 2 + 7) & ~7ull);
    };
    u32 need = 0;
    for (const Entry& e : all) need += size_of(e);
    if (ret) *ret = need;
    if (len < need) return st::INFO_LENGTH_MISMATCH;
    std::memset(gp<void>(buf), 0, need);
    u64 p = buf;
    for (size_t i = 0; i < all.size(); ++i) {
        const Entry& e = all[i];
        const HostProcess& h = e.host;
        u32 size = size_of(e);
        *gp<u32>(p) = i + 1 < all.size() ? size : 0;
        *gp<u32>(p + 4) = *gp<u32>(p + 0x14) = static_cast<u32>(h.threads.size());
        *gp<u64>(p + 8) = h.private_size;                    // WorkingSetPrivateSize
        *gp<u64>(p + 0x18) = (h.user + h.kernel) * 200;      // CycleTime, at 2 GHz
        *gp<u64>(p + 0x20) = h.created;
        *gp<u64>(p + 0x28) = h.user;
        *gp<u64>(p + 0x30) = h.kernel;
        if (!e.name.empty()) {
            u64 text = p + 0x100 + h.threads.size() * per_thread;
            std::memcpy(gp<void>(text), e.name.c_str(), (e.name.size() + 1) * 2);
            auto* us = gp<UnicodeString>(p + 0x38);
            us->Length = static_cast<u16>(e.name.size() * 2);
            us->MaximumLength = static_cast<u16>(us->Length + 2);
            us->Buffer = text;
        }
        *gp<u32>(p + 0x48) = e.pid ? 8 : 0;  // BasePriority
        *gp<u64>(p + 0x50) = e.pid;
        *gp<u64>(p + 0x58) = e.parent;
        *gp<u32>(p + 0x60) = h.handles;
        *gp<u32>(p + 0x64) = e.session;  // SessionId
        *gp<u64>(p + 0x70) = *gp<u64>(p + 0x78) = h.virtual_size;
        *gp<u32>(p + 0x80) = h.faults;
        *gp<u64>(p + 0x88) = *gp<u64>(p + 0x90) = h.working_set;
        *gp<u64>(p + 0xB8) = *gp<u64>(p + 0xC0) = *gp<u64>(p + 0xC8) = h.private_size;
        *gp<u64>(p + 0xD0) = h.read_ops;
        *gp<u64>(p + 0xD8) = h.write_ops;
        *gp<u64>(p + 0xE8) = h.read_bytes;
        *gp<u64>(p + 0xF0) = h.write_bytes;
        u64 t = p + 0x100;
        for (const HostThread& th : h.threads) {
            *gp<u64>(t) = th.kernel;
            *gp<u64>(t + 8) = th.user;
            *gp<u64>(t + 0x10) = th.created;
            *gp<u64>(t + 0x28) = e.pid;
            *gp<u64>(t + 0x30) = th.tid;
            *gp<u32>(t + 0x38) = *gp<u32>(t + 0x3C) = e.pid ? 8 : 0;
            *gp<u32>(t + 0x44) = th.running ? 2 : 5;  // running, waiting
            *gp<u32>(t + 0x48) = th.running ? 0 : 6;  // for a user request
            t += per_thread;
        }
        p += size;
    }
    return st::SUCCESS;
}

static NTSTATUS system_info(u32 cls, u64 buf, u32 len, u32* ret) {
    switch (cls) {
        case 0x00:    // SystemBasicInformation
        case 0x3E:    // SystemEmulationBasicInformation
            return put_fixed(buf, len, ret, basic_info(cls == 0x3E && wow::active()));
        case 0x01:    // SystemProcessorInformation
        case 0x3F: {  // SystemEmulationProcessorInformation
            struct {
                u16 Architecture, Level, Revision, MaximumProcessors;
                u32 FeatureBits;
            } p{static_cast<u16>(cls == 0x3F && wow::active() ? 5 : 12), 0x0D, 0x0001, static_cast<u16>(g_config.cpus), 0};
            return put_fixed(buf, len, ret, p);
        }
        case 0x02: {  // SystemPerformanceInformation: zeros with plausible memory counts
            constexpr u32 n = 0x158;
            if (ret) *ret = n;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, n);
            u64 pages = available_memory() / 4096;
            for (const CpuTimes& t : cpu_times()) *gp<u64>(buf) += t.idle;
            u64 total = static_cast<u64>(sysconf(_SC_PHYS_PAGES)) * (sysconf(_SC_PAGESIZE) / 4096);
            *gp<u32>(buf + 0x2C) = static_cast<u32>(pages);  // AvailablePages
            *gp<u32>(buf + 0x30) = static_cast<u32>(total - pages);  // CommittedPages
            *gp<u32>(buf + 0x34) = static_cast<u32>(total * 2);      // CommitLimit
            *gp<u32>(buf + 0x70) = static_cast<u32>(win32k::shm_used() / kPage);  // PagedPoolPages
            return st::SUCCESS;
        }
        case 0x03: {  // SystemTimeOfDayInformation
            struct {
                u64 BootTime, CurrentTime, TimeZoneBias;
                u32 TimeZoneId, Reserved;
                u64 BootTimeBias, SleepTimeBias;
            } t{};
            t.CurrentTime = system_time_100ns();
            t.BootTime = t.CurrentTime - interrupt_time_100ns();
            timezone_follow();
            t.TimeZoneBias = static_cast<u64>(timezone_bias(t.TimeZoneId));
            return put_fixed(buf, len, ret, t);
        }
        case 0x05: return process_list(buf, len, ret, false);
        case 0x39: return process_list(buf, len, ret, true);
        case 0x08: {  // SystemProcessorPerformanceInformation
            auto cpus = cpu_times();
            u32 n = static_cast<u32>(cpus.size()) * 0x30;
            if (ret) *ret = std::min(n, len / 0x30 * 0x30);
            if (len < 0x30) return st::INFO_LENGTH_MISMATCH;
            for (u32 i = 0; i < cpus.size() && (i + 1) * 0x30 <= len; ++i) {
                u64 v[6] = {cpus[i].idle, cpus[i].kernel + cpus[i].idle, cpus[i].user, 0, 0, 0};
                std::memcpy(gp<void>(buf + i * 0x30), v, sizeof v);
            }
            return st::SUCCESS;
        }
        case 0x53: {  // SystemProcessorIdleCycleTimeInformation
            auto cpus = cpu_times();
            u32 n = static_cast<u32>(cpus.size()) * 8;
            if (ret) *ret = n;
            if (len < n) return st::BUFFER_TOO_SMALL;
            for (u32 i = 0; i < cpus.size(); ++i) gp<u64>(buf)[i] = cpus[i].idle * 200;
            return st::SUCCESS;
        }
        case 0x67: {  // SystemCodeIntegrityInformation {Length, CodeIntegrityOptions}
            u32 v[2] = {8, 0};
            return put_fixed(buf, len, ret, v);
        }
        case 0x69: {  // SystemProcessorBrandString
            const char brand[] = "ARMv9 Processor (PocketNT)";
            if (ret) *ret = sizeof(brand);
            if (len < sizeof(brand)) return st::INFO_LENGTH_MISMATCH;
            std::memcpy(gp<void>(buf), brand, sizeof(brand));
            return st::SUCCESS;
        }
        case 0x1c:    // SystemTimeAdjustmentInformation {adjustment, increment, disabled}: 15.625 ms, none
            if (len < 12) return st::INFO_LENGTH_MISMATCH;
            gp<u32>(buf)[0] = gp<u32>(buf)[1] = 156250;
            gp<u32>(buf)[2] = 1;
            if (ret) *ret = 12;
            return st::SUCCESS;
        case 0x24: {  // SystemExceptionInformation
            u32 v[4] = {};
            return put_fixed(buf, len, ret, v);
        }
        case 0x2C:  // SystemCurrentTimeZoneInformation
        case 0x66: {  // SystemDynamicTimeZoneInformation
            u32 n = cls == 0x2C ? 0xAC : 0x1B0;
            if (ret) *ret = n;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, n);
            timezone_follow();  // another process may have told the program of a new zone before this one has found it out
            const TimeZone z = timezone();
            auto text = [&](u32 at, const std::u16string& t) { std::memcpy(gp<void>(buf + at), t.data(), 2 * t.size()); };
            *gp<i32>(buf) = z.bias;
            text(4, z.standard);
            std::memcpy(gp<void>(buf + 0x44), z.standard_date, 16);
            *gp<i32>(buf + 0x54) = z.standard_bias;
            text(0x58, z.daylight);
            std::memcpy(gp<void>(buf + 0x98), z.daylight_date, 16);
            *gp<i32>(buf + 0xA8) = z.daylight_bias;
            if (cls == 0x66) text(0xAC, z.key), *gp<u8>(buf + 0x1AC) = z.fixed;
            return st::SUCCESS;
        }
        case 0x37:    // SystemNumaProcessorMap
        case 0x3C: {  // SystemNumaAvailableMemory
            constexpr u32 n = 0x408;
            if (ret) *ret = n;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, n);
            *gp<u32>(buf) = 0;  // HighestNodeNumber: one node
            if (cls == 0x37) {
                *gp<u64>(buf + 8) = (1ull << g_config.cpus) - 1;  // GROUP_AFFINITY {Mask, Group 0}
            } else {
                *gp<u64>(buf + 8) = available_memory();
            }
            return st::SUCCESS;
        }
        case 0x3A:   // SystemRecommendedSharedDataAlignment
            return put_fixed<u32>(buf, len, ret, 64);
        case 0x23:   // SystemKernelDebuggerInformation {Enabled, NotPresent}
            return put_fixed<u16>(buf, len, ret, 0x0100);
        case 0x5A: {  // SystemBootEnvironmentInformation {BootIdentifier, FirmwareType, BootFlags}
            struct {
                u8 id[16];
                u32 firmware, pad;
                u64 flags;
            } b{{0x50, 0x4E, 0x54}, 2, 0, 0};  // UEFI
            return put_fixed(buf, len, ret, b);
        }
        case 0x07: {  // SystemDeviceInformation: how many disks, floppies, CDs, tapes, serial and parallel ports
            struct { u32 count[6]; } devices{{1}};
            return put_fixed(buf, len, ret, devices);
        }
        case 0x09:   // SystemFlagsInformation: NtGlobalFlag
            return put_fixed<u32>(buf, len, ret, 0);
        case 0x15: {  // SystemFileCacheInformation
            const u64 cached = memory_counts().file_cache;
            struct {
                u64 Current, Peak, Faults, Least, Most, CurrentWithTransition, PeakWithTransition;
                u32 Repurposed, Flags;
            } cache{cached, cached, 0, 0, 0, cached, cached, 0, 0};  // Linux decides how large it gets
            static_assert(sizeof cache == 0x40);
            return put_fixed(buf, len, ret, cache);
        }
        case 0x73: {  // SystemErrorPortTimeouts, in ms: how long who crashed waits for error reporting to start and to answer
            struct { u32 start, answer; } wait{15000, 10000};  // as in ntoskrnl, where the registry does not say otherwise
            return put_fixed(buf, len, ret, wait);
        }
        case 0x9D: {  // SystemManufacturingInformation {options, profile's name}: a phone that is not in the factory
            struct {
                u64 options;
                UnicodeString profile;
            } factory{};
            return put_fixed(buf, len, ret, factory);
        }
        case 0x62:    // SystemSystemPartitionInformation: where the boot loader and its configuration are
            for (auto& v : volumes())
                if (v.label == u"EFIESP") return put_ustring_info(buf, len, ret, v.device());
            return st::OBJECT_NAME_NOT_FOUND;
        case 0x63: return put_ustring_info(buf, len, ret, u"\\Device\\Harddisk0\\DR0");  // SystemSystemDiskInformation
        case 0x7B: {  // SystemBasicPerformanceInformation {pages available, committed, the limit for that, its peak}
            auto [total, free, limit, cached] = memory_counts();
            const u64 v[4] = {free / 4096, (total - free) / 4096, limit / 4096, (total - free) / 4096};
            return put_fixed(buf, len, ret, v);
        }
        case 0xB6: {  // SystemMemoryUsageInformation
            auto [total, free, limit, cached] = memory_counts();
            struct {
                u64 TotalPhysical, Available, ResidentAvailable, Committed, SharedCommitted, CommitLimit, PeakCommitment;
            } m{total, free, free, total - free, 0, limit, total - free};
            return put_fixed(buf, len, ret, m);
        }
        case 0x9E:   // SystemEnergyEstimationConfigInformation: nothing is estimated
            return put_fixed<u8>(buf, len, ret, 0);
        case 0xA4:   // SystemCodeIntegrityPolicyInformation: none
            if (len < 0x20) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x20);
            if (ret) *ret = 0x20;
            return st::SUCCESS;
        case 0x8F: return 0x80430006;  // SystemSecureBootPolicyInformation: STATUS_SECUREBOOT_NOT_ENABLED, there is no policy
        case 0x91: return put_fixed<u16>(buf, len, ret, 0);  // SystemSecureBootInformation {enabled, capable}
        case 0x32:   // SystemRangeStartInformation
            return put_fixed<u64>(buf, len, ret, 0xFFFF080000000000ull);
        case 0x6A:
        case 0x7E:
        case 0x8C:
        case 0xA6:   // SystemFlags2 and friends
            return st::INVALID_INFO_CLASS;
    }
    PN_REFUSED("[system] NtQuerySystemInformation class 0x%x not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtQuerySystemInformation) { return system_info(c.arg32(0), c.arg(1), c.arg32(2), out_ptr<u32>(c.arg(3))); }

NTSYS(NtQuerySystemInformationEx) {
    u32 cls = c.arg32(0);
    u64 buf = c.arg(3);
    u32 len = c.arg32(4);
    u32* ret = out_ptr<u32>(c.arg(5));
    if (cls == 0xAF) {  // SystemCpuSetInformation: one set for each processor, free for everyone
        struct CpuSet {
            u32 size, type, id;
            u16 group;
            u8 processor, core, last_level_cache, node, efficiency, flags;
            u32 reserved;
            u64 tag;
        };
        static_assert(sizeof(CpuSet) == 0x20);
        const u32 n = g_config.cpus * sizeof(CpuSet);
        if (ret) *ret = n;
        if (len < n) return st::BUFFER_TOO_SMALL;
        for (u32 i = 0; i < g_config.cpus; ++i) {
            u8 cpu = static_cast<u8>(i);
            gp<CpuSet>(buf)[i] = CpuSet{sizeof(CpuSet), 0, 0x100 + i, 0, cpu, cpu, 0, 0, 0, 0, 0, 0};
        }
        return st::SUCCESS;
    }
    if (cls == 0xB5 || cls == 0xE6) {  // SystemSupportedProcessorArchitectures(2), for the process whose handle comes in
        // {Machine:16, KernelMode:1, UserMode:1, Native:1, Process:1, ...}, up to an empty entry: ARM64, and ARM32 for programs.
        static const bool arm32 = [] {
            ResolvedPath rp;
            resolve_nt_path(u"\\??\\C:\\Windows\\SysArm32\\ntdll.dll", rp);
            return ::access(rp.host.c_str(), R_OK) == 0;
        }();
        const u32 size = arm32 ? 12 : 8;
        if (ret) *ret = size;
        if (len < size) return st::BUFFER_TOO_SMALL;
        const u64 h = c.arg32(2) >= 8 && c.arg(1) ? *gp<u64>(c.arg(1)) : 0;
        u64 peb32 = 0;
        if (auto rp = remote_process(h)) peb32 = rp->peb32;
        else if (is_self_process(h)) peb32 = wow::peb32();
        else if (h) return st::INVALID_HANDLE;
        std::memset(gp<void>(buf), 0, size);
        gp<u32>(buf)[0] = 0x7AA64 | (h && !peb32) << 19;
        if (arm32) gp<u32>(buf)[1] = 0x201C4 | (h && peb32) << 19;
        return st::SUCCESS;
    }
    if (cls == 0x6B) {  // SystemLogicalProcessorAndGroupInformation
        // SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX entries: a core per CPU, one package, one NUMA
        // node and one group. Relations: 0 core, 1 NUMA node, 3 package, 4 group, 6 NUMA node (Ex),
        // 0xFFFF all of them. Others (caches, dies, modules) have no entries.
        u32 rel = *gp<u32>(c.arg(1));
        PN_TRACE("    logical processor relation %u, buffer %u", rel, len);
        u32 n = g_config.cpus;
        u64 all_cpus = n >= 64 ? ~0ull : (1ull << n) - 1;
        constexpr u32 kCore = 0x30, kNode = 0x30, kGroup = 0x50;
        bool all = rel == 0xFFFF;
        bool cores = all || rel == 0, package = all || rel == 3, node = all || rel == 1 || rel == 6,
             group = all || rel == 4;
        u32 need = (cores ? kCore * n : 0) + (package ? kCore : 0) + (node ? kNode : 0) + (group ? kGroup : 0);
        if (ret) *ret = need;
        if (len < need) return st::INFO_LENGTH_MISMATCH;
        std::memset(gp<void>(buf), 0, need);
        u64 at = buf;
        // PROCESSOR_RELATIONSHIP {Flags, EfficiencyClass, Reserved[20], GroupCount, GroupMask[]}
        auto processor = [&](u32 relation, u64 mask) {
            *gp<u32>(at) = relation;
            *gp<u32>(at + 4) = kCore;
            *gp<u16>(at + 0x1E) = 1;
            *gp<u64>(at + 0x20) = mask;
            at += kCore;
        };
        if (cores)
            for (u32 i = 0; i < n; ++i) processor(0, 1ull << i);
        if (package) processor(3, all_cpus);
        if (node) {
            // NUMA_NODE_RELATIONSHIP {NodeNumber, Reserved[18], GroupCount, GroupMask[]}
            *gp<u32>(at) = rel == 6 ? 6 : 1;
            *gp<u32>(at + 4) = kNode;
            *gp<u32>(at + 8) = 0;
            *gp<u16>(at + 0x1E) = 1;
            *gp<u64>(at + 0x20) = all_cpus;
            at += kNode;
        }
        if (group) {
            // GROUP_RELATIONSHIP {MaximumGroupCount, ActiveGroupCount, Reserved[20], GroupInfo[]}
            *gp<u32>(at) = 4;
            *gp<u32>(at + 4) = kGroup;
            *gp<u16>(at + 8) = 1;
            *gp<u16>(at + 10) = 1;
            gp<u8>(at + 0x20)[0] = static_cast<u8>(n);  // GroupInfo[0].MaximumProcessorCount
            gp<u8>(at + 0x20)[1] = static_cast<u8>(n);  // ActiveProcessorCount
            *gp<u64>(at + 0x48) = all_cpus;             // ActiveProcessorMask
        }
        return st::SUCCESS;
    }
    return system_info(cls, buf, len, ret);
}

// SystemCurrentTimeZoneInformation and SystemDynamicTimeZoneInformation, which has the zone's name in the registry, too
static NTSTATUS set_timezone(u64 from, u32 size, bool dynamic) {
    constexpr u64 kSeTimeZone = 1ull << 34;
    if (!(effective_token()->enabled & kSeTimeZone)) return st::PRIVILEGE_NOT_HELD;
    if (size != (dynamic ? 0x1B0 : 0xAC)) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(from, size)) return st::ACCESS_VIOLATION;
    auto text = [&](u32 at, size_t room) {
        const std::u16string s(gp<char16_t>(from + at), room);
        return s.substr(0, s.find(u'\0'));
    };
    TimeZone z;
    z.bias = *gp<i32>(from);
    z.standard = text(4, 32);
    std::memcpy(z.standard_date, gp<void>(from + 0x44), 16);
    z.standard_bias = *gp<i32>(from + 0x54);
    z.daylight = text(0x58, 32);
    std::memcpy(z.daylight_date, gp<void>(from + 0x98), 16);
    z.daylight_bias = *gp<i32>(from + 0xA8);
    z.key = dynamic ? text(0xAC, 128) : u"";
    z.fixed = dynamic && *gp<u8>(from + 0x1AC);
    if (std::abs(z.bias) > 24 * 60 || z.standard_date[1] > 12 || z.daylight_date[1] > 12) return st::INVALID_PARAMETER;
    timezone_choose(z);
    return st::SUCCESS;
}

NTSYS(NtSetSystemInformation) {
    // SystemAllowedCpuSetsInformation: on which processors the resource manager lets the system work, to keep the others
    // for the program in front. Android does this for all of us together.
    if (c.arg32(0) == 0xA8) return st::SUCCESS;
    if (c.arg32(0) == 0x2C || c.arg32(0) == 0x66) return set_timezone(c.arg(1), c.arg32(2), c.arg32(0) == 0x66);
    return refuse_class("NtSetSystemInformation", c.arg32(0), c.arg32(2));
}

// ---- time ---------------------------------------------------------------------------------

NTSYS(NtQuerySystemTime) {
    *gp<u64>(c.arg(0)) = system_time_100ns();
    return st::SUCCESS;
}

NTSYS(NtQueryPerformanceCounter) {
    *gp<u64>(c.arg(0)) = interrupt_time_100ns();
    if (c.arg(1)) *gp<u64>(c.arg(1)) = 10000000;
    return st::SUCCESS;
}

NTSYS(NtQueryTimerResolution) {
    *gp<u32>(c.arg(0)) = 156250;
    *gp<u32>(c.arg(1)) = 5000;
    *gp<u32>(c.arg(2)) = 156250;
    return st::SUCCESS;
}

NTSYS(NtSetTimerResolution) {
    if (c.arg(2)) *gp<u32>(c.arg(2)) = c.arg32(0);
    return st::SUCCESS;
}

// ---- locale -------------------------------------------------------------------------------

static u64 map_system32_file(const std::string& name, u64* size_out) {
    ResolvedPath rp;
    if (!nt_success(resolve_nt_path(u"\\??\\C:\\Windows\\System32\\" + widen(name), rp)) || !rp.exists) return 0;
    int fd = ::open(rp.host.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat sb;
    fstat(fd, &sb);
    u64 base = 0;
    NTSTATUS s = AddressSpace::get().map_view(base, sb.st_size, MEM_MAPPED, PAGE_READONLY, fd, 0, false, nullptr);
    ::close(fd);
    if (!nt_success(s)) return 0;
    if (size_out) *size_out = sb.st_size;
    return base;
}

NTSYS(NtInitializeNlsFiles) {
    u64 size = 0;
    u64 base = map_system32_file("locale.nls", &size);
    if (!base) return st::OBJECT_NAME_NOT_FOUND;
    *gp<u64>(c.arg(0)) = base;
    if (c.arg(1)) *gp<u32>(c.arg(1)) = g_config.lcid;
    if (c.arg(2)) *gp<u64>(c.arg(2)) = 0;
    return st::SUCCESS;
}

NTSYS(NtGetNlsSectionPtr) {
    u32 type = c.arg32(0), id = c.arg32(1);
    std::string name;
    if (type == 11) {
        name = "C_" + std::to_string(id) + ".NLS";
    } else if (type == 9) {
        name = "SortDefault.nls";
    } else if (type == 12) {
        name = "normnfc.nls";
        if (id == 2) name = "normnfd.nls";
        if (id == 5) name = "normnfkc.nls";
        if (id == 6) name = "normnfkd.nls";
        if (id == 13) name = "normidna.nls";
    } else {
        PN_REFUSED("[nls] section type %u id %u not supported", type, id);
        return st::OBJECT_NAME_NOT_FOUND;
    }
    u64 size = 0;
    u64 base = map_system32_file(name, &size);
    if (!base) {
        PN_INFO("[nls] %s not found", name.c_str());
        return st::OBJECT_NAME_NOT_FOUND;
    }
    *gp<u64>(c.arg(3)) = base;
    if (c.arg(4)) *gp<u64>(c.arg(4)) = size;
    return st::SUCCESS;
}

NTSYS(NtGetMUIRegistryInfo) { return st::OBJECT_NAME_NOT_FOUND; }

// ---- the object directory -------------------------------------------------------------------

static std::shared_ptr<Object> directory(const std::u16string& path) {
    auto o = Namespace::get().lookup(path);
    if (o) return o;
    auto d = std::make_shared<Generic>(ObjType::Directory);
    d->name = path;
    std::shared_ptr<Object> existing;
    Namespace::get().insert(path, d, existing);
    return Namespace::get().lookup(path);
}

void ensure_namespace() {
    static bool done = false;
    if (done) return;
    done = true;
    for (const char16_t* d : {u"\\", u"\\BaseNamedObjects", u"\\Sessions", u"\\Sessions\\1",
                              u"\\Sessions\\1\\BaseNamedObjects", u"\\Sessions\\1\\Windows", u"\\Device",
                              u"\\GLOBAL??", u"\\??", u"\\RPC Control", u"\\Windows", u"\\KernelObjects", u"\\Callback",
                              u"\\Sessions\\BNOLINKS", u"\\KnownDlls",
                              u"\\Security", u"\\Driver", u"\\FileSystem", u"\\DriverStore", u"\\DriverStore\\Nodes"})
        directory(d);
    std::u16string session = u"\\Sessions\\" + widen(std::to_string(owner().session));
    directory(session);
    directory(session + u"\\AppContainerNamedObjects");
    std::shared_ptr<Object> ex;
    Namespace::get().insert(u"\\Sessions\\1\\BaseNamedObjects\\Global",
                            std::make_shared<SymbolicLink>(u"\\BaseNamedObjects"), ex);
    Namespace::get().insert(u"\\Sessions\\1\\BaseNamedObjects\\Local",
                            std::make_shared<SymbolicLink>(u"\\Sessions\\1\\BaseNamedObjects"), ex);
    Namespace::get().insert(u"\\Sessions\\1\\BaseNamedObjects\\Session",
                            std::make_shared<SymbolicLink>(u"\\Sessions\\1\\BaseNamedObjects"), ex);
    Namespace::get().insert(u"\\BaseNamedObjects\\Global", std::make_shared<SymbolicLink>(u"\\BaseNamedObjects"), ex);
    Namespace::get().insert(u"\\BaseNamedObjects\\Local", std::make_shared<SymbolicLink>(u"\\BaseNamedObjects"), ex);
    Namespace::get().insert(u"\\Sessions\\1\\BaseNamedObjects\\AppContainerNamedObjects",
                            std::make_shared<SymbolicLink>(session + u"\\AppContainerNamedObjects"), ex);
    Namespace::get().insert(u"\\BaseNamedObjects\\AppContainerNamedObjects",
                            std::make_shared<SymbolicLink>(session + u"\\AppContainerNamedObjects"), ex);
    // Drive letters and volume names are links to volumes. The files on them are found without these.
    for (const char16_t* d : {u"\\??\\", u"\\GLOBAL??\\"})
        for (const char16_t* name : {u"PhysicalDrive0", kDiskInterface})
            Namespace::get().insert(std::u16string(d) + name, std::make_shared<SymbolicLink>(u"\\Device\\Harddisk0\\DR0"), ex);
    for (auto& v : volumes())
        for (const std::u16string& name : v.links())
            for (const char16_t* d : {u"\\??\\", u"\\GLOBAL??\\"})
                Namespace::get().insert(d + name, std::make_shared<SymbolicLink>(v.device()), ex);
    // The loader reads the directory of known DLLs from here; their sections are optional.
    // The memory manager's conditions: memory is never low and never plentiful to the limit.
    static std::vector<std::shared_ptr<Object>> conditions;
    for (const char16_t* n : {u"LowMemoryCondition", u"HighMemoryCondition", u"LowPagedPoolCondition", u"HighPagedPoolCondition",
                              u"LowNonPagedPoolCondition", u"HighNonPagedPoolCondition", u"LowCommitCondition",
                              u"HighCommitCondition", u"MaximumCommitCondition", u"MemoryErrors"}) {
        auto e = std::make_shared<Event>(true, n[0] == u'H' && n[4] != u'C');
        conditions.push_back(e);
        Namespace::get().insert(std::u16string(u"\\KernelObjects\\") + n, e, ex);
    }
    // The drivers whose work this kernel does. The service manager sees here that they run, and starts what needs them.
    static std::vector<std::shared_ptr<Object>> drivers;
    for (const char16_t* n : {u"Driver\\AFD", u"Driver\\CNG", u"Driver\\ConDrv", u"Driver\\disk", u"Driver\\KSecDD", u"Driver\\KSecPkg",
                              u"Driver\\MMCSS", u"Driver\\MountMgr", u"Driver\\NDIS", u"Driver\\nsiproxy", u"Driver\\Null",
                              u"Driver\\partmgr", u"Driver\\SecMgr", u"Driver\\Tcpip", u"Driver\\tdx", u"Driver\\volmgr",
                              u"Driver\\volume", u"FileSystem\\Npfs"}) {
        drivers.push_back(std::make_shared<Generic>(ObjType::Driver));
        Namespace::get().insert(std::u16string(u"\\") + n, drivers.back(), ex);
    }
    // lsass tells the security reference monitor through it that it is there.
    ke::permanent_event(u"\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED");
    // The local session manager's, for who wants to ask it something.
    ResolvedPath lsm;
    if (nt_success(resolve_nt_path(u"\\SystemRoot\\System32\\lsm.dll", lsm)) && lsm.exists) ke::permanent_event(u"\\BaseNamedObjects\\TermSrvReadyEvent");
    Namespace::get().insert(u"\\KnownDlls\\KnownDllPath", std::make_shared<SymbolicLink>(u"C:\\Windows\\System32"), ex);
    if (!wow::active()) return;
    directory(u"\\KnownDllsArm32");
    Namespace::get().insert(u"\\KnownDllsArm32\\KnownDllPath", std::make_shared<SymbolicLink>(u"C:\\Windows\\SysArm32"), ex);
}

NTSYS(NtOpenDirectoryObject) {
    ensure_namespace();
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    path = find_behind(path);
    auto o = Namespace::get().lookup(path);
    if (!o && ke::has_directory(path)) o = directory(path);
    if (!o) {
        PN_INFO("[object] directory %s not found", narrow(path).c_str());
        return st::OBJECT_NAME_NOT_FOUND;
    }
    if (o->type == ObjType::SymbolicLink) o = Namespace::get().lookup(static_cast<SymbolicLink*>(o.get())->target);
    if (!o || o->type != ObjType::Directory) return st::OBJECT_TYPE_MISMATCH;
    u32 access = c.arg32(1);
    if (s = may_open(*o, access); !nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(o, access);
    return st::SUCCESS;
}

NTSYS(NtCreateDirectoryObject) {
    ensure_namespace();
    std::u16string path;
    NTSTATUS s = new_object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    u32 access = c.arg32(1);
    const u64 sd = c.arg(2) ? gp<ObjectAttributes>(c.arg(2))->SecurityDescriptor : 0;
    if (path.empty()) {
        if (!nt_success(s = may_own(sd))) return s;
        auto d = std::make_shared<Generic>(ObjType::Directory);
        secure(*d, sd, false);
        *gp<u64>(c.arg(0)) = handles().insert(d, rights_of_maker(ObjType::Directory, access));
        return st::SUCCESS;
    }
    bool there = Namespace::get().lookup(path) != nullptr || ke::has_directory(path);
    if (there && !(gp<ObjectAttributes>(c.arg(2))->Attributes & OBJ_OPENIF)) return st::OBJECT_NAME_COLLISION;
    if (!there && !nt_success(s = may_add(path, true))) return s;
    if (!there && !nt_success(s = may_own(sd, path))) return s;
    ke::add_directory(path);
    auto d = directory(path);
    if (!there) secure(*d, sd, true, *effective_token(), path), access = rights_of_maker(ObjType::Directory, access);
    else if (s = may_open(*d, access); !nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(d, access);
    return there ? st::OBJECT_NAME_EXISTS : st::SUCCESS;
}

// NtCreateDirectoryObjectEx(handle*, access, attributes, ShadowDirectory, Flags). Who opens a name that the new
// directory does not have gets the one of the shadow directory; who creates one does not see that. An app
// container's "RPC Control" has the common one behind it, and so finds the system's services.
NTSYS(NtCreateDirectoryObjectEx) {
    std::shared_ptr<Generic> behind;
    NTSTATUS s = st::SUCCESS;
    if (c.arg(3) && !(behind = ref_as<Generic>(c.arg(3), ObjType::Directory, s))) return s;
    s = sys_NtCreateDirectoryObject(c);
    if (s != st::SUCCESS || !behind) return s;
    if (auto o = handles().get(*gp<u64>(c.arg(0))); o && !o->name.empty()) ke::set_shadow(o->name, behind->name);
    return s;
}

// Private namespaces are directories that a boundary (a name, and accounts one must belong to) stands
// for instead of a path. Everyone here belongs to every boundary: the whole description is the name.
static std::u16string private_namespace(u64 boundary) {
    if (!boundary) return {};
    auto* b = gp<u32>(boundary);  // version, items, total size, flags
    u32 size = b[2];
    if (b[0] != 1 || size < 16 || size > 0x10000) return {};
    u64 hash = 0xCBF29CE484222325ull;
    for (u32 i = 0; i < size; ++i) hash = (hash ^ gp<u8>(boundary)[i]) * 0x100000001B3ull;
    char name[32];
    std::snprintf(name, sizeof name, "%016llx", (unsigned long long)hash);
    return u"\\PrivateNamespace\\" + widen(name);
}

// NtCreatePrivateNamespace(handle*, access, attributes, boundary)
NTSYS(NtCreatePrivateNamespace) {
    ensure_namespace();
    std::u16string path = private_namespace(c.arg(3));
    if (path.empty()) return st::INVALID_PARAMETER;
    if (ke::has_directory(path)) return st::OBJECT_NAME_COLLISION;
    const u64 sd = c.arg(2) ? gp<ObjectAttributes>(c.arg(2))->SecurityDescriptor : 0;
    if (NTSTATUS s = may_own(sd, path); !nt_success(s)) return s;
    ke::add_directory(path);
    auto d = directory(path);
    secure(*d, sd, true);
    *gp<u64>(c.arg(0)) = handles().insert(d, rights_of_maker(ObjType::Directory, c.arg32(1)));
    return st::SUCCESS;
}

NTSYS(NtOpenPrivateNamespace) {
    ensure_namespace();
    std::u16string path = private_namespace(c.arg(3));
    if (path.empty()) return st::INVALID_PARAMETER;
    if (!ke::has_directory(path)) return st::OBJECT_NAME_NOT_FOUND;
    auto d = directory(path);
    u32 access = c.arg32(1);
    if (NTSTATUS s = may_open(*d, access); !nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(d, access);
    return st::SUCCESS;
}

NTSYS(NtDeletePrivateNamespace) {
    NTSTATUS s;
    auto d = ref_as<Generic>(c.arg(0), ObjType::Directory, s);
    if (!d) return s;
    ke::remove_directory(d->name);
    return st::SUCCESS;
}

NTSYS(NtOpenSymbolicLinkObject) {
    ensure_namespace();
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    auto o = Namespace::get().lookup(path);
    if (!o) return st::OBJECT_NAME_NOT_FOUND;
    if (o->type != ObjType::SymbolicLink) return st::OBJECT_TYPE_MISMATCH;
    *gp<u64>(c.arg(0)) = handles().insert(o, c.arg32(1));
    return st::SUCCESS;
}

NTSYS(NtQuerySymbolicLinkObject) {
    NTSTATUS s;
    auto l = ref_as<SymbolicLink>(c.arg(0), ObjType::SymbolicLink, s);
    if (!l) return s;
    auto* us = gp<UnicodeString>(c.arg(1));
    u32 need = static_cast<u32>(l->target.size() * 2);
    if (c.arg(2)) *gp<u32>(c.arg(2)) = need + 2;
    if (us->MaximumLength < need) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(us->Buffer), l->target.data(), need);
    us->Length = static_cast<u16>(need);
    if (us->MaximumLength >= need + 2) *gp<char16_t>(us->Buffer + need) = 0;
    return st::SUCCESS;
}

// The names of an app container (Global, Local, Session) are made at every start of its app, with OBJ_OPENIF: they are
// there already when a process of it runs or has run.
NTSYS(NtCreateSymbolicLinkObject) {
    ensure_namespace();
    std::u16string path;
    NTSTATUS s = new_object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    std::shared_ptr<Object> l = std::make_shared<SymbolicLink>(read_ustr(c.arg(3))), there;
    if (!path.empty() && !Namespace::get().insert(path, l, there)) {
        if (!(gp<ObjectAttributes>(c.arg(2))->Attributes & OBJ_OPENIF)) return st::OBJECT_NAME_COLLISION;
        if (there->type != ObjType::SymbolicLink) return st::OBJECT_TYPE_MISMATCH;
        l = there;
    }
    *gp<u64>(c.arg(0)) = handles().insert(l, c.arg32(1));
    return there ? st::OBJECT_NAME_EXISTS : st::SUCCESS;
}

// NtQueryDirectoryObject(DirectoryHandle, Buffer, Length, ReturnSingleEntry, RestartScan, Context, ReturnLength)
// The buffer gets OBJECT_DIRECTORY_INFORMATION {Name, TypeName} entries, an empty one, then the strings.
NTSYS(NtQueryDirectoryObject) {
    NTSTATUS s;
    auto dir = ref_as<Generic>(c.arg(0), ObjType::Directory, s);
    if (!dir) return s;
    u64 buf = c.arg(1);
    u32 len = c.arg32(2);
    u32* context = gp<u32>(c.arg(5));
    u32* ret = out_ptr<u32>(c.arg(6));
    std::map<std::u16string, ObjType> all;
    for (auto& [n, o] : Namespace::get().list(dir->name)) all[n] = o->type;
    for (auto& [n, t] : ke::names_in(dir->name)) all[n] = t;
    std::vector<std::pair<std::u16string, std::u16string>> pick;
    u32 at = c.flag(4) ? 0 : *context, need = sizeof(UnicodeString) * 2;
    if (at >= all.size()) {
        // The buffer still gets its closing empty entry, by which callers find the end.
        if (len >= need) std::memset(gp<void>(buf), 0, need);
        return st::NO_MORE_ENTRIES;
    }
    bool more = false;
    for (auto it = std::next(all.begin(), at); it != all.end(); ++it) {
        std::u16string type = widen(type_name(it->second));
        u32 n = static_cast<u32>(sizeof(UnicodeString) * 2 + it->first.size() * 2 + type.size() * 2 + 4);
        if (need + n > len) {
            more = true;
            need += pick.empty() ? n : 0;
            break;
        }
        need += n;
        pick.emplace_back(it->first, type);
        if (c.flag(3)) break;
    }
    if (ret) *ret = need;
    if (pick.empty()) return st::BUFFER_TOO_SMALL;
    u64 entry = buf, text = buf + (pick.size() + 1) * sizeof(UnicodeString) * 2;
    auto put = [&](const std::u16string& v) {
        auto* us = gp<UnicodeString>(entry);
        us->Length = static_cast<u16>(v.size() * 2);
        us->MaximumLength = static_cast<u16>(us->Length + 2);
        us->Buffer = text;
        std::memcpy(gp<void>(text), v.c_str(), v.size() * 2 + 2);
        text += v.size() * 2 + 2;
        entry += sizeof(UnicodeString);
    };
    for (auto& [n, t] : pick) put(n), put(t);
    std::memset(gp<void>(entry), 0, sizeof(UnicodeString) * 2);
    *context = at + static_cast<u32>(pick.size());
    return more ? st::MORE_ENTRIES : st::SUCCESS;
}

// ---- telemetry, licensing ----------------------------------------------------------------

// NtQueryLicenseValue(Name, Type, Data, DataSize, ResultSize): what this edition of Windows has, from
// the table its image keeps in ProductOptions\ProductPolicy: a header of 20 bytes, then for each value
// its size, those of name and data, the type, flags, name and data.
NTSYS(NtQueryLicenseValue) {
    std::u16string want = upcase(read_ustr(c.arg(0)));
    PN_TRACE("    license value %s", narrow(want).c_str());
    RegistryLock lk;
    std::shared_ptr<RegNode> key;
    if (!nt_success(reg_open(u"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\ProductOptions", false, key))) return st::OBJECT_NAME_NOT_FOUND;
    const RegValue* policy = reg_value(*key, u"ProductPolicy");
    if (!policy) return st::OBJECT_NAME_NOT_FOUND;
    const std::vector<u8>& d = policy->data;
    struct Entry {
        u16 size, name, type, data;
        u32 flags, reserved;
    };
    for (size_t at = 20; at + sizeof(Entry) <= d.size();) {
        Entry e;
        memcpy(&e, &d[at], sizeof e);
        if (e.size < sizeof e + e.name + e.data || at + e.size > d.size()) break;
        std::u16string name(e.name / 2, 0);
        memcpy(name.data(), &d[at + sizeof e], name.size() * 2);
        if (upcase(name) == want) {
            if (c.arg(1)) *gp<u32>(c.arg(1)) = e.type;
            if (c.arg(4)) *gp<u32>(c.arg(4)) = e.data;
            if (c.arg32(3) < e.data) return st::BUFFER_TOO_SMALL;
            if (c.arg(2)) memcpy(gp<u8>(c.arg(2)), &d[at + sizeof e + e.name], e.data);
            return st::SUCCESS;
        }
        at += e.size;
    }
    return st::OBJECT_NAME_NOT_FOUND;
}
NTSYS(NtQueryDebugFilterState) {
    return *gp<u32>(process().peb + 0xBC) >> 1 & 1;  // FALSE, but for POCKETNT_GFLAGS=2
}
// The cache of language resources, segments of C:\Windows\rescache. The image has none, and so says a kernel that finds none.
// ntdll.dll then takes the resources from the files.
NTSYS(NtMapCMFModule) { return 0xC0000098; }  // STATUS_FILE_INVALID
NTSYS(NtManageHotPatch) { return st::NOT_SUPPORTED; }
NTSYS(NtAllocateUuids) {
    static std::atomic<u64> seq{0};
    u64 t = system_time_100ns();
    *gp<u64>(c.arg(0)) = t;
    *gp<u32>(c.arg(1)) = 1;
    *gp<u32>(c.arg(2)) = static_cast<u32>(seq++);
    if (c.arg(3)) std::memcpy(gp<void>(c.arg(3)), "POCKET", 6);
    return st::SUCCESS;
}

NTSYS(NtDisplayString) {
    std::string s = narrow(read_ustr(c.arg(0)));
    logf("[display] %s", s.c_str());
    return st::SUCCESS;
}

NTSYS(NtRaiseHardError) {
    // (ErrorStatus, NumberOfParameters, UnicodeStringParameterMask, Parameters, ResponseOption, Response)
    std::string params;
    u32 n = std::min<u32>(c.arg32(1), 4);
    for (u32 i = 0; i < n && c.arg(3); ++i) {
        char b[24];
        std::snprintf(b, sizeof(b), " %llx", (unsigned long long)gp<u64>(c.arg(3))[i]);
        params += b;
    }
    logf("[hard error] status 0x%x%s%s", c.arg32(0), params.empty() ? "" : ", parameters", params.c_str());
    if (g_verbose >= 1) {
        dump_state(c.uc, 0);
        // What was called before is still below the stack pointer: signed return addresses show where the error came from.
        std::string old;
        u64 sp = c.uc->uc_mcontext.sp;
        for (u64 at = sp - 0x1800; at < sp; at += 8) {
            u64 v = *gp<u64>(at), plain = v & 0x7FFFFFFFFFull;
            if (v >> 39 == 0 || v >> 55 == 0x1FF || plain < 0x10000 || (plain & 3)) continue;
            char b[24];
            std::snprintf(b, sizeof b, " %llx", (unsigned long long)plain);
            old += b;
        }
        logf("  returned from:%s", old.c_str());
        log_recent_syscalls(400);
        log_exceptions();
    }
    if (c.arg(5)) *gp<u32>(c.arg(5)) = 1;  // OptionOk... ResponseReturnToCaller
    return st::SUCCESS;
}

// The process's WNF notification event: we deliver no notifications, so remembering nothing is enough.

// The UI language is the boot language and never changes.
NTSYS(NtIsUILanguageComitted) { return st::SUCCESS; }

// NtShutdownSystem(action): halt 0, reboot 1, power off 2. Whoever calls has asked the programs before.
NTSYS(NtShutdownSystem) {
    PN_INFO("[system] shutting down (%u)", c.arg32(0));
    win32k::end_session(c.arg32(0) == 1);
    return st::SUCCESS;
}

// ---- what only services ask for ---------------------------------------------------------------

NTSYS(NtInitializeRegistry) { return st::SUCCESS; }
NTSYS(NtSetUuidSeed) { return st::SUCCESS; }
NTSYS(NtLoadDriver) {
    PN_INFO("[system] no driver %s", narrow(read_ustr(c.arg(0))).c_str());
    return st::OBJECT_NAME_NOT_FOUND;
}
NTSYS(NtUnloadDriver) { return st::OBJECT_NAME_NOT_FOUND; }

// ---- firmware ------------------------------------------------------------------------------
//
// It has no variables and no boot entries, and cannot be given any. bcd.dll compares the entries with the boot
// configuration whenever a program opens that, and goes on when there are none.

NTSYS(NtQuerySystemEnvironmentValue) { return 0xC0000100; }  // STATUS_VARIABLE_NOT_FOUND
NTSYS(NtQuerySystemEnvironmentValueEx) { return 0xC0000100; }
NTSYS(NtSetSystemEnvironmentValue) { return st::NOT_SUPPORTED; }
NTSYS(NtSetSystemEnvironmentValueEx) { return st::NOT_SUPPORTED; }
static NTSTATUS empty_list(u64 length) {
    if (!length) return st::ACCESS_VIOLATION;
    *gp<u32>(length) = 0;
    return st::SUCCESS;
}
NTSYS(NtEnumerateSystemEnvironmentValuesEx) { return empty_list(c.arg(2)); }  // (class, buffer, length)
NTSYS(NtEnumerateBootEntries) { return empty_list(c.arg(1)); }                // (buffer, length)
NTSYS(NtEnumerateDriverEntries) { return empty_list(c.arg(1)); }
NTSYS(NtQueryBootEntryOrder) { return empty_list(c.arg(1)); }                 // (ids, count)
NTSYS(NtQueryDriverEntryOrder) { return empty_list(c.arg(1)); }
NTSYS(NtQueryBootOptions) {  // (options, length)
    const struct {
        u32 version = 1, length = sizeof *this, timeout = ~0u, current = 0, next = ~0u;  // no timeout, no entry to boot next
        char16_t headless[2] = {};
    } o;
    u32& len = *gp<u32>(c.arg(1));
    const bool fits = len >= sizeof o;
    len = sizeof o;
    if (!fits) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(c.arg(0)), &o, sizeof o);
    return st::SUCCESS;
}
NTSYS(NtAddBootEntry) { return st::NOT_SUPPORTED; }
NTSYS(NtModifyBootEntry) { return st::NOT_SUPPORTED; }
NTSYS(NtDeleteBootEntry) { return st::NOT_SUPPORTED; }
NTSYS(NtSetBootEntryOrder) { return st::NOT_SUPPORTED; }
NTSYS(NtSetBootOptions) { return st::NOT_SUPPORTED; }

}  // namespace pn
