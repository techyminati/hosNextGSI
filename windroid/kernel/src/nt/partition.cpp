// Memory partitions: physical memory divided among parts of the system. The phone has only the one that every
// system starts with, \KernelObjects\MemoryPartition0; the resource manager (PsmServiceExtHost.dll) reads from it how
// much memory there is, and waits for the events that tell when it runs out.
#include <memory>

#include "../hostinfo.hpp"
#include "../log.hpp"
#include "../object.hpp"
#include "../syscall.hpp"

namespace pn {

namespace {

constexpr char kPartition[] = "Partition";

struct PartitionInformation {  // SYSTEM_MEMORY_PARTITION_INFORMATION; memory in pages
    u32 flags, node, channel, nodes;
    u64 resident_available, committed, commit_limit, peak_commitment, total, available, zero, free, standby;
    u64 standby_by_priority[8], repurposed_by_priority[8];
    u64 maximum_commit_limit, donated;
};
static_assert(sizeof(PartitionInformation) == 0xE8);

struct MemoryEvents {  // MEMORY_PARTITION_MEMORY_EVENTS_INFORMATION
    u32 flags;         // 1: the events for committed memory
    u32 attributes, access, pad;
    u64 low_commit, high_commit, maximum_commit;
};
static_assert(sizeof(MemoryEvents) == 0x28);

NTSTATUS information(u64 out) {
    const MemoryCounts m = memory_counts();
    PartitionInformation p{};
    p.nodes = 1;
    p.resident_available = p.available = p.free = m.available / 4096;
    p.committed = p.peak_commitment = (m.total - m.available) / 4096;
    p.commit_limit = p.maximum_commit_limit = m.commit_limit / 4096;
    p.total = m.total / 4096;
    *gp<PartitionInformation>(out) = p;
    return st::SUCCESS;
}

NTSTATUS memory_events(u64 inout) {
    auto* e = gp<MemoryEvents>(inout);
    if (!(e->flags & 1)) return st::INVALID_PARAMETER;
    auto open = [&](const char16_t* name) -> u64 {
        auto o = Namespace::get().lookup(std::u16string(u"\\KernelObjects\\") + name);
        return o ? handles().insert(o, e->access, e->attributes) : 0;
    };
    e->low_commit = open(u"LowCommitCondition");
    e->high_commit = open(u"HighCommitCondition");
    e->maximum_commit = open(u"MaximumCommitCondition");
    return st::SUCCESS;
}

}  // namespace

// NtOpenPartition(PartitionHandle, DesiredAccess, ObjectAttributes)
NTSYS(NtOpenPartition) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    if (path != u"\\KernelObjects\\MemoryPartition0") return st::OBJECT_NAME_NOT_FOUND;
    ensure_namespace();
    auto o = std::make_shared<Generic>(ObjType::Other);
    o->kind = kPartition;
    *gp<u64>(c.arg(0)) = handles().insert(o, c.arg32(1), gp<ObjectAttributes>(c.arg(2))->Attributes);
    return st::SUCCESS;
}

// NtManagePartition(Target, Source, Class, Information, Length)
NTSYS(NtManagePartition) {
    auto o = handles().get(c.arg(0));
    if (!o) return st::INVALID_HANDLE;
    if (o->kind != kPartition) return st::OBJECT_TYPE_MISMATCH;
    const u32 cls = c.arg32(2), len = c.arg32(4);
    switch (cls) {
        case 0: return len == sizeof(PartitionInformation) ? information(c.arg(3)) : st::INFO_LENGTH_MISMATCH;
        case 5: return len == sizeof(MemoryEvents) ? memory_events(c.arg(3)) : st::INFO_LENGTH_MISMATCH;
    }
    PN_REFUSED("[memory] NtManagePartition class %u not supported", cls);  // the others move memory between partitions
    return st::NOT_SUPPORTED;
}

}  // namespace pn
