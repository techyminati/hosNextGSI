// Virtual memory services.
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include "../image.hpp"
#include "../fs.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"
#include "protection.hpp"

namespace pn {

// The address space of a child process, through its kernel.
static NTSTATUS remote_vm(Process& p, RpcOp op, std::initializer_list<u64> args, ke::Message& out) {
    ke::Message q;
    q.op = op;
    size_t i = 0;
    for (u64 v : args) q.a[i++] = v;
    if (!ke::call(p.host_pid, q, out)) return st::PROCESS_IS_TERMINATING;
    return out.status;
}

NTSYS(NtAllocateVirtualMemory) {
    if (NTSTATUS s = handle_rights(c.arg(0), PROCESS_VM_OPERATION); !nt_success(s)) return s;
    if (auto rp = remote_process(c.arg(0))) {
        u64* base = out_ptr<u64>(c.arg(1));
        u64* size = out_ptr<u64>(c.arg(3));
        if (!base || !size) return st::ACCESS_VIOLATION;
        ke::Message a;
        NTSTATUS r = remote_vm(*rp, RpcOp::Allocate, {*base, *size, c.arg32(4), c.arg32(5), c.arg(2)}, a);
        if (nt_success(r)) {
            *base = a.a[0];
            *size = a.a[1];
        }
        return r;
    }
    if (!is_self_process(c.arg(0))) return not_this_process(c.arg(0));
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(3));
    if (!base || !size) return st::ACCESS_VIOLATION;
    u64 b = *base, s = *size;
    AddressSpace::Placement where;
    where.zero_bits = c.arg(2);
    NTSTATUS r = AddressSpace::get().allocate(b, s, c.arg32(4), c.arg32(5), where);
    if (nt_success(r)) {
        *base = b;
        *size = s;
    }
    return r;
}

NTSYS(NtAllocateVirtualMemoryEx) {
    if (!is_self_process(c.arg(0))) return not_this_process(c.arg(0));
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    if (!base || !size) return st::ACCESS_VIOLATION;
    u64 b = *base, s = *size;
    PN_TRACE("    in: base %llx size %llx", (unsigned long long)b, (unsigned long long)s);
    AddressSpace::Placement where;
    // MEM_EXTENDED_PARAMETER {Type:8 | Reserved:56, value}
    u64 ext = c.arg(5);
    u32 next = c.arg32(6);
    for (u32 i = 0; ext && i < next; ++i) {
        u64 type = *gp<u64>(ext + 16 * i) & 0xFF;
        u64 val = *gp<u64>(ext + 16 * i + 8);
        if (type == 1 && val) {  // MemExtendedParameterAddressRequirements
            where.lowest = *gp<u64>(val);
            where.highest = *gp<u64>(val + 8);
            where.alignment = *gp<u64>(val + 16);
        }
    }
    NTSTATUS r = AddressSpace::get().allocate(b, s, c.arg32(3), c.arg32(4), where);
    PN_TRACE("    out: base %llx size %llx", (unsigned long long)b, (unsigned long long)s);
    if (nt_success(r)) {
        *base = b;
        *size = s;
    }
    return r;
}

NTSYS(NtFreeVirtualMemory) {
    if (NTSTATUS s = handle_rights(c.arg(0), PROCESS_VM_OPERATION); !nt_success(s)) return s;
    if (auto rp = remote_process(c.arg(0))) {
        u64* base = out_ptr<u64>(c.arg(1));
        u64* size = out_ptr<u64>(c.arg(2));
        if (!base || !size) return st::ACCESS_VIOLATION;
        ke::Message a;
        NTSTATUS r = remote_vm(*rp, RpcOp::Free, {*base, *size, c.arg32(3)}, a);
        if (nt_success(r)) {
            *base = a.a[0];
            *size = a.a[1];
        }
        return r;
    }
    if (!is_self_process(c.arg(0))) return not_this_process(c.arg(0));
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    if (!base || !size) return st::ACCESS_VIOLATION;
    u64 b = *base, s = *size;
    NTSTATUS r = AddressSpace::get().free(b, s, c.arg32(3));
    if (nt_success(r)) {
        *base = b;
        *size = s;
    }
    return r;
}

NTSYS(NtProtectVirtualMemory) {
    if (NTSTATUS s = handle_rights(c.arg(0), PROCESS_VM_OPERATION); !nt_success(s)) return s;
    if (auto rp = remote_process(c.arg(0))) {
        u64* base = out_ptr<u64>(c.arg(1));
        u64* size = out_ptr<u64>(c.arg(2));
        u32* old = out_ptr<u32>(c.arg(4));
        if (!base || !size || !old) return st::ACCESS_VIOLATION;
        ke::Message a;
        NTSTATUS r = remote_vm(*rp, RpcOp::Protect, {*base, *size, c.arg32(3)}, a);
        if (nt_success(r)) {
            *base = a.a[0];
            *size = a.a[1];
            *old = static_cast<u32>(a.a[2]);
        }
        return r;
    }
    if (!is_self_process(c.arg(0))) return not_this_process(c.arg(0));
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    u32* old = out_ptr<u32>(c.arg(4));
    if (!base || !size || !old) return st::ACCESS_VIOLATION;
    u64 b = *base, s = *size;
    u32 o = 0;
    NTSTATUS r = AddressSpace::get().protect(b, s, c.arg32(3), o);
    if (nt_success(r)) {
        *base = b;
        *size = s;
        *old = o;
    }
    return r;
}

// NtFlushVirtualMemory(process, PVOID* base, SIZE_T* size, IO_STATUS_BLOCK*): what a view of a file
// changed goes to the disk; without a size, to the end of the region.
NTSYS(NtFlushVirtualMemory) {
    if (!is_self_process(c.arg(0))) return not_this_process(c.arg(0));
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    if (!base || !size) return st::ACCESS_VIOLATION;
    u64 b = align_down(*base, 0x1000), e = align_up(*base + *size, 0x1000);
    MemInfo mi;
    if (!AddressSpace::get().query(b, mi) || mi.Type != MEM_MAPPED || mi.State != MEM_COMMIT) return st::NOT_MAPPED_VIEW;
    u64 end = mi.BaseAddress + mi.RegionSize;
    if (!*size || e > end) e = end;
    if (msync(gp<void>(b), e - b, MS_SYNC) != 0) return errno == EIO ? st::IO_DEVICE_ERROR : errno_status(errno);
    *base = b;
    *size = e - b;
    put_iosb(c.arg(3), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtQueryVirtualMemory) {
    if (NTSTATUS s = handle_rights(c.arg(0), PROCESS_QUERY_INFORMATION); !nt_success(s)) return s;
    if (auto rp = remote_process(c.arg(0))) {
        if (c.arg32(2) != 0 && c.arg32(2) != 8) return st::INVALID_INFO_CLASS;  // only MemoryBasicInformation of a child
        if (c.arg(4) < sizeof(MemInfo)) return st::INFO_LENGTH_MISMATCH;
        ke::Message a;
        NTSTATUS r = remote_vm(*rp, RpcOp::Query, {c.arg(1)}, a);
        if (nt_success(r)) {
            std::memcpy(gp<void>(c.arg(3)), a.a, sizeof(MemInfo));
            if (c.arg(5)) *gp<u64>(c.arg(5)) = sizeof(MemInfo);
        }
        return r;
    }
    if (!is_self_process(c.arg(0))) return not_this_process(c.arg(0));
    u64 addr = c.arg(1);
    u32 cls = c.arg32(2);
    u64 buf = c.arg(3), len = c.arg(4);
    u64* ret = out_ptr<u64>(c.arg(5));
    auto& as = AddressSpace::get();
    switch (cls) {
        case 0: case 8: {  // MemoryBasicInformation, and the same by someone privileged
            if (len < sizeof(MemInfo)) return st::INFO_LENGTH_MISMATCH;
            MemInfo mi;
            if (!as.query(addr, mi)) return st::INVALID_PARAMETER;
            std::memcpy(gp<void>(buf), &mi, sizeof(mi));
            if (ret) *ret = sizeof(mi);
            return st::SUCCESS;
        }
        case 2: {  // MemoryMappedFilenameInformation
            auto sec = as.section_at(addr);
            if (!sec || sec->nt_path.empty()) return st::INVALID_ADDRESS;
            // Windows reports the device form of the name.
            std::u16string name = device_path(sec->nt_path);
            u64 need = sizeof(UnicodeString) + name.size() * 2 + 2;
            if (ret) *ret = need;
            if (len < need) return st::BUFFER_OVERFLOW;
            auto* us = gp<UnicodeString>(buf);
            us->Length = static_cast<u16>(name.size() * 2);
            us->MaximumLength = static_cast<u16>(name.size() * 2 + 2);
            us->Buffer = buf + sizeof(UnicodeString);
            std::memcpy(gp<void>(us->Buffer), name.data(), name.size() * 2);
            *gp<char16_t>(us->Buffer + name.size() * 2) = 0;
            return st::SUCCESS;
        }
        case 3: {  // MemoryRegionInformation
            if (len < 0x20) return st::INFO_LENGTH_MISMATCH;
            MemInfo mi;
            if (!as.query(addr, mi) || mi.State == MEM_FREE) return st::INVALID_ADDRESS;
            std::memset(gp<void>(buf), 0, 0x20);
            *gp<u64>(buf + 0) = mi.AllocationBase;
            *gp<u32>(buf + 8) = mi.AllocationProtect;
            *gp<u32>(buf + 12) = mi.Type == MEM_PRIVATE ? 1 : mi.Type == MEM_MAPPED ? 2 : 4;  // Private/MappedDataFile/MappedImage
            MemInfo whole;
            as.query(mi.AllocationBase, whole);
            u64 size = 0;
            for (u64 a = mi.AllocationBase;;) {
                MemInfo r;
                if (!as.query(a, r) || r.AllocationBase != mi.AllocationBase) break;
                size += r.RegionSize;
                a += r.RegionSize;
            }
            *gp<u64>(buf + 16) = size;
            *gp<u64>(buf + 24) = size;  // CommitSize, approximate
            if (ret) *ret = 0x20;
            return st::SUCCESS;
        }
        case 4: {  // MemoryWorkingSetExInformation: an array of {VirtualAddress, Attributes}
            for (u64 at = buf; at + 16 <= buf + len; at += 16) {
                MemInfo mi;
                u64 attrs = 0;
                if (as.query(*gp<u64>(at), mi) && mi.State == MEM_COMMIT)
                    attrs = 1 | (static_cast<u64>(mi.Protect & 0x7FF) << 4) | (mi.Type != MEM_PRIVATE ? (1ull << 15) : 0);
                *gp<u64>(at + 8) = attrs;
            }
            if (ret) *ret = len;
            return st::SUCCESS;
        }
        case 14: {  // MemoryImageExtensionInformation {Type, Flags, Rva, Size}: no extensions
            if (len < 0x18) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf + 4) = 0;
            *gp<u64>(buf + 8) = 0;
            *gp<u64>(buf + 16) = 0;
            if (ret) *ret = 0x18;
            return st::SUCCESS;
        }
        case 6: {  // MemoryImageInformation
            if (len < 0x18) return st::INFO_LENGTH_MISMATCH;
            auto sec = as.section_at(addr);
            if (!sec || !sec->image) return st::INVALID_ADDRESS;
            MemInfo mi;
            as.query(addr, mi);
            *gp<u64>(buf) = mi.AllocationBase;
            *gp<u64>(buf + 8) = sec->img.size_of_image;
            *gp<u32>(buf + 16) = 0;
            *gp<u32>(buf + 20) = 0;
            if (ret) *ret = 0x18;
            return st::SUCCESS;
        }
    }
    PN_REFUSED("[vm] NtQueryVirtualMemory class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtFlushInstructionCache) {
    // Another process's addresses mean nothing here: Chromium patches its children before they run.
    u64 a = c.arg(1), n = c.arg(2);
    if (is_self_process(c.arg(0)) && a && n && AddressSpace::get().readable(a, n)) __builtin___clear_cache(gp<char>(a), gp<char>(a + n));
    if (wow::active() && is_self_process(c.arg(0))) a ? wow::code_changed(a, n) : wow::code_changed(0, wow::kEnd);
    return st::SUCCESS;
}

// Every thread of the process that runs passes a memory barrier before this returns. Garbage collectors and biased locks
// leave the barrier out on their fast path and rely on it.
NTSYS(NtFlushProcessWriteBuffers) {
    constexpr int kExpedited = 1 << 3, kRegister = 1 << 4;  // MEMBARRIER_CMD_[REGISTER_]PRIVATE_EXPEDITED
    static const bool ready = syscall(__NR_membarrier, kRegister, 0) == 0;
    if (!ready || syscall(__NR_membarrier, kExpedited, 0) != 0)
        PN_REFUSED("[vm] a memory barrier in all threads is not supported here: %s", strerror(errno));
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return st::SUCCESS;
}

NTSYS(NtSetInformationVirtualMemory) {
    // (ProcessHandle, Class, NumberOfEntries, Entries, Information, Length)
    // VmPrefetchInformation and VmPagePriorityInformation: advice, to read ahead and what may go first
    if (c.arg32(1) <= 1) return st::SUCCESS;
    return refuse_class("NtSetInformationVirtualMemory", c.arg32(1), c.arg32(5));
}
// Garbage collectors ask which pages were written to since the last time (MEM_WRITE_WATCH). Writes are
// not followed; that every page was is always a safe answer.
// NtGetWriteWatch(process, flags, base, size, pages[], count*, granularity*)
NTSYS(NtGetWriteWatch) {
    u64 base = c.arg(2) & ~4095ull, count = (c.arg(3) + 4095) / 4096;
    if (!c.arg(4) || !c.arg(5)) return st::INVALID_PARAMETER;
    count = std::min<u64>(count, *gp<u64>(c.arg(5)));
    for (u64 i = 0; i < count; ++i) gp<u64>(c.arg(4))[i] = base + i * 4096;
    *gp<u64>(c.arg(5)) = count;
    if (c.arg(6)) *gp<u32>(c.arg(6)) = 4096;
    return st::SUCCESS;
}
NTSYS(NtResetWriteWatch) { return st::SUCCESS; }

NTSYS(NtLockVirtualMemory) { return st::SUCCESS; }
NTSYS(NtUnlockVirtualMemory) { return st::SUCCESS; }

// Another process's memory: a child's, through the host.
static NTSTATUS remote_copy(Process& p, u64 remote, u64 local, u64 n, u64 done_out, bool write) {
    iovec l{gp<void>(local), n}, r{reinterpret_cast<void*>(remote), n};
    ssize_t k = write ? process_vm_writev(p.host_pid, &l, 1, &r, 1, 0) : process_vm_readv(p.host_pid, &l, 1, &r, 1, 0);
    if (done_out) *gp<u64>(done_out) = k > 0 ? static_cast<u64>(k) : 0;
    if (k < 0) {
        PN_INFO("[vm] %s of a child's memory failed: %s", write ? "write" : "read", strerror(errno));
        return st::ACCESS_DENIED;
    }
    return static_cast<u64>(k) == n ? st::SUCCESS : st::PARTIAL_COPY;
}

NTSYS(NtReadVirtualMemory) {
    if (NTSTATUS s = handle_rights(c.arg(0), PROCESS_VM_READ); !nt_success(s)) return s;
    if (auto rp = remote_process(c.arg(0))) return remote_copy(*rp, c.arg(1), c.arg(2), c.arg(3), c.arg(4), false);
    if (!is_self_process(c.arg(0))) return not_this_process(c.arg(0));
    u64 n = c.arg(3);
    if (!AddressSpace::get().readable(c.arg(1), n)) return st::PARTIAL_COPY;
    std::memcpy(gp<void>(c.arg(2)), gp<void>(c.arg(1)), n);
    if (c.arg(4)) *gp<u64>(c.arg(4)) = n;
    return st::SUCCESS;
}

NTSYS(NtWriteVirtualMemory) {
    if (NTSTATUS s = handle_rights(c.arg(0), PROCESS_VM_WRITE); !nt_success(s)) return s;
    if (auto rp = remote_process(c.arg(0))) return remote_copy(*rp, c.arg(1), c.arg(2), c.arg(3), c.arg(4), true);
    if (!is_self_process(c.arg(0))) return not_this_process(c.arg(0));
    u64 n = c.arg(3);
    if (!AddressSpace::get().writable(c.arg(1), n)) return st::PARTIAL_COPY;
    std::memcpy(gp<void>(c.arg(1)), gp<void>(c.arg(2)), n);
    if (c.arg(4)) *gp<u64>(c.arg(4)) = n;
    return st::SUCCESS;
}

}  // namespace pn
