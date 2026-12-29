// Virtual memory services.
#include <sys/mman.h>
#include <sys/uio.h>
#include <cerrno>
#include <cstring>
#include "../image.hpp"
#include "../fs.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../unaligned.hpp"
#include "../vm.hpp"

namespace pn {

// Only the current process is supported for memory services so far.
static bool is_self(u64 h) {
    if (h == kCurrentProcess) return true;
    auto o = handles().get(h);
    return o && o.get() == &process();
}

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
    if (!is_self(c.arg(0))) return st::NOT_SUPPORTED;
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(3));
    if (!base || !size) return st::ACCESS_VIOLATION;
    u64 b = *base, s = *size;
    AddressSpace::Placement where;
    where.zero_bits = c.arg(2);
    NTSTATUS r = AddressSpace::get().allocate(b, s, c.arg32(4), c.arg32(5), where);
    PN_TRACE("    memory %llx, %llx bytes", (unsigned long long)b, (unsigned long long)s);
    if (nt_success(r)) {
        if (c.arg32(4) & MEM_RESERVE) room_for_detours(b, s);
        *base = b;
        *size = s;
    }
    return r;
}

NTSYS(NtAllocateVirtualMemoryEx) {
    if (!is_self(c.arg(0))) return st::NOT_SUPPORTED;
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    if (!base || !size) return st::ACCESS_VIOLATION;
    u64 b = *base, s = *size;
    PN_TRACE("    in: base %llx size %llx", (unsigned long long)b, (unsigned long long)s);
    AddressSpace::Placement where;
    bool ec = false;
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
        if (type == 5 && (val & 0x40)) ec = true;  // MEM_EXTENDED_PARAMETER_EC_CODE
    }
    NTSTATUS r = AddressSpace::get().allocate(b, s, c.arg32(3), c.arg32(4), where);
    PN_TRACE("    out: base %llx size %llx", (unsigned long long)b, (unsigned long long)s);
    if (nt_success(r)) {
        if (ec) ec_mark(b, s, true);
        if (c.arg32(3) & MEM_RESERVE) room_for_detours(b, s);
        *base = b;
        *size = s;
    }
    return r;
}

NTSYS(NtFreeVirtualMemory) {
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
    if (!is_self(c.arg(0))) return st::NOT_SUPPORTED;
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    if (!base || !size) return st::ACCESS_VIOLATION;
    u64 b = *base, s = *size;
    NTSTATUS r = AddressSpace::get().free(b, s, c.arg32(3));
    PN_TRACE("    memory %llx, %llx bytes", (unsigned long long)b, (unsigned long long)s);
    if (nt_success(r)) {
        *base = b;
        *size = s;
    }
    return r;
}

NTSYS(NtProtectVirtualMemory) {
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
    if (!is_self(c.arg(0))) return st::NOT_SUPPORTED;
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    u32* old = out_ptr<u32>(c.arg(4));
    if (!base || !size || !old) return st::ACCESS_VIOLATION;
    u64 b = *base, s = *size;
    u32 o = 0;
    NTSTATUS r = AddressSpace::get().protect(b, s, c.arg32(3), o);
    PN_TRACE("    memory %llx, %llx bytes, was %x", (unsigned long long)b, (unsigned long long)s, o);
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
    if (!is_self(c.arg(0))) return st::NOT_SUPPORTED;
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    if (!base || !size) return st::ACCESS_VIOLATION;
    u64 b = align_down(*base, 0x1000), e = align_up(*base + *size, 0x1000);
    MemInfo mi;
    if (!AddressSpace::get().query(b, mi) || mi.Type != MEM_MAPPED || mi.State != MEM_COMMIT) return st::NOT_MAPPED_VIEW;
    u64 end = mi.BaseAddress + mi.RegionSize;
    if (!*size || e > end) e = end;
    if (msync(gp<void>(b), e - b, MS_SYNC) != 0 && errno == EIO) return st::IO_DEVICE_ERROR;
    *base = b;
    *size = e - b;
    put_iosb(c.arg(3), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtQueryVirtualMemory) {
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
    if (!is_self(c.arg(0))) return st::NOT_SUPPORTED;
    u64 addr = c.arg(1);
    u32 cls = c.arg32(2);
    if (cls == 10) cls = 0;  // MemoryBasicInformationCapped
    u64 buf = c.arg(3), len = c.arg(4);
    u64* ret = out_ptr<u64>(c.arg(5));
    auto& as = AddressSpace::get();
    switch (cls) {
        case 0: case 8: {  // MemoryBasicInformation, and the same by someone privileged
            if (len < sizeof(MemInfo)) return st::INFO_LENGTH_MISMATCH;
            MemInfo mi;
            if (!as.query(addr, mi)) return st::INVALID_PARAMETER;
            PN_TRACE("    from %llx, %llx bytes, state %x protection %x, of %llx protection %x", (unsigned long long)mi.BaseAddress, (unsigned long long)mi.RegionSize,
                     mi.State, mi.Protect, (unsigned long long)mi.AllocationBase, mi.AllocationProtect);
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
        case 3:    // MemoryRegionInformation
        case 7: {  // MemoryRegionInformationEx
            if (len < (cls == 7 ? 0x30u : 0x20u)) return st::INFO_LENGTH_MISMATCH;
            const u32 need = len >= 0x30 ? 0x30 : 0x20;  // newer programs have room for the partition and the node
            MemInfo mi;
            if (!as.query(addr, mi) || mi.State == MEM_FREE) return st::INVALID_ADDRESS;
            std::memset(gp<void>(buf), 0, need);
            *gp<u64>(buf + 0) = mi.AllocationBase;
            *gp<u32>(buf + 8) = mi.AllocationProtect;
            *gp<u32>(buf + 12) = mi.Type == MEM_PRIVATE ? 1 : mi.Type == MEM_MAPPED ? 2 : 4;  // Private/MappedDataFile/MappedImage
            u64 size = 0;
            u64 committed = 0;
            for (u64 a = mi.AllocationBase;;) {
                MemInfo r;
                if (!as.query(a, r) || r.AllocationBase != mi.AllocationBase || r.RegionSize == 0) break;
                size += r.RegionSize;
                if (r.State == MEM_COMMIT) committed += r.RegionSize;
                if (a > ~0ull - r.RegionSize) break;
                a += r.RegionSize;
            }
            *gp<u64>(buf + 16) = size;
            *gp<u64>(buf + 24) = committed;
            if (ret) *ret = need;
            return st::SUCCESS;
        }
        case 4: {  // MemoryWorkingSetExInformation: an array of {VirtualAddress, Attributes}
            if (len < 16) return st::INFO_LENGTH_MISMATCH;
            u64 processed = (len / 16) * 16;
            for (u64 at = buf; at < buf + processed; at += 16) {
                MemInfo mi;
                u64 attrs = 0;
                if (as.query(*gp<u64>(at), mi) && mi.State == MEM_COMMIT)
                    attrs = 1 | (static_cast<u64>(mi.Protect & 0x7FF) << 4) | (mi.Type != MEM_PRIVATE ? (1ull << 15) : 0);
                *gp<u64>(at + 8) = attrs;
            }
            if (ret) *ret = processed;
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
    PN_INFO("[vm] NtQueryVirtualMemory class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtFlushInstructionCache) {
    // Another process's addresses mean nothing here: Chromium patches its children before they run.
    u64 a = c.arg(1), n = c.arg(2);
    if (is_self(c.arg(0)) && a && n && AddressSpace::get().readable(a, n)) __builtin___clear_cache(gp<char>(a), gp<char>(a + n));
    return st::SUCCESS;
}

NTSYS(NtFlushProcessWriteBuffers) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return st::SUCCESS;
}

// (process, class, how many, {address, bytes}[], information*, its size). Most are hints, as what to fetch before it is used. But 3,
// VmPageDirtyStateInformation, is a request: Windows' translator asks to be told of writes to code that it has translated (0), or
// no longer (1).
NTSYS(NtSetInformationVirtualMemory) {
    if (c.arg32(1) == 3) {
        if (!(g_ec || g_wow) || !is_self(c.arg(0))) return st::NOT_SUPPORTED;
        if (c.arg32(5) < 4 || *gp<u32>(c.arg(4)) > 1) return st::INVALID_PARAMETER;
        for (u64 i = 0; i < c.arg(2); ++i) {
            const u64* range = gp<u64>(c.arg(3) + 16 * i);
            PN_TRACE("    %s: %llx, %llx bytes", *gp<u32>(c.arg(4)) ? "dirty" : "clean", (unsigned long long)range[0], (unsigned long long)range[1]);
            AddressSpace::get().mark(range[0], range[1], !*gp<u32>(c.arg(4)));
        }
    }
    return st::SUCCESS;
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
    if (auto rp = remote_process(c.arg(0))) return remote_copy(*rp, c.arg(1), c.arg(2), c.arg(3), c.arg(4), false);
    if (!is_self(c.arg(0))) return st::NOT_SUPPORTED;
    u64 n = c.arg(3);
    if (!AddressSpace::get().readable(c.arg(1), n)) return st::PARTIAL_COPY;
    std::memcpy(gp<void>(c.arg(2)), gp<void>(c.arg(1)), n);
    if (c.arg(4)) *gp<u64>(c.arg(4)) = n;
    return st::SUCCESS;
}

NTSYS(NtWriteVirtualMemory) {
    if (auto rp = remote_process(c.arg(0))) {
        // Who starts a program tells it here (PEB.pShimData) how to be compatible with an older Windows. It finds nothing
        // out about the program without a service that does not run, and the program would be told that this is Windows 8.
        if (c.arg(1) == rp->peb + 0x2D8 && c.arg(3) == 8) return c.arg(4) ? *gp<u64>(c.arg(4)) = 8 : 0, st::SUCCESS;
        return remote_copy(*rp, c.arg(1), c.arg(2), c.arg(3), c.arg(4), true);
    }
    if (!is_self(c.arg(0))) return st::NOT_SUPPORTED;
    u64 n = c.arg(3);
    if (!AddressSpace::get().writable(c.arg(1), n)) return st::PARTIAL_COPY;
    std::memcpy(gp<void>(c.arg(1)), gp<void>(c.arg(2)), n);
    if (c.arg(4)) *gp<u64>(c.arg(4)) = n;
    return st::SUCCESS;
}

}  // namespace pn
