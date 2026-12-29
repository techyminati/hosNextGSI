#include "vm.hpp"
#include "wow/wow.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>

#include "file.hpp"
#include "image.hpp"
#include "log.hpp"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace pn {

AddressSpace& AddressSpace::get() {
    static AddressSpace as;
    return as;
}

bool valid_protection(u32 prot) {
    u32 base = prot & 0xFF;
    // Exactly one base protection bit.
    return base && !(base & (base - 1)) && !(prot & ~0x7FFu);
}

int host_prot(u32 p) {
    if (p & PAGE_GUARD) return PROT_NONE;
    switch (p & 0xFF) {
        case PAGE_NOACCESS: return PROT_NONE;
        case PAGE_READONLY: return PROT_READ;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY: return PROT_READ | PROT_WRITE;
        case PAGE_EXECUTE: return PROT_EXEC | PROT_READ;
        case PAGE_EXECUTE_READ: return PROT_EXEC | PROT_READ;
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY: return PROT_EXEC | PROT_READ | PROT_WRITE;
    }
    return PROT_NONE;
}

void AddressSpace::init() {
    // Phones often give user space 39 bits (512 GB); desktops and boards give 47 or 48.
    for (int bits = 47; bits >= 36; --bits) {
        u64 probe = (1ull << bits) - 2 * kPage;
        void* p = mmap(reinterpret_cast<void*>(probe), kPage, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p != MAP_FAILED) {
            munmap(p, kPage);
            limit_ = 1ull << bits;
            break;
        }
        if (errno == EEXIST) {  // occupied but valid
            limit_ = 1ull << bits;
            break;
        }
    }
    reload_host_ranges();
    PN_INFO("[vm] user address space limit 0x%llx", static_cast<unsigned long long>(limit_));
}

void AddressSpace::reload_host_ranges() {
    host_.clear();
    FILE* f = std::fopen("/proc/self/maps", "re");
    if (!f) return;
    char line[512];
    while (std::fgets(line, sizeof(line), f)) {
        unsigned long long a, b;
        if (std::sscanf(line, "%llx-%llx", &a, &b) == 2) host_.emplace_back(a, b);
    }
    std::fclose(f);
}

bool AddressSpace::host_overlaps(u64 base, u64 size) const {
    for (auto& [a, b] : host_) {
        if (a < base + size && base < b) return true;
    }
    return false;
}

bool AddressSpace::range_free(u64 base, u64 size) const {
    auto it = regions_.upper_bound(base);
    if (it != regions_.begin()) {
        auto prev = std::prev(it);
        if (prev->second.end > base) return false;
    }
    return it == regions_.end() || it->first >= base + size;
}

u64 AddressSpace::find_free(u64 size, u64 lowest, u64 limit, u64 align, bool top_down) {
    if (align < kAllocationGranularity) align = kAllocationGranularity;
    lowest = std::max(align_up(lowest, align), kAllocationGranularity);
    // Returns the end of whatever occupies [cand, cand+size), or 0 if it is free.
    auto conflict = [&](u64 cand, u64& lo) -> bool {
        auto it = regions_.upper_bound(cand);
        if (it != regions_.begin()) {
            auto prev = std::prev(it);
            if (prev->second.end > cand) {
                lo = prev->second.alloc_base;
                return true;
            }
        }
        if (it != regions_.end() && it->first < cand + size) {
            lo = it->first;
            return true;
        }
        for (auto& [a, b] : host_) {
            if (a < cand + size && cand < b) {
                lo = a;
                return true;
            }
        }
        return false;
    };
    if (!top_down) {
        u64 cand = lowest;
        for (int attempts = 0; attempts < 100000; ++attempts) {
            cand = align_up(cand, align);
            if (cand + size > limit || cand + size < cand) return 0;
            u64 lo;
            if (!conflict(cand, lo)) return cand;
            // Skip past the occupant.
            u64 next = cand;
            auto it = regions_.upper_bound(cand + size - 1);
            if (it != regions_.begin() && std::prev(it)->second.end > cand) next = std::prev(it)->second.end;
            for (auto& [a, b] : host_)
                if (a < cand + size && cand < b) next = std::max(next, b);
            cand = next > cand ? next : cand + align;
        }
        return 0;
    }
    if (limit < size) return 0;
    u64 cand = align_down(limit - size, align);
    for (int attempts = 0; attempts < 100000; ++attempts) {
        if (cand < lowest) return 0;
        u64 lo;
        if (!conflict(cand, lo)) return cand;
        if (lo < size) return 0;
        u64 next = align_down(lo - size, align);
        cand = next < cand ? next : cand - align;
    }
    return 0;
}

void AddressSpace::split_at(u64 addr) {
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return;
    --it;
    if (it->first == addr || it->second.end <= addr) return;
    Region tail = it->second;
    it->second.end = addr;
    regions_.emplace(addr, tail);
}

void AddressSpace::apply(u64 start, u64 end, u32 state, u32 prot) {
    split_at(start);
    split_at(end);
    for (auto it = regions_.lower_bound(start); it != regions_.end() && it->first < end; ++it) {
        it->second.state = state;
        it->second.prot = prot;
    }
}

static u64 zero_bits_limit(u64 zero_bits, u64 limit) {
    if (!zero_bits) return limit;
    if (zero_bits < 32) return std::min<u64>(limit, (~0ull >> (zero_bits + 32)) + 1);
    // A mask of the bits that may be set.
    u64 l = 1;
    while (l <= zero_bits && l) l <<= 1;
    return std::min<u64>(limit, l);
}

static void* host_reserve(u64 base, u64 size) {
    return mmap(reinterpret_cast<void*>(base), size, PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
}

// The placeholder that is exactly there.
AddressSpace::Alloc* AddressSpace::placeholder_at(u64 base, u64 size) {
    auto a = allocs_.find(base);
    return a != allocs_.end() && a->second.placeholder && a->second.size == size ? &a->second : nullptr;
}

// Whatever is there becomes one, without the address space ever being free.
void AddressSpace::to_placeholder(u64 start, u64 size) {
    mmap(reinterpret_cast<void*>(start), size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
    if (wow::active()) wow::code_changed(start, size);
    regions_.erase(regions_.lower_bound(start), regions_.lower_bound(start + size));
    regions_[start] = Region{start + size, start, PAGE_NOACCESS, MEM_RESERVE, 0, MEM_PRIVATE};
    allocs_[start] = Alloc{size, MEM_PRIVATE, nullptr, 0, true};
}

// [start, start + size) of an allocation becomes a placeholder; what is before and after it stays what it was.
NTSTATUS AddressSpace::cut_placeholder(u64 start, u64 size) {
    auto it = allocs_.upper_bound(start);
    if (it == allocs_.begin()) return st::MEMORY_NOT_ALLOCATED;
    --it;
    u64 ab = it->first, end = ab + it->second.size;
    if (start >= end) return st::MEMORY_NOT_ALLOCATED;
    if (!size && start == ab) size = end - ab;
    if (it->second.type != MEM_PRIVATE || !size || ((start | size) & (kPage - 1)) || start + size > end)
        return st::UNABLE_TO_FREE_VM;
    if (it->second.placeholder && start == ab && size == end - ab) return st::CONFLICTING_ADDRESSES;  // nothing to do
    split_at(start);
    split_at(start + size);
    if (start + size < end) {
        Alloc rest = it->second;
        rest.size = end - start - size;
        allocs_[start + size] = rest;
        for (auto r = regions_.lower_bound(start + size); r != regions_.end() && r->first < end; ++r)
            r->second.alloc_base = start + size;
    }
    if (start > ab) it->second.size = start - ab;
    to_placeholder(start, size);
    return st::SUCCESS;
}

NTSTATUS AddressSpace::join_placeholders(u64 start, u64 size) {
    u64 end = start + size;
    int n = 0;
    for (u64 at = start; at < end; ++n) {
        auto a = allocs_.find(at);
        if (a == allocs_.end() || !a->second.placeholder || at + a->second.size > end) return st::CONFLICTING_ADDRESSES;
        at += a->second.size;
    }
    if (n < 2) return st::CONFLICTING_ADDRESSES;
    allocs_.erase(allocs_.lower_bound(start), allocs_.lower_bound(end));
    to_placeholder(start, size);
    return st::SUCCESS;
}

NTSTATUS AddressSpace::allocate(u64& base, u64& size, u32 type, u32 prot, const VmPlacement& where) {
    if (!size) return invalid_param(4);
    if (!(type & (MEM_COMMIT | MEM_RESERVE | MEM_RESET))) return invalid_param(5);
    if (prot & 0xF0) prot &= ~0x40000000u;  // PAGE_TARGETS_INVALID, _NO_UPDATE: for a list of valid jump targets, which is not kept here
    if (!valid_protection(prot)) return st::INVALID_PAGE_PROTECTION;
    if (type & MEM_RESET) return st::SUCCESS;  // Contents may be discarded; keeping them is valid.
    std::lock_guard lk(mu_);
    // Committing with no address picks one, as if MEM_RESERVE were given too.
    if ((type & MEM_COMMIT) && !base) type |= MEM_RESERVE;

    if (type & MEM_REPLACE_PLACEHOLDER) {
        Alloc* there = placeholder_at(base, align_up(size, kPage));
        if (!(type & MEM_RESERVE) || !there) return st::CONFLICTING_ADDRESSES;
        size = there->size;
        if (type & MEM_COMMIT && mprotect(reinterpret_cast<void*>(base), size, host_prot(prot)) != 0) return st::NO_MEMORY;
        there->placeholder = false;
        bool commit = type & MEM_COMMIT;
        regions_[base] = Region{base + size, base, prot, commit ? MEM_COMMIT : MEM_RESERVE, commit ? prot : 0, MEM_PRIVATE};
        return st::SUCCESS;
    }
    if (type & MEM_RESERVE_PLACEHOLDER && (type & MEM_COMMIT || !(type & MEM_RESERVE) || prot != PAGE_NOACCESS))
        return invalid_param(5);

    if (type & MEM_RESERVE) {
        u64 start, len;
        if (base) {
            start = align_down(base, kAllocationGranularity);
            len = align_up(base + size, kPage) - start;
            if (start + len > limit_) return st::INVALID_PARAMETER;
            if (!range_free(start, len)) return st::CONFLICTING_ADDRESSES;
            if (host_reserve(start, len) == MAP_FAILED) return st::CONFLICTING_ADDRESSES;
        } else {
            len = align_up(size, kPage);
            u64 lim = zero_bits_limit(where.zero_bits, limit_ - kAllocationGranularity);
            if (where.highest) lim = std::min(lim, where.highest + 1);
            for (int tries = 0;; ++tries) {
                start = find_free(len, where.lowest, lim, where.alignment, type & MEM_TOP_DOWN);
                if (!start) return st::NO_MEMORY;
                if (host_reserve(start, len) != MAP_FAILED) break;
                if (tries > 4) return st::NO_MEMORY;
                reload_host_ranges();
            }
        }
        regions_[start] = Region{start + len, start, prot, MEM_RESERVE, 0, MEM_PRIVATE};
        allocs_[start] = Alloc{len, MEM_PRIVATE, nullptr, 0, (type & MEM_RESERVE_PLACEHOLDER) != 0};
        if (type & MEM_COMMIT) {
            if (mprotect(reinterpret_cast<void*>(start), len, host_prot(prot)) != 0) return st::NO_MEMORY;
            regions_[start].state = MEM_COMMIT;
            regions_[start].prot = prot;
        }
        base = start;
        size = len;
        return st::SUCCESS;
    }

    // Commit inside an existing reservation.
    if (!base) return invalid_param(2);
    u64 start = align_down(base, kPage);
    u64 end = align_up(base + size, kPage);
    auto it = regions_.upper_bound(start);
    if (it == regions_.begin()) return st::CONFLICTING_ADDRESSES;
    --it;
    if (it->second.end <= start) return st::CONFLICTING_ADDRESSES;
    u64 ab = it->second.alloc_base;
    for (auto j = it; j != regions_.end() && j->first < end; ++j) {
        if (j->second.alloc_base != ab) return st::CONFLICTING_ADDRESSES;
        if (std::next(j) == regions_.end() || std::next(j)->first < end) {
            if (j->second.end < end && (std::next(j) == regions_.end() || std::next(j)->first != j->second.end))
                return st::CONFLICTING_ADDRESSES;
        }
    }
    if (allocs_.at(ab).placeholder) return st::CONFLICTING_ADDRESSES;
    if (auto& view = allocs_.at(ab); view.section && !view.section->host_path.empty() && !view.section->image) {
        struct stat sb;
        u64 file_end = view.offset + (end - ab);
        if (fstat(view.section->fd, &sb) == 0 && file_end > static_cast<u64>(sb.st_size)) {
            if (NTSTATUS full = set_file_size(view.section->fd, file_end); !nt_success(full)) return full;
            view.section->size = std::max(view.section->size, file_end);
        }
    }
    const bool view = allocs_.at(ab).type == MEM_MAPPED && allocs_.at(ab).section;
    if (view ? !protect_view(start, end, prot, false) : mprotect(reinterpret_cast<void*>(start), end - start, host_prot(prot)) != 0)
        return st::NO_MEMORY;
    apply(start, end, MEM_COMMIT, prot);
    base = start;
    size = end - start;
    return st::SUCCESS;
}

NTSTATUS AddressSpace::free(u64& base, u64& size, u32 type) {
    std::lock_guard lk(mu_);
    if (type == (MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) return cut_placeholder(base, size);
    if (type == (MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS)) return join_placeholders(base, size);
    auto it = regions_.upper_bound(base);
    if (it == regions_.begin()) return st::MEMORY_NOT_ALLOCATED;
    --it;
    if (it->second.end <= base) return st::MEMORY_NOT_ALLOCATED;
    u64 ab = it->second.alloc_base;
    auto& alloc = allocs_.at(ab);

    if (type & MEM_RELEASE) {
        if (alloc.type != MEM_PRIVATE) return st::UNABLE_TO_FREE_VM;
        if (base != ab || (size && size != alloc.size)) {
            // Windows only releases whole allocations.
            return size ? st::UNABLE_TO_FREE_VM : st::FREE_VM_NOT_AT_BASE;
        }
        munmap(reinterpret_cast<void*>(ab), alloc.size);
        if (wow::active()) wow::code_changed(ab, alloc.size);
        size = alloc.size;
        regions_.erase(regions_.lower_bound(ab), regions_.lower_bound(ab + alloc.size));
        allocs_.erase(ab);
        return st::SUCCESS;
    }
    if (type & MEM_DECOMMIT) {
        u64 start = align_down(base, kPage);
        u64 end = size ? align_up(base + size, kPage) : ab + alloc.size;
        if (end > ab + alloc.size) return st::UNABLE_TO_FREE_VM;
        void* p = reinterpret_cast<void*>(start);
        madvise(p, end - start, MADV_DONTNEED);
        mprotect(p, end - start, PROT_NONE);
        if (wow::active()) wow::code_changed(start, end - start);
        apply(start, end, MEM_RESERVE, 0);
        base = start;
        size = end - start;
        return st::SUCCESS;
    }
    return invalid_param(4);
}

// Android does not let an app run pages of a file that were changed. They become memory of no file then, in one
// step: other threads may be running there.
static bool detach_from_file(u64 start, u64 end, int prot) {
    const u64 size = end - start;
    // With a page before and after, or it may become one with a thread's stack, which must not be run either.
    void* room = mmap(nullptr, size + 2 * kPage, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (room == MAP_FAILED) return false;
    void* p = static_cast<u8*>(room) + kPage;
    iovec to{p, size}, from{reinterpret_cast<void*>(start), size};
    const bool done = mprotect(p, size, PROT_READ | PROT_WRITE) == 0 &&
                      process_vm_readv(getpid(), &to, 1, &from, 1, 0) == static_cast<ssize_t>(size) &&
                      mprotect(p, size, prot) == 0 &&
                      mremap(p, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, reinterpret_cast<void*>(start)) != MAP_FAILED;
    if (done) {
        munmap(room, kPage);
        munmap(static_cast<u8*>(p) + size, kPage);
    } else {
        logf("[vm] changed code at %llx (%llx bytes) cannot run: %s", (unsigned long long)start, (unsigned long long)size,
             strerror(errno));
        munmap(room, size + 2 * kPage);
    }
    return done;
}

constexpr u32 kCopyOnWrite = PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY, kWritable = PAGE_READWRITE | PAGE_EXECUTE_READWRITE;

// For each page of a privately mapped file: whether it was written, and so is the process's own now. Nothing when
// that is not known.
static std::vector<bool> written_pages(u64 start, u64 end) {
    const size_t n = (end - start) / kPage;
    std::vector<u64> map(n);
    int fd = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    const bool ok = fd >= 0 && pread(fd, map.data(), n * 8, static_cast<off_t>(start / kPage * 8)) == static_cast<ssize_t>(n * 8);
    if (fd >= 0) close(fd);
    if (!ok) {
        static std::atomic<bool> said;
        if (!said.exchange(true)) logf("[vm] pagemap: %s; which copy-on-write pages were written is not known", strerror(errno));
        return {};
    }
    std::vector<bool> out(n);
    constexpr u64 kThere = 3ull << 62, kOfFile = 1ull << 61;
    for (size_t i = 0; i < n; ++i) out[i] = map[i] & kThere && !(map[i] & kOfFile);
    return out;
}

// Windows says of a copy-on-write page that was written that it can be read and written.
static u32 written_prot(u32 prot) { return (prot & kCopyOnWrite) >> 1 | (prot & ~0xFFu); }

// Pages of a view of a data file, or of memory that is shared like one. ESENT.dll maps its databases read-only and
// makes single pages copy-on-write for its changes: until it writes them itself, with a checksum, they must not get
// to the file, or a process that is killed leaves a damaged database.
bool AddressSpace::protect_view(u64 start, u64 end, u32 prot, bool revert) {
    split_at(start);
    split_at(end);
    const int host = host_prot(prot);
    for (auto it = regions_.lower_bound(start); it != regions_.end() && it->first < end; ++it) {
        Region& r = it->second;
        const u64 from = it->first, ab = r.alloc_base;
        const Alloc& a = allocs_.at(ab);
        auto map_again = [&](u64 b, u64 e, bool own) {
            return mmap(reinterpret_cast<void*>(b), e - b, host, (own ? MAP_PRIVATE : MAP_SHARED) | MAP_FIXED, a.section->fd,
                        static_cast<off_t>(a.offset + (b - ab))) != MAP_FAILED;
        };
        if (revert || (prot & kCopyOnWrite && !r.own)) {
            const bool own = (prot | r.alloc_prot) & kCopyOnWrite;
            if (!map_again(from, r.end, own)) return false;
            r.own = own;
            continue;
        }
        if (mprotect(reinterpret_cast<void*>(from), r.end - from, host) != 0) return false;
        if (!(r.own && prot & kWritable && r.alloc_prot & kWritable)) continue;
        // No longer copy-on-write, in a view for writing: only what was written stays the process's own; all of it, if
        // that is not known. What another thread writes to a page between the look at it and its new mapping is lost:
        // no program we know does that, and ESENT.dll never comes here (it has no views for writing).
        const std::vector<bool> written = written_pages(from, r.end);
        const u64 stop = r.end;
        for (size_t i = 0, j; i < written.size(); i = j) {
            for (j = i; j < written.size() && written[j] == written[i];) ++j;
            if (written[i]) continue;
            const u64 b = from + i * kPage, e = from + j * kPage;
            if (!map_again(b, e, false)) return false;
            split_at(b);
            split_at(e);
            regions_.at(b).own = false;
        }
        it = std::prev(regions_.lower_bound(stop));
    }
    return true;
}

NTSTATUS AddressSpace::protect(u64& base, u64& size, u32 prot, u32& old_prot) {
    const bool revert = prot & PAGE_REVERT_TO_FILE_MAP;
    prot &= ~PAGE_REVERT_TO_FILE_MAP;
    if (prot & 0xF0) prot &= ~0x40000000u;  // PAGE_TARGETS_INVALID, _NO_UPDATE: for a list of valid jump targets, which is not kept here
    if (!valid_protection(prot)) return st::INVALID_PAGE_PROTECTION;
    std::lock_guard lk(mu_);
    u64 start = align_down(base, kPage);
    u64 end = align_up(base + size, kPage);
    auto it = regions_.upper_bound(start);
    if (it == regions_.begin()) return st::CONFLICTING_ADDRESSES;
    --it;
    if (it->second.end <= start) return st::CONFLICTING_ADDRESSES;
    u64 ab = it->second.alloc_base;
    old_prot = it->second.prot;
    for (auto j = it; j != regions_.end() && j->first < end; ++j) {
        if (j->second.alloc_base != ab || j->second.state != MEM_COMMIT) return st::NOT_COMMITTED;
    }
    const Alloc& alloc = allocs_.at(ab);
    if (alloc.type == MEM_MAPPED && alloc.section) {
        if (old_prot & kCopyOnWrite) {
            const std::vector<bool> written = written_pages(start, start + kPage);
            if (!written.empty() && written[0]) old_prot = written_prot(old_prot);
        }
        if (!protect_view(start, end, prot, revert)) return st::INVALID_PAGE_PROTECTION;
        apply(start, end, MEM_COMMIT, prot);
        base = start;
        size = end - start;
        return st::SUCCESS;
    }
    if (revert) return st::INVALID_PAGE_PROTECTION;
    const int host = host_prot(prot);
    // Memory of the kernel's that a program may only read, the camera's pictures: its descriptor would let it be written.
    if (alloc.type == MEM_MAPPED && it->second.alloc_prot == PAGE_READONLY && host & PROT_WRITE) return st::INVALID_PAGE_PROTECTION;
    if (mprotect(reinterpret_cast<void*>(start), end - start, host) != 0 &&
        !(errno == EACCES && host & PROT_EXEC && allocs_.at(ab).type == MEM_IMAGE && detach_from_file(start, end, host)))
        return st::INVALID_PAGE_PROTECTION;
    apply(start, end, MEM_COMMIT, prot);
    if (wow::active()) wow::code_changed(start, end - start);
    base = start;
    size = end - start;
    return st::SUCCESS;
}

bool AddressSpace::query(u64 addr, MemInfo& out) {
    std::lock_guard lk(mu_);
    std::memset(&out, 0, sizeof(out));
    u64 page = align_down(addr, kPage);
    out.BaseAddress = page;
    auto it = regions_.upper_bound(page);
    if (it != regions_.begin() && std::prev(it)->second.end > page) {
        --it;
        const Region& r = it->second;
        out.AllocationBase = r.alloc_base;
        out.AllocationProtect = r.alloc_prot;
        out.State = r.state;
        out.Protect = r.state == MEM_COMMIT ? r.prot : 0;
        out.Type = r.type;
        u64 end = r.end;
        for (auto j = std::next(it); j != regions_.end() && j->first == end; ++j) {
            if (j->second.alloc_base != r.alloc_base || j->second.state != r.state ||
                (r.state == MEM_COMMIT && j->second.prot != r.prot))
                break;
            end = j->second.end;
        }
        if (r.type == MEM_MAPPED && out.Protect & kCopyOnWrite) {
            const std::vector<bool> written = written_pages(page, end);
            size_t n = 1;
            while (n < written.size() && written[n] == written[0]) ++n;
            if (!written.empty()) {
                if (written[0]) out.Protect = written_prot(out.Protect);
                end = page + n * kPage;
            }
        }
        out.RegionSize = end - page;
        return true;
    }
    if (page > kHighestUserAddress) return false;
    u64 last = limit_ - kAllocationGranularity;
    if (page >= last) {  // not free, or programs would try to have it
        out.AllocationBase = last;
        out.AllocationProtect = PAGE_NOACCESS;
        out.State = MEM_RESERVE;
        out.Type = MEM_PRIVATE;
        out.RegionSize = kHighestUserAddress + 1 - page;
        return true;
    }
    u64 next = it == regions_.end() ? last : it->first;
    out.State = MEM_FREE;
    out.Protect = PAGE_NOACCESS;
    out.RegionSize = next > page ? next - page : kPage;
    return true;
}

NTSTATUS AddressSpace::map_view(u64& base, u64 size, u32 type, u32 prot, int fd, u64 offset, bool shared,
                                std::shared_ptr<Section> section, u64 zero_bits, u64 committed) {
    std::lock_guard lk(mu_);
    u64 len = align_up(size, kPage);
    int flags = (shared ? MAP_SHARED : MAP_PRIVATE) | MAP_FIXED_NOREPLACE | (fd < 0 ? MAP_ANONYMOUS : 0);
    u64 start = base;
    if (type & MEM_REPLACE_PLACEHOLDER) {
        type &= ~MEM_REPLACE_PLACEHOLDER;
        if (!placeholder_at(start, len)) return st::CONFLICTING_ADDRESSES;
        flags = (flags & ~MAP_FIXED_NOREPLACE) | MAP_FIXED;
        if (mmap(reinterpret_cast<void*>(start), len, host_prot(prot), flags, fd, offset) == MAP_FAILED)
            return to_placeholder(start, len), st::NO_MEMORY;
    } else if (start) {
        if (start & (kAllocationGranularity - 1)) return st::MAPPED_ALIGNMENT;
        if (!range_free(start, len)) return st::CONFLICTING_ADDRESSES;
        if (mmap(reinterpret_cast<void*>(start), len, host_prot(prot), flags, fd, offset) == MAP_FAILED)
            return st::CONFLICTING_ADDRESSES;
    } else {
        u64 lim = zero_bits_limit(zero_bits, limit_ - kAllocationGranularity);
        for (int tries = 0;; ++tries) {
            start = find_free(len, 0, lim, 0, false);
            if (!start) return st::NO_MEMORY;
            if (mmap(reinterpret_cast<void*>(start), len, host_prot(prot), flags, fd, offset) != MAP_FAILED) break;
            if (errno == EACCES) return st::ACCESS_DENIED;  // to write into a file that is only open to read
            if (tries > 4) return st::NO_MEMORY;
            reload_host_ranges();
        }
    }
    regions_[start] = Region{start + len, start, prot, MEM_COMMIT, prot, type, !shared};
    allocs_[start] = Alloc{len, type, std::move(section), offset};
    if (committed && committed < len) {
        mprotect(reinterpret_cast<void*>(start + committed), len - committed, PROT_NONE);
        apply(start + committed, start + len, MEM_RESERVE, 0);
    }
    base = start;
    return st::SUCCESS;
}

NTSTATUS AddressSpace::unmap_view(u64 base, bool leave_placeholder) {
    std::lock_guard lk(mu_);
    auto it = regions_.upper_bound(base);
    if (it == regions_.begin()) return st::NOT_MAPPED_VIEW;
    --it;
    if (it->second.end <= base) return st::NOT_MAPPED_VIEW;
    u64 ab = it->second.alloc_base;
    auto a = allocs_.find(ab);
    if (a == allocs_.end() || a->second.type == MEM_PRIVATE) return st::NOT_MAPPED_VIEW;
    if (leave_placeholder) return to_placeholder(ab, a->second.size), st::SUCCESS;
    munmap(reinterpret_cast<void*>(ab), a->second.size);
    if (wow::active()) wow::code_changed(ab, a->second.size);
    regions_.erase(regions_.lower_bound(ab), regions_.lower_bound(ab + a->second.size));
    allocs_.erase(a);
    return st::SUCCESS;
}

std::shared_ptr<Section> AddressSpace::section_at(u64 addr) {
    std::lock_guard lk(mu_);
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return nullptr;
    --it;
    if (it->second.end <= addr) return nullptr;
    auto a = allocs_.find(it->second.alloc_base);
    return a == allocs_.end() ? nullptr : a->second.section;
}

std::vector<std::shared_ptr<Section>> AddressSpace::sections() {
    std::lock_guard lk(mu_);
    std::vector<std::shared_ptr<Section>> out;
    for (auto& [base, a] : allocs_)
        if (a.section) out.push_back(a.section);
    return out;
}

static bool access_ok(u32 prot, bool write) {
    if (prot & PAGE_GUARD) return false;
    switch (prot & 0xFF) {
        case PAGE_READONLY:
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ: return !write;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY: return true;
    }
    return false;
}


bool AddressSpace::readable(u64 addr, u64 len) {
    std::lock_guard lk(mu_);
    u64 end = addr + (len ? len : 1);
    if (end < addr) return false;
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return false;
    --it;
    for (u64 cur = addr; cur < end;) {
        if (it == regions_.end() || it->first > cur || it->second.end <= cur) return false;
        if (it->second.state != MEM_COMMIT || !access_ok(it->second.prot, false)) return false;
        cur = it->second.end;
        ++it;
    }
    return true;
}

bool AddressSpace::writable(u64 addr, u64 len) {
    std::lock_guard lk(mu_);
    u64 end = addr + (len ? len : 1);
    if (end < addr) return false;
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return false;
    --it;
    for (u64 cur = addr; cur < end;) {
        if (it == regions_.end() || it->first > cur || it->second.end <= cur) return false;
        if (it->second.state != MEM_COMMIT || !access_ok(it->second.prot, true)) return false;
        cur = it->second.end;
        ++it;
    }
    return true;
}

bool AddressSpace::clear_guard(u64 addr) {
    std::lock_guard lk(mu_);
    u64 page = align_down(addr, kPage);
    auto it = regions_.upper_bound(page);
    if (it == regions_.begin()) return false;
    --it;
    if (it->second.end <= page || it->second.state != MEM_COMMIT || !(it->second.prot & PAGE_GUARD)) return false;
    u32 prot = it->second.prot & ~PAGE_GUARD;
    mprotect(reinterpret_cast<void*>(page), kPage, host_prot(prot));
    apply(page, page + kPage, MEM_COMMIT, prot);
    return true;
}

}  // namespace pn
