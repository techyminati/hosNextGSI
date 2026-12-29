// The Windows view of the process address space.
//
// Windows and the kernel share one Linux address space. Every range Windows code can see
// was reserved through this class, which keeps the Windows bookkeeping (allocation base,
// state, protection, type) and applies it to the host mapping.
#pragma once
#include <array>
#include <map>
#include <memory>
#include <atomic>
#include <mutex>
#include <set>
#include <vector>

#include "nt.hpp"

namespace pn {

struct MemInfo {  // MEMORY_BASIC_INFORMATION, 64-bit
    u64 BaseAddress;
    u64 AllocationBase;
    u32 AllocationProtect;
    u16 PartitionId;
    u16 pad0;
    u64 RegionSize;
    u32 State;
    u32 Protect;
    u32 Type;
    u32 pad1;
};
static_assert(sizeof(MemInfo) == 0x30);

struct Section;

struct VmPlacement {
    u64 zero_bits = 0;
    u64 lowest = 0;     // MEM_ADDRESS_REQUIREMENTS
    u64 highest = 0;    // inclusive; 0 = no limit
    u64 alignment = 0;  // 0 = allocation granularity
};

class AddressSpace {
public:
    static AddressSpace& get();

    void init();
    u64 limit() const { return limit_; }                  // first address user mode cannot use
    // What programs are told: Windows' own number. Phones often have 39 bits of address space, which some
    // programs take for a mistake; that nothing can be had above limit() looks like memory in use.
    static constexpr u64 kHighestUserAddress = 0x7FFFFFFEFFFF;
    u64 highest_user_address() const { return kHighestUserAddress; }

    // NtAllocateVirtualMemory semantics. base/size are in-out.
    using Placement = VmPlacement;
    NTSTATUS allocate(u64& base, u64& size, u32 type, u32 prot, const VmPlacement& where = VmPlacement());
    // NtFreeVirtualMemory semantics.
    NTSTATUS free(u64& base, u64& size, u32 type);
    NTSTATUS protect(u64& base, u64& size, u32 prot, u32& old_prot);
    bool query(u64 addr, MemInfo& out);

    // Maps a view and records it. fd < 0 means anonymous zero memory. Every page of the
    // view starts committed with `prot`, but for those from `committed` on (0: all are): committing
    // them later makes the section's file longer. `behind`: so much more of the file follows the view, as code that is ours
    // and that programs see as reserved memory. It goes with the view.
    NTSTATUS map_view(u64& base, u64 size, u32 type, u32 prot, int fd, u64 offset, bool shared,
                      std::shared_ptr<Section> section, u64 zero_bits = 0, u64 committed = 0, u64 behind = 0);
    NTSTATUS unmap_view(u64 base, bool leave_placeholder = false);
    std::shared_ptr<Section> section_at(u64 addr);
    std::vector<std::shared_ptr<Section>> sections();  // of all views

    // True when [addr, addr+len) is committed and accessible for the access.
    bool readable(u64 addr, u64 len) { return accessible(addr, len, false); }
    bool writable(u64 addr, u64 len) { return accessible(addr, len, true); }
    bool accessible(u64 addr, u64 len, bool write);

    // Windows' translator marks pages with code that it has translated as clean. Who then writes to one is stopped (trap.cpp), so
    // that the translator hears of it, and it marks the page as dirty again.
    void mark(u64 start, u64 size, bool clean);
    // Why a write there was stopped: the page is clean, or it was until a moment ago and another thread has opened it, and the write
    // only has to be done again.
    enum class Stopped { Other, Clean, Before };
    Stopped stopped(u64 addr);
    // The kernel is about to write there itself. The pages that were clean and no longer are.
    std::vector<u64> open_clean(u64 addr, u64 len);

    // Clears PAGE_GUARD from the page containing addr. Returns false when it had none.
    bool clear_guard(u64 addr);

private:
    struct Region {
        u64 end;
        u64 alloc_base;
        u32 alloc_prot;
        u32 state;  // MEM_RESERVE or MEM_COMMIT
        u32 prot;   // meaningful when committed
        u32 type;   // MEM_PRIVATE, MEM_MAPPED, MEM_IMAGE
        bool shared = false;  // a view: what is written to it goes to the section
        bool reset_hint = false;  // advised reclaimable via MEM_RESET
    };
    struct Alloc {
        u64 size;
        u32 type;
        std::shared_ptr<Section> section;
        u64 offset = 0;  // of the view in the section's file
        // Address space held for something to be put there. Programs cut placeholders up and join them again.
        bool placeholder = false;
        u64 behind = 0;  // what map_view was told
    };

    Alloc* placeholder_at(u64 base, u64 size);
    void to_placeholder(u64 start, u64 size);
    void drop_behind(u64 end, u64 size);
    NTSTATUS cut_placeholder(u64 start, u64 size);
    NTSTATUS join_placeholders(u64 start, u64 size);

    u64 find_free(u64 size, u64 lowest, u64 limit, u64 align, bool top_down);
    bool range_free(u64 base, u64 size) const;
    void freed(u64 start);  // after something in regions_ went
    void split_at(u64 addr);
    bool make_private(u64 start, u64 end);
    void apply(u64 start, u64 end, u32 state, u32 prot);
    u64 discard_range(u64 start, u64 end);
    bool undo_reset_range(u64 start, u64 end);
    void reload_host_ranges();
    void avoid(u64 base, u64 size);
    bool host_overlaps(u64 base, u64 size) const;

    std::recursive_mutex mu_;
    u64 limit_ = 1ull << 39;
    std::map<u64, Region> regions_;  // key: start
    std::map<u64, Alloc> allocs_;    // key: allocation base
    std::vector<std::pair<u64, u64>> host_;  // host mappings, refreshed on conflicts
    // Where to begin to look for so much room: there is none below. A program can have many thousands of regions.
    struct Known {
        u64 size = 0, from = 0;
    };
    std::array<Known, 16> known_;
    std::set<u64> clean_;  // addresses of pages
    std::atomic<size_t> cleans_{0};
    size_t next_known_ = 0;
};

// A fiber's stack is committed as it is used: there are guard pages below what is, and when the running thread comes to them, Windows
// moves them on without the program hearing of it. (The threads' own stacks are all there from the start.) trap.cpp
enum class StackGrowth { None, Done, Overflow };
StackGrowth grow_stack(u64 addr);

int host_prot(u32 win_prot);
bool valid_protection(u32 prot);

}  // namespace pn
