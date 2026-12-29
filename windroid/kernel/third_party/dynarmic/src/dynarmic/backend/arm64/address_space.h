/* This file is part of the dynarmic project.
 * Copyright (c) 2022 MerryMage
 * SPDX-License-Identifier: 0BSD
 */

#pragma once

#include <optional>
#include <vector>

#include <mcl/stdint.hpp>
#include <oaknut/code_block.hpp>
#include <oaknut/oaknut.hpp>

#include "dynarmic/backend/arm64/emit_arm64.h"
#include "dynarmic/backend/arm64/fastmem.h"
#include "dynarmic/interface/halt_reason.h"
#include "dynarmic/ir/basic_block.h"
#include "dynarmic/ir/location_descriptor.h"

namespace Dynarmic::Backend::Arm64 {

class AddressSpace {
public:
    explicit AddressSpace(size_t code_cache_size);
    virtual ~AddressSpace();

    virtual IR::Block GenerateIR(IR::LocationDescriptor) const = 0;

    CodePtr Get(IR::LocationDescriptor descriptor);

    // Returns "most likely" LocationDescriptor assocated with the emitted code at that location
    std::optional<IR::LocationDescriptor> ReverseGetLocation(CodePtr host_pc);

    // Returns "most likely" entry_point associated with the emitted code at that location
    CodePtr ReverseGetEntryPoint(CodePtr host_pc);

    CodePtr GetOrEmit(IR::LocationDescriptor descriptor);

    virtual void ClearCache();

    void DumpDisassembly() const;

    // PocketNT: for Jit::Done.
    u64 emitted_blocks = 0, emit_nanoseconds = 0, cleared = 0;
    size_t GetUsedSize() const { return static_cast<size_t>(code.offset()); }

protected:
    virtual EmitConfig GetEmitConfig() = 0;
    virtual void RegisterNewBasicBlock(const IR::Block& block, const EmittedBlockInfo& block_info) = 0;

    void ProtectCodeMemory() {
#if defined(DYNARMIC_ENABLE_NO_EXECUTE_SUPPORT) || defined(__APPLE__) || defined(__OpenBSD__)
        mem.protect();
#endif
    }

    void UnprotectCodeMemory() {
#if defined(DYNARMIC_ENABLE_NO_EXECUTE_SUPPORT) || defined(__APPLE__) || defined(__OpenBSD__)
        mem.unprotect();
#endif
    }

    size_t GetRemainingSize();
    EmittedBlockInfo Emit(IR::Block ir_block);
    void Link(EmittedBlockInfo& block);
    void LinkBlockLink(u32 link, CodePtr target_ptr);
    void Relink(u32 target, CodePtr target_ptr);
    void Invalidate(const std::vector<u32>& gone);  // these targets

    FakeCall FastmemCallback(u64 host_pc);
    // PocketNT: translated code is left at this instruction. Called in a signal handler.
    virtual void LeaveAt(IR::LocationDescriptor) { ASSERT_FALSE("not for this processor"); }

    const size_t code_cache_size;
    oaknut::CodeBlock mem;
    oaknut::CodeGenerator code;

    // PocketNT: what is kept of each block, in flat arrays, with offsets into the cache and numbers of each other's entries:
    // some 80 bytes, against 190 of code. (Before, several hash tables and trees for every block: 2 KB.) Code is made at
    // rising addresses, so they are sorted.
    static constexpr u32 kNone = ~u32{0};
    struct Target {
        IR::LocationDescriptor location;
        u32 entry = kNone;  // the current block; there can be older ones, invalidated
        u32 links = kNone;  // the last of the places that go there
    };
    // Every location that has a block or is gone to. They get numbers as they come, and none goes before all go.
    class Targets {
    public:
        Targets() { clear(); }
        u32 Find(IR::LocationDescriptor location) const {
            return slots[SlotOf(location)];
        }
        u32 FindOrAdd(IR::LocationDescriptor location);
        Target& operator[](u32 number) { return all[number]; }
        const Target& operator[](u32 number) const { return all[number]; }
        void clear();

    private:
        size_t SlotOf(IR::LocationDescriptor location) const {  // where it is, or belongs
            size_t slot = (location.Value() * 0x9E37'79B9'7F4A'7C15) >> shift;
            while (slots[slot] != kNone && all[slots[slot]].location != location) {
                slot = (slot + 1) & (slots.size() - 1);
            }
            return slot;
        }
        std::vector<Target> all;
        std::vector<u32> slots;  // numbers by hash; at most three of four are taken
        unsigned shift;
    };
    struct Block {
        u32 entry;
        u32 target;
        u32 next = kNone;  // for the processor's own address space, to find the blocks of a range that has changed:
        u32 size = 0;      // a list of blocks, and the bytes of the program's code
    };
    struct BlockLink {
        u32 at : 31, type : 1;  // a BlockRelocationType
        u32 next;               // of the same target
    };
    struct Access {
        u32 at, handler;
        u32 instruction : 31, recompile : 1;
    };
    // One that leaves translated code if it faults: where the instruction is, counted from the start of its block, and
    // its IT state. Nothing else of its location can differ from the block's.
    struct LeavingAt {
        u32 at;
        u32 pc : 24, it : 8;
    };
    static constexpr u64 kPc = 0xFFFF'FFFF, kIt = 0xFFull << 40;  // in a location
    Targets targets;
    std::vector<Block> blocks;
    std::vector<BlockLink> links;
    std::vector<Access> accesses;
    std::vector<LeavingAt> leaving;

    u32 OffsetOf(CodePtr ptr) const { return static_cast<u32>(ptr - reinterpret_cast<CodePtr>(mem.ptr())); }
    CodePtr At(u32 offset) const { return reinterpret_cast<CodePtr>(mem.ptr()) + offset; }
    const Block* BlockAt(CodePtr host_pc) const;

    ExceptionHandler exception_handler;
    FastmemManager fastmem_manager;

    struct PreludeInfo {
        std::ptrdiff_t end_of_prelude;

        using RunCodeFuncType = HaltReason (*)(CodePtr entry_point, void* jit_state, volatile u32* halt_reason);
        RunCodeFuncType run_code;
        RunCodeFuncType step_code;
        void* return_to_dispatcher;
        void* return_from_run_code;

        void* read_memory_8;
        void* read_memory_16;
        void* read_memory_32;
        void* read_memory_64;
        void* read_memory_128;
        void* wrapped_read_memory_8;
        void* wrapped_read_memory_16;
        void* wrapped_read_memory_32;
        void* wrapped_read_memory_64;
        void* wrapped_read_memory_128;
        void* exclusive_read_memory_8;
        void* exclusive_read_memory_16;
        void* exclusive_read_memory_32;
        void* exclusive_read_memory_64;
        void* exclusive_read_memory_128;
        void* write_memory_8;
        void* write_memory_16;
        void* write_memory_32;
        void* write_memory_64;
        void* write_memory_128;
        void* wrapped_write_memory_8;
        void* wrapped_write_memory_16;
        void* wrapped_write_memory_32;
        void* wrapped_write_memory_64;
        void* wrapped_write_memory_128;
        void* exclusive_write_memory_8;
        void* exclusive_write_memory_16;
        void* exclusive_write_memory_32;
        void* exclusive_write_memory_64;
        void* exclusive_write_memory_128;

        void* call_svc;
        void* exception_raised;
        void* dc_raised;
        void* ic_raised;
        void* isb_raised;

        void* get_cntpct;
        void* add_ticks;
        void* get_ticks_remaining;
    } prelude_info;
};

}  // namespace Dynarmic::Backend::Arm64
