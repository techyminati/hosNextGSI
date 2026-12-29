/* This file is part of the dynarmic project.
 * Copyright (c) 2022 MerryMage
 * SPDX-License-Identifier: 0BSD
 */

#include <algorithm>
#include <chrono>
#include <cstdio>

#include <mcl/bit_cast.hpp>

#include "dynarmic/backend/arm64/address_space.h"
#include "dynarmic/backend/arm64/abi.h"
#include "dynarmic/backend/arm64/devirtualize.h"
#include "dynarmic/backend/arm64/emit_arm64.h"
#include "dynarmic/backend/arm64/stack_layout.h"
#include "dynarmic/common/cast_util.h"
#include "dynarmic/common/fp/fpcr.h"
#include "dynarmic/common/llvm_disassemble.h"
#include "dynarmic/interface/exclusive_monitor.h"

namespace Dynarmic::Backend::Arm64 {

AddressSpace::AddressSpace(size_t code_cache_size)
        : code_cache_size(code_cache_size)
        , mem(code_cache_size)
        , code(mem.ptr(), mem.ptr())
        , fastmem_manager(exception_handler) {
    ASSERT_MSG(code_cache_size <= 128 * 1024 * 1024, "code_cache_size > 128 MiB not currently supported");

    exception_handler.Register(mem, code_cache_size);
    exception_handler.SetFastmemCallback([this](u64 host_pc) {
        return FastmemCallback(host_pc);
    });
}

AddressSpace::~AddressSpace() = default;

void AddressSpace::Targets::clear() {
    all.clear();
    slots.assign(4096, kNone);
    shift = 64 - 12;
}

u32 AddressSpace::Targets::FindOrAdd(IR::LocationDescriptor location) {
    const size_t slot = SlotOf(location);
    if (slots[slot] != kNone) {
        return slots[slot];
    }
    const u32 number = static_cast<u32>(all.size());
    all.push_back({location});
    slots[slot] = number;
    if (all.size() > slots.size() / 4 * 3) {
        slots.assign(slots.size() * 2, kNone);
        --shift;
        for (u32 i = 0; i < all.size(); ++i) {
            slots[SlotOf(all[i].location)] = i;
        }
    }
    return number;
}

CodePtr AddressSpace::Get(IR::LocationDescriptor descriptor) {
    const u32 target = targets.Find(descriptor);
    return target != kNone && targets[target].entry != kNone ? At(targets[target].entry) : nullptr;
}

const AddressSpace::Block* AddressSpace::BlockAt(CodePtr host_pc) const {
    if (host_pc < At(0)) {
        return nullptr;
    }
    const auto iter = std::upper_bound(blocks.begin(), blocks.end(), OffsetOf(host_pc), [](u32 at, const Block& b) { return at < b.entry; });
    return iter == blocks.begin() ? nullptr : &iter[-1];
}

std::optional<IR::LocationDescriptor> AddressSpace::ReverseGetLocation(CodePtr host_pc) {
    const Block* block = BlockAt(host_pc);
    return block ? std::make_optional(targets[block->target].location) : std::nullopt;
}

CodePtr AddressSpace::ReverseGetEntryPoint(CodePtr host_pc) {
    const Block* block = BlockAt(host_pc);
    return block ? At(block->entry) : nullptr;
}

CodePtr AddressSpace::GetOrEmit(IR::LocationDescriptor descriptor) {
    if (CodePtr block_entry = Get(descriptor)) {
        return block_entry;
    }

    u64 fpsr;  // PocketNT: the program's flags are in there
    asm volatile("mrs %0, fpsr" : "=r"(fpsr));
    const auto start = std::chrono::steady_clock::now();
    IR::Block ir_block = GenerateIR(descriptor);
    const EmittedBlockInfo block_info = Emit(std::move(ir_block));
    ++emitted_blocks;
    emit_nanoseconds += static_cast<u64>(std::chrono::nanoseconds(std::chrono::steady_clock::now() - start).count());
    asm volatile("msr fpsr, %0" :: "r"(fpsr));
    return block_info.entry_point;
}

void AddressSpace::Invalidate(const std::vector<u32>& gone) {
    UnprotectCodeMemory();

    for (const u32 target : gone) {
        if (targets[target].entry == kNone) {
            continue;
        }

        // Unlink before removal because this can be called within a fastmem callback,
        // and the currently executing block may have references to itself which need to be unlinked.
        targets[target].entry = kNone;
        Relink(target, nullptr);
    }

    ProtectCodeMemory();
}

void AddressSpace::ClearCache() {
    ++cleared;
    targets.clear();
    blocks.clear();
    links.clear();
    accesses.clear();
    leaving.clear();
    code.set_offset(prelude_info.end_of_prelude);
}

void AddressSpace::DumpDisassembly() const {
    for (u32* ptr = mem.ptr(); ptr < code.xptr<u32*>(); ptr++) {
        std::printf("%s", Common::DisassembleAArch64(*ptr, mcl::bit_cast<u64>(ptr)).c_str());
    }
}

size_t AddressSpace::GetRemainingSize() {
    return code_cache_size - static_cast<size_t>(code.offset());
}

EmittedBlockInfo AddressSpace::Emit(IR::Block block) {
    if (GetRemainingSize() < 1024 * 1024) {
        ClearCache();
    }

    UnprotectCodeMemory();

    EmittedBlockInfo block_info = EmitArm64(code, std::move(block), GetEmitConfig(), fastmem_manager);

    const u32 entry = OffsetOf(block_info.entry_point);
    const u32 target = targets.FindOrAdd(block.Location());
    ASSERT(targets[target].entry == kNone);
    targets[target].entry = entry;
    blocks.push_back({entry, target});
    for (const auto& [at, info] : block_info.fastmem_patch_info) {
        ASSERT(accesses.empty() || accesses.back().at < entry + at);
        accesses.push_back({static_cast<u32>(entry + at), OffsetOf(mcl::bit_cast<CodePtr>(info.fc.call_pc)), std::get<1>(info.marker), info.recompile});
    }

    for (const auto& [at, location] : block_info.leaving_accesses) {
        const u64 here = location.Value(), start = block.Location().Value(), pc = (here & kPc) - (start & kPc);
        ASSERT((leaving.empty() || leaving.back().at < entry + at) && !((here ^ start) & ~(kPc | kIt)) && pc < 1 << 24);
        leaving.push_back({static_cast<u32>(entry + at), static_cast<u32>(pc), static_cast<u32>((here & kIt) >> 40)});
    }

    Link(block_info);
    Relink(target, block_info.entry_point);

    mem.invalidate(reinterpret_cast<u32*>(block_info.entry_point), block_info.size);
    ProtectCodeMemory();

    RegisterNewBasicBlock(block, block_info);

    return block_info;
}

void AddressSpace::Link(EmittedBlockInfo& block_info) {
    using namespace oaknut;
    using namespace oaknut::util;

    for (auto [ptr_offset, target] : block_info.relocations) {
        CodeGenerator c{mem.ptr(), mem.ptr()};
        c.set_xptr(reinterpret_cast<u32*>(block_info.entry_point + ptr_offset));

        switch (target) {
        case LinkTarget::ReturnToDispatcher:
            c.B(prelude_info.return_to_dispatcher);
            break;
        case LinkTarget::ReturnFromRunCode:
            c.B(prelude_info.return_from_run_code);
            break;
        case LinkTarget::ReadMemory8:
            c.BL(prelude_info.read_memory_8);
            break;
        case LinkTarget::ReadMemory16:
            c.BL(prelude_info.read_memory_16);
            break;
        case LinkTarget::ReadMemory32:
            c.BL(prelude_info.read_memory_32);
            break;
        case LinkTarget::ReadMemory64:
            c.BL(prelude_info.read_memory_64);
            break;
        case LinkTarget::ReadMemory128:
            c.BL(prelude_info.read_memory_128);
            break;
        case LinkTarget::WrappedReadMemory8:
            c.BL(prelude_info.wrapped_read_memory_8);
            break;
        case LinkTarget::WrappedReadMemory16:
            c.BL(prelude_info.wrapped_read_memory_16);
            break;
        case LinkTarget::WrappedReadMemory32:
            c.BL(prelude_info.wrapped_read_memory_32);
            break;
        case LinkTarget::WrappedReadMemory64:
            c.BL(prelude_info.wrapped_read_memory_64);
            break;
        case LinkTarget::WrappedReadMemory128:
            c.BL(prelude_info.wrapped_read_memory_128);
            break;
        case LinkTarget::ExclusiveReadMemory8:
            c.BL(prelude_info.exclusive_read_memory_8);
            break;
        case LinkTarget::ExclusiveReadMemory16:
            c.BL(prelude_info.exclusive_read_memory_16);
            break;
        case LinkTarget::ExclusiveReadMemory32:
            c.BL(prelude_info.exclusive_read_memory_32);
            break;
        case LinkTarget::ExclusiveReadMemory64:
            c.BL(prelude_info.exclusive_read_memory_64);
            break;
        case LinkTarget::ExclusiveReadMemory128:
            c.BL(prelude_info.exclusive_read_memory_128);
            break;
        case LinkTarget::WriteMemory8:
            c.BL(prelude_info.write_memory_8);
            break;
        case LinkTarget::WriteMemory16:
            c.BL(prelude_info.write_memory_16);
            break;
        case LinkTarget::WriteMemory32:
            c.BL(prelude_info.write_memory_32);
            break;
        case LinkTarget::WriteMemory64:
            c.BL(prelude_info.write_memory_64);
            break;
        case LinkTarget::WriteMemory128:
            c.BL(prelude_info.write_memory_128);
            break;
        case LinkTarget::WrappedWriteMemory8:
            c.BL(prelude_info.wrapped_write_memory_8);
            break;
        case LinkTarget::WrappedWriteMemory16:
            c.BL(prelude_info.wrapped_write_memory_16);
            break;
        case LinkTarget::WrappedWriteMemory32:
            c.BL(prelude_info.wrapped_write_memory_32);
            break;
        case LinkTarget::WrappedWriteMemory64:
            c.BL(prelude_info.wrapped_write_memory_64);
            break;
        case LinkTarget::WrappedWriteMemory128:
            c.BL(prelude_info.wrapped_write_memory_128);
            break;
        case LinkTarget::ExclusiveWriteMemory8:
            c.BL(prelude_info.exclusive_write_memory_8);
            break;
        case LinkTarget::ExclusiveWriteMemory16:
            c.BL(prelude_info.exclusive_write_memory_16);
            break;
        case LinkTarget::ExclusiveWriteMemory32:
            c.BL(prelude_info.exclusive_write_memory_32);
            break;
        case LinkTarget::ExclusiveWriteMemory64:
            c.BL(prelude_info.exclusive_write_memory_64);
            break;
        case LinkTarget::ExclusiveWriteMemory128:
            c.BL(prelude_info.exclusive_write_memory_128);
            break;
        case LinkTarget::CallSVC:
            c.BL(prelude_info.call_svc);
            break;
        case LinkTarget::ExceptionRaised:
            c.BL(prelude_info.exception_raised);
            break;
        case LinkTarget::InstructionSynchronizationBarrierRaised:
            c.BL(prelude_info.isb_raised);
            break;
        case LinkTarget::InstructionCacheOperationRaised:
            c.BL(prelude_info.ic_raised);
            break;
        case LinkTarget::DataCacheOperationRaised:
            c.BL(prelude_info.dc_raised);
            break;
        case LinkTarget::GetCNTPCT:
            c.BL(prelude_info.get_cntpct);
            break;
        case LinkTarget::AddTicks:
            c.BL(prelude_info.add_ticks);
            break;
        case LinkTarget::GetTicksRemaining:
            c.BL(prelude_info.get_ticks_remaining);
            break;
        default:
            ASSERT_FALSE("Invalid relocation target");
        }
    }

    for (const auto& relocation : block_info.block_relocations) {
        Target& target = targets[targets.FindOrAdd(relocation.target)];
        const u32 link = static_cast<u32>(links.size());
        links.push_back({OffsetOf(block_info.entry_point + relocation.code_offset), static_cast<u32>(relocation.type), target.links});
        target.links = link;
        LinkBlockLink(link, target.entry == kNone ? nullptr : At(target.entry));
    }
}

void AddressSpace::LinkBlockLink(u32 link, CodePtr target_ptr) {
    using namespace oaknut;
    using namespace oaknut::util;

    CodeGenerator c{mem.ptr(), mem.ptr()};
    c.set_xptr(reinterpret_cast<u32*>(At(links[link].at)));

    switch (static_cast<BlockRelocationType>(links[link].type)) {
    case BlockRelocationType::Branch:
        if (target_ptr) {
            c.B((void*)target_ptr);
        } else {
            c.NOP();
        }
        break;
    case BlockRelocationType::MoveToScratch1:
        if (target_ptr) {
            c.ADRL(Xscratch1, (void*)target_ptr);
        } else {
            c.ADRL(Xscratch1, prelude_info.return_to_dispatcher);
        }
        break;
    default:
        ASSERT_FALSE("Invalid BlockRelocationType");
    }
}

void AddressSpace::Relink(u32 target, CodePtr target_ptr) {
    for (u32 link = targets[target].links; link != kNone; link = links[link].next) {
        LinkBlockLink(link, target_ptr);
        mem.invalidate(reinterpret_cast<u32*>(At(links[link].at)), 8);  // the longer of the two kinds
    }
}

FakeCall AddressSpace::FastmemCallback(u64 host_pc) {
    {
        const auto host_ptr = mcl::bit_cast<CodePtr>(host_pc);
        const Block* block = BlockAt(host_ptr);
        const u32 at = OffsetOf(host_ptr);
        if (const auto leaves = std::lower_bound(leaving.begin(), leaving.end(), at, [](const LeavingAt& a, u32 at) { return a.at < at; });
            block && leaves != leaving.end() && leaves->at == at) {
            const u64 start = targets[block->target].location.Value();
            LeaveAt(IR::LocationDescriptor{(start & ~(kPc | kIt)) | ((start & kPc) + leaves->pc) | u64{leaves->it} << 40});
            return {.call_pc = mcl::bit_cast<u64>(prelude_info.return_from_run_code)};
        }
        const auto access = std::lower_bound(accesses.begin(), accesses.end(), at, [](const Access& a, u32 at) { return a.at < at; });
        if (!block || access == accesses.end() || access->at != at) {
            goto fail;
        }

        const FakeCall fc{.call_pc = mcl::bit_cast<u64>(At(access->handler))};

        if (access->recompile) {
            fastmem_manager.MarkDoNotFastmem(DoNotFastmemMarker{targets[block->target].location, static_cast<unsigned>(access->instruction)});
            Invalidate({block->target});
        }

        return fc;
    }

fail:
    fmt::print("dynarmic: Segfault happened within JITted code at host_pc = {:016x}\n", host_pc);
    fmt::print("Segfault wasn't at a fastmem patch location!\n");
    ASSERT_FALSE("segfault");
}

}  // namespace Dynarmic::Backend::Arm64
