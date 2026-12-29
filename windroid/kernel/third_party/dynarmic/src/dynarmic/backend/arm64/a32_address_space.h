/* This file is part of the dynarmic project.
 * Copyright (c) 2022 MerryMage
 * SPDX-License-Identifier: 0BSD
 */

#pragma once

#include <boost/icl/interval_set.hpp>
#include <tsl/robin_map.h>

#include "dynarmic/backend/arm64/address_space.h"
#include "dynarmic/interface/A32/config.h"

namespace Dynarmic::Backend::Arm64 {

struct EmittedBlockInfo;
struct A32JitState;

class A32AddressSpace final : public AddressSpace {
public:
    explicit A32AddressSpace(const A32::UserConfig& conf);

    IR::Block GenerateIR(IR::LocationDescriptor) const override;

    void ClearCache() override;

    void InvalidateCacheRanges(const boost::icl::interval_set<u32>& ranges);

    A32JitState* state = nullptr;  // PocketNT: of the one that runs this code

protected:
    friend class A32Core;

    void EmitPrelude();
    EmitConfig GetEmitConfig() override;
    void RegisterNewBasicBlock(const IR::Block& block, const EmittedBlockInfo& block_info) override;
    void LeaveAt(IR::LocationDescriptor location) override;

    const A32::UserConfig conf;
    // PocketNT: the blocks by the page their code begins in, each page's as a list. (Before, an interval tree with a set of
    // blocks in every node.) One may reach into the next pages, so the longest is what to look back.
    static constexpr unsigned page_bits = 12;
    tsl::robin_map<u32, u32> pages;  // the first of the list
    u32 longest = 1;
};

}  // namespace Dynarmic::Backend::Arm64
