/* This file is part of the dynarmic project.
 * Copyright (c) 2018 MerryMage
 * SPDX-License-Identifier: 0BSD
 */

#pragma once

#include <vector>

#include <boost/icl/interval_set.hpp>
#include <tsl/robin_map.h>
#include <tsl/robin_set.h>

#include "dynarmic/ir/location_descriptor.h"

namespace Dynarmic::Backend {

template<typename ProgramCounterType>
class BlockRangeInformation {
public:
    void AddRange(ProgramCounterType first, ProgramCounterType last, IR::LocationDescriptor location);
    void ClearCache();
    tsl::robin_set<IR::LocationDescriptor> InvalidateRanges(const boost::icl::interval_set<ProgramCounterType>& ranges);

private:
    // PocketNT: by pages, instead of an interval tree with a set of blocks in every node. A block may be in two of them.
    struct Range {
        ProgramCounterType first, last;
        IR::LocationDescriptor location;
    };
    static constexpr unsigned page_bits = 12;
    static void Take(std::vector<Range>& page, ProgramCounterType first, ProgramCounterType last, tsl::robin_set<IR::LocationDescriptor>& taken);
    tsl::robin_map<ProgramCounterType, std::vector<Range>> pages;
};

}  // namespace Dynarmic::Backend
