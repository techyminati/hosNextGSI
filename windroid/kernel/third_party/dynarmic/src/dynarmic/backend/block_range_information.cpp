/* This file is part of the dynarmic project.
 * Copyright (c) 2018 MerryMage
 * SPDX-License-Identifier: 0BSD
 */

#include "dynarmic/backend/block_range_information.h"

#include <boost/icl/interval_set.hpp>
#include <mcl/stdint.hpp>
#include <tsl/robin_set.h>

namespace Dynarmic::Backend {

template<typename ProgramCounterType>
void BlockRangeInformation<ProgramCounterType>::AddRange(ProgramCounterType first, ProgramCounterType last, IR::LocationDescriptor location) {
    for (ProgramCounterType page = first >> page_bits; page <= last >> page_bits; ++page) {
        pages[page].push_back({first, last, location});
    }
}

template<typename ProgramCounterType>
void BlockRangeInformation<ProgramCounterType>::ClearCache() {
    pages.clear();
}

template<typename ProgramCounterType>
void BlockRangeInformation<ProgramCounterType>::Take(std::vector<Range>& page, ProgramCounterType first, ProgramCounterType last, tsl::robin_set<IR::LocationDescriptor>& taken) {
    std::erase_if(page, [&](const Range& r) {
        if (r.last < first || r.first > last) {
            return false;
        }
        taken.insert(r.location);
        return true;
    });
}

template<typename ProgramCounterType>
tsl::robin_set<IR::LocationDescriptor> BlockRangeInformation<ProgramCounterType>::InvalidateRanges(const boost::icl::interval_set<ProgramCounterType>& ranges) {
    tsl::robin_set<IR::LocationDescriptor> erase_locations;
    for (const auto& interval : ranges) {
        const ProgramCounterType first = boost::icl::first(interval), last = boost::icl::last(interval);
        const ProgramCounterType first_page = first >> page_bits, last_page = last >> page_bits;
        if (last_page - first_page >= pages.size()) {
            for (auto it = pages.begin(); it != pages.end(); ++it) {
                Take(it.value(), first, last, erase_locations);
            }
            continue;
        }
        for (ProgramCounterType page = first_page; page <= last_page; ++page) {
            if (auto it = pages.find(page); it != pages.end()) {
                Take(it.value(), first, last, erase_locations);
            }
        }
    }
    return erase_locations;
}

template class BlockRangeInformation<u32>;
template class BlockRangeInformation<u64>;

}  // namespace Dynarmic::Backend
