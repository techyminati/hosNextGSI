/* This file is part of the dynarmic project.
 * Copyright (c) 2016 MerryMage
 * SPDX-License-Identifier: 0BSD
 */

#include "dynarmic/common/memory_pool.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>

namespace Dynarmic::Common {

Pool::Pool(size_t object_size, size_t initial_pool_size)
        : object_size(object_size), slab_size(initial_pool_size) {
    AllocateNewSlab();
}

// PocketNT: a few slabs are kept, or each block would take one from the system and give it back.
static std::array<std::atomic<char*>, 4> spare_slabs;
constexpr size_t spare_slab_bytes = 1 << 18;

static void FreeSlab(char* slab, size_t bytes) {
    if (bytes <= spare_slab_bytes) {
        for (auto& spare : spare_slabs) {
            char* none = nullptr;
            if (spare.compare_exchange_strong(none, slab)) {
                return;
            }
        }
    }
    std::free(slab);
}

Pool::~Pool() {
    FreeSlab(current_slab, object_size * slab_size);

    for (char* slab : slabs) {
        FreeSlab(slab, object_size * slab_size);
    }
}

void* Pool::Alloc() {
    if (remaining == 0) {
        slabs.push_back(current_slab);
        AllocateNewSlab();
    }

    void* ret = static_cast<void*>(current_ptr);
    current_ptr += object_size;
    remaining--;

    return ret;
}

void Pool::AllocateNewSlab() {
    const size_t bytes = object_size * slab_size;
    current_slab = nullptr;
    for (auto& spare : spare_slabs) {
        if (bytes <= spare_slab_bytes && spare.load(std::memory_order_relaxed) && (current_slab = spare.exchange(nullptr))) {
            break;
        }
    }
    if (!current_slab) {
        current_slab = static_cast<char*>(std::malloc(std::max(bytes, spare_slab_bytes)));
    }
    current_ptr = current_slab;
    remaining = slab_size;
}

}  // namespace Dynarmic::Common
