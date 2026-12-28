// Thread-safe generation-keyed handle table mapping 64-bit guest Vulkan handles to host objects.
// Packing a monotonic generation counter into the upper 32 bits ensures stale handles from
// destroyed objects never alias newly allocated objects occupying the same slot.
#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

#include "../common/vk_protocol.hpp"

namespace pntvk {

template <typename T>
class HandleTable {
public:
    u64 insert(std::shared_ptr<T> obj) {
        if (!obj) return 0;
        std::lock_guard lk(mu_);
        u32 index = 0;
        if (!free_list_.empty()) {
            index = free_list_.back();
            free_list_.pop_back();
            slots_[index].obj = std::move(obj);
        } else {
            index = static_cast<u32>(slots_.size());
            if (index == 0) {
                slots_.emplace_back();  // reserve slot 0 so valid handles are always non-zero
                index = 1;
            }
            slots_.push_back({1, std::move(obj)});
        }
        const u32 gen = slots_[index].gen;
        return (u64(gen) << 32) | u64(index);
    }

    std::shared_ptr<T> get(u64 handle) const {
        if (!handle) return nullptr;
        const u32 index = static_cast<u32>(handle & 0xFFFFFFFFu);
        const u32 gen = static_cast<u32>(handle >> 32);
        std::lock_guard lk(mu_);
        if (index == 0 || index >= slots_.size()) return nullptr;
        const Slot& s = slots_[index];
        if (s.gen != gen || !s.obj) return nullptr;
        return s.obj;
    }

    bool erase(u64 handle) {
        if (!handle) return false;
        const u32 index = static_cast<u32>(handle & 0xFFFFFFFFu);
        const u32 gen = static_cast<u32>(handle >> 32);
        std::lock_guard lk(mu_);
        if (index == 0 || index >= slots_.size()) return false;
        Slot& s = slots_[index];
        if (s.gen != gen || !s.obj) return false;
        s.obj.reset();
        s.gen = s.gen == 0xFFFFFFFFu ? 1u : s.gen + 1u;
        free_list_.push_back(index);
        return true;
    }

    size_t count() const {
        std::lock_guard lk(mu_);
        return slots_.size() > 1 ? (slots_.size() - 1) - free_list_.size() : 0;
    }

    // Atomically removes and returns all live objects matching `pred` so callers
    // can destroy underlying driver handles outside the table lock.
    template <typename Pred>
    std::vector<std::shared_ptr<T>> take_if(Pred pred) {
        std::vector<std::shared_ptr<T>> removed;
        std::lock_guard lk(mu_);
        for (u32 i = 1; i < static_cast<u32>(slots_.size()); ++i) {
            Slot& s = slots_[i];
            if (s.obj && pred(*s.obj)) {
                removed.push_back(std::move(s.obj));
                s.gen = s.gen == 0xFFFFFFFFu ? 1u : s.gen + 1u;
                free_list_.push_back(i);
            }
        }
        return removed;
    }

private:
    struct Slot {
        u32 gen = 1;
        std::shared_ptr<T> obj;
    };

    mutable std::mutex mu_;
    std::vector<Slot> slots_;
    std::vector<u32> free_list_;
};

}  // namespace pntvk
