// Lock-free single-producer / single-consumer byte ring shared between the guest Vulkan ICD
// and the host Android Vulkan daemon. Uses wrap-safe unsigned arithmetic and Op::Pad records
// whenever a command would cross the end of the ring buffer.
#pragma once

#include <cstring>

#include "../common/vk_protocol.hpp"

namespace pntvk {

inline u32 align_up_8(u32 v) { return (v + 7u) & ~7u; }

struct RingView {
    u8* data = nullptr;
    u32 capacity = 0;  // must be a power of two >= 8
    volatile u32* head = nullptr;
    volatile u32* tail = nullptr;

    bool valid() const {
        return data != nullptr && head != nullptr && tail != nullptr &&
               capacity >= 8 && (capacity & (capacity - 1)) == 0;
    }

    u32 load_head() const { return __atomic_load_n(head, __ATOMIC_ACQUIRE); }
    u32 load_tail() const { return __atomic_load_n(tail, __ATOMIC_ACQUIRE); }
    void store_head(u32 v) const { __atomic_store_n(head, v, __ATOMIC_RELEASE); }
    void store_tail(u32 v) const { __atomic_store_n(tail, v, __ATOMIC_RELEASE); }

    // Writes a single 8-byte aligned command record without splitting it across the wrap boundary.
    // Returns false if the ring is invalid, payload size is invalid, or there is not enough space.
    bool try_write(const Command& cmd, const void* bytes) const {
        if (!valid() || !bytes || !is_valid_command_header(cmd)) return false;
        if (cmd.size > capacity) return false;
        const u32 h = load_head();
        const u32 t = load_tail();
        const u32 used = h - t;
        if (used > capacity) return false;
        const u32 free_bytes = capacity - used;
        const u32 off = h & (capacity - 1);
        const u32 rem = capacity - off;

        if (cmd.size <= rem) {
            if (free_bytes < cmd.size) return false;
            std::memcpy(data + off, bytes, cmd.size);
            store_head(h + cmd.size);
            return true;
        }
        // Emit a Pad record filling the tail of the buffer so the real command starts at offset 0.
        if (rem < sizeof(Command) || free_bytes < rem + cmd.size) return false;
        Command pad{Op::Pad, rem};
        std::memcpy(data + off, &pad, sizeof(pad));
        std::memcpy(data, bytes, cmd.size);
        store_head(h + rem + cmd.size);
        return true;
    }

    // Attempts to peek the next non-Pad command. Returns:
    //   1 if a valid command is available at `*out_cmd` (call `consume()` after handling),
    //   0 if the ring is currently empty,
    //  -1 if the ring header or command framing is corrupted.
    int peek(const u8*& out_cmd, u32& out_size) const {
        out_cmd = nullptr;
        out_size = 0;
        if (!valid()) return -1;
        u32 t = load_tail();
        for (;;) {
            const u32 h = load_head();
            const u32 avail = h - t;
            if (avail == 0) return 0;
            if (avail > capacity || avail < sizeof(Command)) return -1;
            const u32 off = t & (capacity - 1);
            const u32 rem = capacity - off;
            if (rem < sizeof(Command)) return -1;

            Command hdr{};
            std::memcpy(&hdr, data + off, sizeof(hdr));
            if (hdr.op == Op::Pad) {
                if ((hdr.size & 7u) != 0 || hdr.size < sizeof(Command) || hdr.size > rem || hdr.size > avail) {
                    return -1;
                }
                t += hdr.size;
                store_tail(t);
                continue;
            }
            if (!is_valid_command_header(hdr) || hdr.size > rem || hdr.size > avail) return -1;
            out_cmd = data + off;
            out_size = hdr.size;
            return 1;
        }
    }

    void consume(u32 size) const {
        const u32 t = load_tail();
        store_tail(t + size);
    }
};

}  // namespace pntvk
