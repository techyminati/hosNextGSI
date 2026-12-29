// SPDX-License-Identifier: GPL-3.0-or-later
// The reader's end of WinDroid's memory for sound, as crates/w10m-sound/src/ring.rs of WinDroid has
// it. Windows' side can write anything there at any moment: every number is read once, checked,
// and then used from the copy. No device here: tested by ring_test.cpp.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <atomic>

#include "../windroid/kernel/driver/common/sound.hpp"

namespace wingsi {

class Ring {
public:
    // `memory`: sound::kSize bytes that can be written. False for memory of another version.
    bool attach(void* memory) {
        auto* s = static_cast<sound::Shared*>(memory);
        if (s->magic != sound::kMagic || s->version != sound::kVersion || s->rate != sound::kRate ||
            s->frames != sound::kFrames) {
            return false;
        }
        mShared = s;
        return true;
    }

    bool running() const { return mShared->running.load(std::memory_order_acquire) != 0; }
    // Changes, and wakes who waits for it with a futex, when Windows starts or stops to play.
    std::atomic<uint32_t>& turn() { return mShared->turn; }

    // From now on take() alone takes frames out; `now` is CLOCK_BOOTTIME in ns.
    void begin(uint64_t now, uint32_t latency) {
        mShared->latency.store(latency, std::memory_order_relaxed);
        mShared->read_at.store(now, std::memory_order_relaxed);
        mShared->reader.store(1, std::memory_order_release);
    }
    // Windows goes on by the clock, and nobody hears it.
    void end() { mShared->reader.store(0, std::memory_order_release); }

    // The next frames; what is not there is silence. Gives how many there were.
    uint32_t take(sound::Frame* out, uint32_t want, uint64_t now) {
        uint32_t n = 0;
        if (running()) {
            const sound::Piece p = sound::piece(mShared, want);
            n = std::min(p.frames, want);
            const sound::Frame* ring = sound::ring(mShared);
            for (uint32_t i = 0; i < n; i++) out[i] = ring[(p.at + i) % sound::kFrames];
            std::atomic_thread_fence(std::memory_order_release);
            mShared->read.store(p.at + n, std::memory_order_release);
            mShared->read_at.store(now, std::memory_order_relaxed);
            // The other side has given it up if this one did nothing for long.
            mShared->reader.store(1, std::memory_order_release);
            if (n < want) mShared->missing.fetch_add(want - n, std::memory_order_relaxed);
        }
        std::fill(out + n, out + want, sound::Frame{0, 0});
        return n;
    }

private:
    sound::Shared* mShared = nullptr;
};

}  // namespace wingsi
