// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's native/screen.cc.
// The arithmetic of the ring shared with HarmonyOS' sound driver (DRing, droidmony/protocol/disp.h),
// without anything of Android. Counters are in frames and run over.
#pragma once

#include <stdint.h>
#include <string.h>

#include "disp.h"

namespace hosnext {

constexpr size_t kSamplesAt = 4096;  // the samples start there, after the DRing

struct Ring {
    DRing* r = nullptr;
    u8* samples = nullptr;
    u32 frameBytes = 0, rate = 0;
    u32 cap = 0;  // of its own: HarmonyOS can write to DRing, and this side runs as root
    // Playing only: what HarmonyOS writes at a time, and the bounds of what it keeps ready.
    u32 part = 0, least = 0, most = 0;
    u32 skips = 0, dry = 0;
    uint64_t calm = 0;  // frames played since it last ran dry
    bool on = false, cut = false;
};

// A power of two: at least a quarter second played, a twelfth recorded.
inline u32 ringCapacity(u32 rate, bool mic) {
    u32 cap = 1024;
    while (cap < rate / (mic ? 12 : 4)) cap *= 2;
    return cap;
}

// How much is kept ready grows when the sound ran dry, and shrinks again after a calm minute, but
// not below what has once proven too little.
inline void adjustDepth(Ring& q, bool dry) {
    const u32 fill = q.r->fill;
    if (dry) {
        q.dry++;
        if (q.cut) {
            q.least = fill + q.part < q.most ? fill + q.part : q.most;
            q.cut = false;
        }
        if (fill + q.part <= q.most) __atomic_store_n(&q.r->fill, fill + q.part, __ATOMIC_RELEASE);
        q.calm = 0;
    } else if (q.calm > uint64_t(q.rate) * 60) {
        q.calm = 0;
        if (fill >= q.least + q.part) {
            __atomic_store_n(&q.r->fill, fill - q.part, __ATOMIC_RELEASE);
            q.cut = true;
        }
    }
}

// The next `frames` to be heard, silence where there are none. True if HarmonyOS' driver, which
// sleeps on `tick`, has something to do.
inline bool takeSound(Ring& q, void* out, u32 frames) {
    DRing* r = q.r;
    u8* to = static_cast<u8*>(out);
    u32 rd = r->rd;
    const u32 skips = __atomic_load_n(&r->skips, __ATOMIC_ACQUIRE);
    if (skips != q.skips) {
        q.skips = skips;
        if (int(r->skip - rd) > 0) rd = r->skip;
        q.on = false;
    }
    u32 have = __atomic_load_n(&r->wr, __ATOMIC_ACQUIRE) - rd;
    u32 want = frames;
    const bool last = __atomic_load_n(&r->last, __ATOMIC_ACQUIRE);
    // Starting (again) only once enough is there, unless that is all there will be.
    if (!q.on && (have + q.part >= r->fill || (have && last))) q.on = true;
    if (q.on) {
        q.calm += frames;
        while (want && have) {
            const u32 at = rd % q.cap;
            u32 n = want < have ? want : have;
            if (n > q.cap - at) n = q.cap - at;
            memcpy(to, q.samples + size_t(at) * q.frameBytes, size_t(n) * q.frameBytes);
            to += size_t(n) * q.frameBytes;
            rd += n, want -= n, have -= n;
        }
    }
    if (want) {
        memset(to, 0, size_t(want) * q.frameBytes);
        if (q.on && !last) adjustDepth(q, true);
        q.on = false;
    } else {
        adjustDepth(q, false);
    }
    __atomic_store_n(&r->rd, rd, __ATOMIC_RELEASE);
    __atomic_add_fetch(&r->tick, 1, __ATOMIC_RELEASE);
    return have + q.part <= r->fill || last;
}

// The microphone: what HarmonyOS does not fetch in time is lost, the newest first.
inline void putSound(Ring& q, const void* in, u32 frames) {
    DRing* r = q.r;
    const u8* from = static_cast<const u8*>(in);
    u32 wr = r->wr;
    const u32 waiting = wr - __atomic_load_n(&r->rd, __ATOMIC_ACQUIRE);
    const u32 room = waiting < q.cap ? q.cap - waiting : 0;
    u32 left = frames < room ? frames : room;
    while (left) {
        const u32 at = wr % q.cap;
        const u32 n = left < q.cap - at ? left : q.cap - at;
        memcpy(q.samples + size_t(at) * q.frameBytes, from, size_t(n) * q.frameBytes);
        from += size_t(n) * q.frameBytes;
        wr += n, left -= n;
    }
    __atomic_store_n(&r->wr, wr, __ATOMIC_RELEASE);
    __atomic_add_fetch(&r->tick, 1, __ATOMIC_RELEASE);
}

}  // namespace hosnext
