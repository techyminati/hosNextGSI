// SPDX-License-Identifier: AGPL-3.0-only
// The ring arithmetic of HarmonyOS' sound (sound_ring.h).
#include <assert.h>
#include <stdio.h>

#include <vector>

#include "sound_ring.h"

using namespace hosnext;

namespace {

struct Test {
    DRing header{};
    std::vector<uint16_t> samples;
    Ring ring;

    Test(u32 cap, u32 part) : samples(cap) {
        header.cap = cap;
        header.fill = part * 3;
        ring.r = &header;
        ring.samples = reinterpret_cast<u8*>(samples.data());
        ring.frameBytes = 2;
        ring.rate = 100;
        ring.part = part;
        ring.least = part * 3;
        ring.most = ring.cap = cap;
    }
    void write(uint16_t first, u32 n) {
        for (u32 i = 0; i < n; i++) samples[(header.wr + i) % header.cap] = uint16_t(first + i);
        header.wr += n;
    }
};

void startsOnceEnoughIsThere() {
    Test t(64, 4);
    uint16_t out[4];
    t.write(1, 4);
    takeSound(t.ring, out, 4);
    assert(out[0] == 0 && t.header.rd == 0 && !t.ring.on);
    t.write(5, 4);
    takeSound(t.ring, out, 4);
    assert(out[0] == 1 && out[3] == 4 && t.header.rd == 4 && t.ring.on);
}

void theLastIsPlayedEvenIfLittle() {
    Test t(64, 4);
    uint16_t out[4];
    t.write(1, 2);
    t.header.last = 1;
    assert(takeSound(t.ring, out, 4));
    assert(out[0] == 1 && out[1] == 2 && out[2] == 0 && t.header.rd == 2);
    assert(t.header.fill == 12);  // running out at the end is not running dry
}

void runningDryKeepsMoreReady() {
    Test t(64, 4);
    uint16_t out[16];
    t.write(1, 12);
    takeSound(t.ring, out, 16);
    assert(t.header.fill == 16 && t.ring.dry == 1 && !t.ring.on);
    t.ring.on = true;
    t.ring.calm = 100 * 60 + 1;
    adjustDepth(t.ring, false);
    assert(t.header.fill == 12 && t.ring.cut);
    adjustDepth(t.ring, true);  // the cut was too much: never that low again
    assert(t.header.fill == 16 && t.ring.least == 16);
}

void countersAndRingRunOver() {
    Test t(8, 2);
    t.header.rd = t.header.wr = 0xfffffffe;
    uint16_t out[6];
    t.write(10, 6);
    takeSound(t.ring, out, 6);
    for (int i = 0; i < 6; i++) assert(out[i] == 10 + i);
    assert(t.header.rd == 4);
}

void skipThrowsAway() {
    Test t(64, 2);
    uint16_t out[2];
    t.write(1, 10);
    t.header.skip = 6;
    t.header.skips = 1;
    takeSound(t.ring, out, 2);
    assert(out[0] == 7 && t.header.rd == 8);
}

void theMicrophoneLosesTheNewest() {
    Test t(8, 2);
    const uint16_t in[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    putSound(t.ring, in, 10);
    assert(t.header.wr == 8 && t.samples[7] == 8 && t.header.tick == 1);
}

void capacity() {
    assert(ringCapacity(48000, false) == 16384);
    assert(ringCapacity(48000, true) == 4096);
    assert(ringCapacity(8000, true) == 1024);
}

}  // namespace

int main() {
    startsOnceEnoughIsThere();
    theLastIsPlayedEvenIfLittle();
    runningDryKeepsMoreReady();
    countersAndRingRunOver();
    skipThrowsAway();
    theMicrophoneLosesTheNewest();
    capacity();
    puts("sound: all tests passed");
}
