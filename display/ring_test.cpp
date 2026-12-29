// SPDX-License-Identifier: GPL-3.0-or-later
#include "ring.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <random>
#include <vector>

#define CHECK(x) \
    if (!(x)) printf("FAIL line %d: %s\n", __LINE__, #x), failed = 1

int main() {
    int failed = 0;
    void* memory = aligned_alloc(4096, (sound::kSize + 4095) & ~4095u);
    memset(memory, 0, sound::kSize);
    auto* s = static_cast<sound::Shared*>(memory);
    wingsi::Ring r;
    CHECK(!r.attach(memory));
    s->magic = sound::kMagic, s->version = sound::kVersion, s->rate = sound::kRate, s->frames = sound::kFrames;
    CHECK(r.attach(memory));
    for (uint32_t i = 0; i < sound::kFrames; i++) sound::ring(s)[i] = {int16_t(i), int16_t(-int(i))};

    // In order, and around the end of the ring; silence for what is not there.
    std::vector<sound::Frame> out(40);
    CHECK(r.take(out.data(), 40, 1) == 0 && out[0].left == 0);  // nobody plays
    s->running = 7, s->read = sound::kFrames - 10, s->written = sound::kFrames + 20;
    CHECK(r.take(out.data(), 40, 2) == 30);
    CHECK(out[0].left == int16_t(sound::kFrames - 10) && out[9].right == int16_t(-int(sound::kFrames - 1)));
    CHECK(out[10].left == 0 && out[29].left == 19 && out[30].left == 0 && out[39].right == 0);
    CHECK(s->missing == 10 && s->read_at == 2 && s->reader == 1);
    // A new stream: what was before it is not played.
    s->from = sound::kFrames + 25, s->written = sound::kFrames + 26;
    CHECK(r.take(out.data(), 40, 3) == 1 && out[0].left == 25);

    // Whatever stands there does no harm.
    std::mt19937_64 any(1);
    for (int i = 0; i < 200000; i++) {
        const auto number = [&] { const uint64_t n = any(); return n & 1 ? n : n >> 45; };
        s->running = uint32_t(number()), s->written = number(), s->from = number(), s->read = number();
        const uint32_t want = uint32_t(any() % 41);
        CHECK(r.take(out.data(), want, number()) <= want);
    }
    free(memory);
    if (!failed) printf("ok\n");
    return failed;
}
