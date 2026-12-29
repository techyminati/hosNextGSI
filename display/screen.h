// SPDX-License-Identifier: GPL-3.0-or-later
// The phone's screen for hosnext-display: SurfaceFlinger without a framework.
#pragma once

#include <stdint.h>

#include <functional>

#include "buffers.h"
#include "viewport.h"

namespace hosnext::screen {

struct Mode {
    int width = 0, height = 0, hz = 60, ppi = 0;
};

// The panel as it is built in; false where there is no screen.
bool mode(Mode* m);

// Opens a black layer over all of it, hidden until the first picture, and the layers HarmonyOS'
// pictures go on. Waits for SurfaceFlinger, and ends the process when that ends.
bool open(const Viewport& viewport);
const Mode& size();

// D_SHOW. The fences are already waited for. `done` is called once, when the buffers that were on
// the screen before are free again; possibly on another thread, or before this returns.
void show(const DMsg& m, Buffers& buffers, std::function<void()> done);
// HarmonyOS has ended: the picture stays, nothing of it is held any more.
void forget(Buffers& buffers);

// Calls `beat` with the time of each refresh of the panel, from a thread of its own.
void beats(std::function<void(int64_t)> beat);

void power(bool on);
void brightness(float level);  // 0..1

}  // namespace hosnext::screen
