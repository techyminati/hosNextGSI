// SPDX-License-Identifier: GPL-3.0-or-later
// The phone's screen for hosnext-display: SurfaceFlinger without a framework.
#pragma once

#include <stdint.h>

#include "session.h"

namespace hosnext::screen {

struct Mode {
    int width = 0, height = 0;
};

// The panel's size as it is built in; false where there is no screen.
bool mode(Mode* m);

// Opens a black layer over all of it. `rotation`: how far Windows' picture is turned clockwise on
// it, in degrees. Waits for SurfaceFlinger, and ends the process when that ends.
bool open(int rotation);
const Mode& size();

// Whether pictures keep their shape, with black beside them, or fill the panel (fit.h).
void keepShape(bool keep);

// Draws this part of a picture.
void draw(const uint32_t* pixels, int width, int height, int stride, Box dirty);

// The mouse's arrow, its tip at x, y of a picture of this size.
void pointer(bool shown, int x, int y, int width, int height);

// A point of the panel, 0..1 each way, in a picture of this size.
void toPicture(float u, float v, int width, int height, int* x, int* y);

void power(bool on);
void brightness(float level);  // 0..1

}  // namespace hosnext::screen
