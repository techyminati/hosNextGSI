// SPDX-License-Identifier: GPL-3.0-or-later
// Where Windows' picture is on the panel. No device here: tested by phone_test.cpp.
#pragma once

#include <algorithm>

namespace wingsi {

// Along the picture's own axes, on a panel that is panelWidth by panelHeight in that direction.
struct Fit {
    float scaleX = 1, scaleY = 1;  // how much larger the picture is there
    float left = 0, top = 0;       // where it begins
};

// Windows 11 takes the panel's size, and fills it. `whole`: a picture of a shape of its own, as
// Windows 10 Mobile has, keeps it, in the middle with black beside it.
inline Fit fit(int width, int height, int panelWidth, int panelHeight, bool whole) {
    Fit f;
    f.scaleX = float(panelWidth) / float(width);
    f.scaleY = float(panelHeight) / float(height);
    if (!whole) return f;
    f.scaleX = f.scaleY = std::min(f.scaleX, f.scaleY);
    f.left = (float(panelWidth) - float(width) * f.scaleX) / 2;
    f.top = (float(panelHeight) - float(height) * f.scaleY) / 2;
    return f;
}

// A point of the panel, 0..1 each way, in the picture. Beside it, the nearest one that is in it.
inline void toPicture(const Fit& f, float u, float v, int width, int height, int panelWidth,
                      int panelHeight, int* x, int* y) {
    // The hundredth is for what dividing loses: 499.99 is pixel 500.
    const float px = (u * float(panelWidth) - f.left) / f.scaleX + .01f;
    const float py = (v * float(panelHeight) - f.top) / f.scaleY + .01f;
    *x = std::clamp(int(px), 0, std::max(width - 1, 0));
    *y = std::clamp(int(py), 0, std::max(height - 1, 0));
}

}  // namespace wingsi
