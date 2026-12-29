// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's native/rotation.h. HarmonyOS draws on a panel of its own, which may lie turned on
// the phone's: by a fixed number of quarters, clockwise.
#pragma once

namespace hosnext {

struct Box {
    int left, top, right, bottom;
};

// A rectangle of a picture of width x height, where it lies once the picture is turned.
inline Box turnBox(Box b, int width, int height, int quarters) {
    switch (quarters & 3) {
    case 1: return {height - b.bottom, b.left, height - b.top, b.right};
    case 2: return {width - b.right, height - b.bottom, width - b.left, height - b.top};
    case 3: return {b.top, width - b.right, b.bottom, width - b.left};
    default: return b;
    }
}

struct Viewport {
    int width = 0, height = 0;  // of the panel as HarmonyOS sees it
    int quarters = 0;

    void fit(int panelWidth, int panelHeight, int degrees) {
        quarters = (degrees / 90) & 3;
        width = quarters & 1 ? panelHeight : panelWidth;
        height = quarters & 1 ? panelWidth : panelHeight;
    }
    // Where HarmonyOS' rectangle is on the phone's panel.
    Box place(Box b) const { return turnBox(b, width, height, quarters); }
    // A point of the phone's panel (0..1 each way) as HarmonyOS' touch screen has it.
    void touch(float u, float v, int* x, int* y) const {
        float a = u, b = v;
        switch (quarters) {
        case 1: a = v, b = 1 - u; break;
        case 2: a = 1 - u, b = 1 - v; break;
        case 3: a = 1 - v, b = u; break;
        }
        *x = clamp(int(a * float(width)), width);
        *y = clamp(int(b * float(height)), height);
    }
    // A mouse's way on the phone's panel, along HarmonyOS' axes.
    void motion(int* dx, int* dy) const {
        const int x = *dx, y = *dy;
        switch (quarters) {
        case 1: *dx = y, *dy = -x; break;
        case 2: *dx = -x, *dy = -y; break;
        case 3: *dx = -y, *dy = x; break;
        }
    }
    // Android's buffer transform for a picture that HarmonyOS wants turned by so many quarters.
    int transform(int layer) const {
        constexpr int kTransforms[] = {0, 4, 3, 7};  // none, 90, 180, 270
        return kTransforms[(layer + quarters) & 3];
    }

private:
    static int clamp(int v, int size) { return v < 0 ? 0 : v >= size ? size - 1 : v; }
};

}  // namespace hosnext
