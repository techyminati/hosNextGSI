// The small pictures user32 and comctl32 ask win32k for by number: check boxes, radio buttons,
// scroll arrows. They are drawn here instead of kept as a bitmap.
#include <cmath>

#include "../log.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

// First number of each group. The box groups have five states: normal, checked, pushed,
// pushed + checked, inactive + checked.
enum : u32 { ARROWS = 46, ARROWS_END = 62, RADIO_MASK = 71, CHECK = 72, RADIO = 77, THREE_STATE = 82, BOX_END = 87 };

i32 side_of(u32 id) { return dp(id >= ARROWS && id < ARROWS_END ? 17 : 13); }

void draw_box(Dc& d, i32 x, i32 y, u32 group, u32 state) {
    bool grey = state >= 2 || group == THREE_STATE, checked = state == 1 || state >= 3;
    u32 back = to_pixel(sys_color(grey ? 15 : 5)), edge = to_pixel(sys_color(16));
    u32 ink = to_pixel(sys_color(state == 4 || group == THREE_STATE ? 16 : 8));
    const i32 n = dp(13);
    if (group == RADIO) {
        const float half = static_cast<float>(n - 1) / 2, s = static_cast<float>(n) / 13;
        for (i32 j = 0; j < n; ++j)
            for (i32 i = 0; i < n; ++i) {
                float r = std::hypot(static_cast<float>(i) - half, static_cast<float>(j) - half) / s;
                if (r > 6.4f) continue;
                u32 px = checked && r <= 2.4f ? ink : r > 5.4f ? edge : back;
                fill(d, Rect{x + i, y + j, x + i + 1, y + j + 1}, px);
            }
        return;
    }
    fill(d, Rect{x, y, x + n, y + n}, edge);
    fill(d, Rect{x + dp(1), y + dp(1), x + dp(12), y + dp(12)}, back);
    if (!checked) return;
    static constexpr i32 kTick[8] = {5, 6, 7, 6, 5, 4, 3, 2};  // top of the stroke in each column
    for (i32 i = 0, w = dp(7); i < w; ++i) {
        const i32 k = i * 7 / w, from = i - dp(k), next = std::max(1, dp(k + 1) - dp(k));
        const i32 top = dp(kTick[k]) + (dp(kTick[k + 1]) - dp(kTick[k])) * from / next;
        fill(d, Rect{x + dp(3) + i, y + top, x + dp(3) + i + 1, y + top + dp(3)}, ink);
    }
}

void draw_arrow(Dc& d, i32 x, i32 y, u32 dir, u32 state) {  // up, down, right, left
    const i32 n = dp(17), mid = n / 2, high = dp(4);
    fill(d, Rect{x, y, x + n, y + n}, to_pixel(sys_color(state == 1 ? 16 : 15)));
    u32 ink = to_pixel(sys_color(state == 3 ? 16 : 18));
    for (i32 i = 0; i < high; ++i) {
        i32 a = dp(6) + (dir == 0 || dir == 3 ? i : high - 1 - i);
        Rect r = dir < 2 ? Rect{mid - i, a, mid + 1 + i, a + 1} : Rect{a, mid - i, a + 1, mid + 1 + i};
        fill(d, offset(r, x, y), ink);
    }
}

}  // namespace

// NtUserGetOemBitmapSize(number, SIZE*)
NTSYS(NtUserGetOemBitmapSize) {
    if (!c.arg(1)) return 0;
    gp<i32>(c.arg(1))[0] = gp<i32>(c.arg(1))[1] = side_of(c.arg32(0));
    return 1;
}

// NtUserBitBltSysBmp(hdc, x, y, number, rop). Radio buttons come in two steps, first the mask; the
// whole picture is drawn at the second one.
NTSYS(NtUserBitBltSysBmp) {
    auto d = dc_get(c.arg(0));
    if (!d) return 0;
    u32 id = c.arg32(3);
    const i32 px = static_cast<i32>(c.arg32(1)), py = static_cast<i32>(c.arg32(2));
    const Rect at = on_surface(*d, Rect{px, py, px + side_of(id), py + side_of(id)});
    const i32 x = at.left, y = at.top;
    if (id >= CHECK && id < BOX_END) {
        u32 group = id >= THREE_STATE ? THREE_STATE : id >= RADIO ? RADIO : CHECK;
        draw_box(*d, x, y, group, id - group);
    } else if (id >= ARROWS && id < ARROWS_END) {
        draw_arrow(*d, x, y, (id - ARROWS) / 4, (id - ARROWS) % 4);
    } else if (id != RADIO_MASK) {
        PN_INFO("[win32k] system bitmap %u is not known", id);
        return 0;
    }
    return 1;
}

}  // namespace pn::win32k
