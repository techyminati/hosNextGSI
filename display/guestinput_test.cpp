// SPDX-License-Identifier: AGPL-3.0-only
// What HarmonyOS is told of fingers, and where they and its rectangles are on a turned panel.
#undef NDEBUG
#include <assert.h>
#include <stdio.h>

#include "guestinput.h"
#include "viewport.h"

using namespace hosnext;

static bool has(const std::vector<Triple>& events, int type, int code, int value) {
    for (const Triple& e : events) {
        if (e.type == type && e.code == code && e.value == value) return true;
    }
    return false;
}

int main() {
    GuestTouch touch;
    touch.set(0, true, 10, 20);
    touch.set(1, true, 30, 40);
    auto e = touch.take();
    assert(has(e, 3, 0x39, 1) && has(e, 3, 0x39, 2) && has(e, 1, 0x14a, 1));
    assert(has(e, 3, 0, 10) && !has(e, 3, 0, 30));
    touch.set(0, false, 0, 0);
    e = touch.take();
    assert(has(e, 3, 0x39, -1) && !has(e, 1, 0x14a, 0));
    touch.liftAll();
    assert(has(touch.take(), 1, 0x14a, 0));
    assert(touch.take().empty());

    const auto p = packet({{1, 116, 1}}, 2000003000);
    assert(p.size() == 2 && p[0].sec == 2 && p[0].usec == 3 && p[0].code == 116);
    assert(p[1].type == 0 && p[1].code == 0);

    Viewport v;
    v.fit(1000, 2000, 90);
    assert(v.width == 2000 && v.height == 1000);
    // HarmonyOS' top left is the panel's top right.
    Box b = v.place({0, 0, 10, 20});
    assert(b.left == 980 && b.top == 0 && b.right == 1000 && b.bottom == 10);
    int x, y;
    v.touch(1, 0, &x, &y);
    assert(x == 0 && y == 0);
    v.touch(0, 0, &x, &y);
    assert(x == 0 && y == 999);
    int dx = 0, dy = 5;  // down the panel is to the right for HarmonyOS
    v.motion(&dx, &dy);
    assert(dx == 5 && dy == 0);
    assert(v.transform(0) == 4 && v.transform(3) == 0);
    v.fit(1000, 2000, 270);
    b = v.place({0, 0, 10, 20});
    assert(b.left == 0 && b.top == 1990 && b.right == 20 && b.bottom == 2000);
    puts("ok");
}
