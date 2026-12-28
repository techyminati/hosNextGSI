// SPDX-License-Identifier: GPL-3.0-or-later
#include "touch.h"

#include <stdio.h>

#include <vector>

using Lines = std::vector<std::string>;
static int gFailed = 0;

static void expect(const char* what, const Lines& got, const Lines& want) {
    if (got == want) return;
    gFailed++;
    printf("FAIL %s:", what);
    for (const auto& l : got) printf(" [%s]", l.c_str());
    printf("\n");
}

int main() {
    Lines out;
    wingsi::Touch t(10, 100, [&](const std::string& l) { out.push_back(l); });

    t.down(0, 50, 60, 0), t.move(0, 53, 60), t.up(0, 100);
    expect("tap", out, {"m 50 60 0", "m 50 60 1", "m 50 60 0"});

    out.clear();
    t.down(0, 50, 60, 1000);
    if (t.tick(1200) != 300) gFailed++, printf("FAIL wait\n");
    t.tick(1500), t.move(0, 200, 200), t.up(0, 1600);
    expect("long press", out, {"m 50 60 0", "m 50 60 2", "m 50 60 0"});

    out.clear();
    t.down(0, 50, 60, 2000), t.kind(2), t.move(0, 90, 60), t.move(0, 95, 61), t.up(0, 2900);
    expect("drag", out, {"m 50 60 0", "m 50 60 1", "m 90 60 1", "m 95 61 1", "m 95 61 0"});

    out.clear();
    t.down(0, 50, 60, 3000), t.kind(1), t.move(0, 50, 160), t.up(0, 3100);
    expect("scroll down", out, {"m 50 60 0", "w 120"});

    out.clear();
    t.down(0, 50, 60, 4000), t.move(0, 50, 72), t.move(0, 50, 84), t.move(0, 50, 96), t.up(0, 4100);
    expect("small steps add up", out, {"m 50 60 0", "w 30"});

    out.clear();
    t.down(0, 100, 100, 5000), t.down(1, 200, 100, 5010);
    t.move(0, 0, 100), t.move(1, 100, 100), t.up(0, 5100), t.up(1, 5110);
    expect("two fingers", out, {"m 100 100 0", "h 60", "h 60"});

    out.clear();
    t.down(0, 50, 60, 6000), t.kind(2), t.move(0, 90, 60), t.down(1, 300, 300, 6100), t.up(0, 6200), t.up(1, 6200);
    expect("a second finger ends a drag", out, {"m 50 60 0", "m 50 60 1", "m 90 60 1", "m 90 60 0"});

    out.clear();
    t.down(0, 50, 60, 7000), t.kind(2), t.move(0, 90, 60), t.cancel();
    t.down(0, 1, 2, 8000), t.up(0, 8010);
    expect("cancel", out, {"m 50 60 0", "m 50 60 1", "m 90 60 1", "m 90 60 0", "m 1 2 0", "m 1 2 1", "m 1 2 0"});

    if (!gFailed) printf("ok\n");
    return gFailed != 0;
}
