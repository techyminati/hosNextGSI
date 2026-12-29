// SPDX-License-Identifier: GPL-3.0-or-later
#include "phone.h"

#include <stdio.h>

#include "fit.h"

static int gFailed = 0;

static void expect(const char* what, const std::string& got, const std::string& want) {
    if (got == want) return;
    gFailed++;
    printf("FAIL %s: [%s], not [%s]\n", what, got.c_str(), want.c_str());
}

static std::string at(float u, float v, int w, int h, int pw, int ph, bool whole) {
    int x, y;
    wingsi::toPicture(wingsi::fit(w, h, pw, ph, whole), u, v, w, h, pw, ph, &x, &y);
    return std::to_string(x) + " " + std::to_string(y);
}

int main() {
    wingsi::Fingers f;
    expect("up without down", f.set(0, false, 1, 2, 5), "");
    expect("down", f.set(0, true, 10, 20, 100), "T 100 1 0 d 10 20");
    expect("rest", f.set(0, true, 10, 20, 101), "");
    expect("move", f.set(0, true, 11, 20, 102), "T 102 1 0 m 11 20");
    expect("a second one", f.set(3, true, 5, 6, 103), "T 103 2 0 m 11 20 3 d 5 6");
    expect("the first goes", f.set(0, false, 0, 0, 104), "T 104 2 0 u 11 20 3 m 5 6");
    expect("cancel", f.cancel(105), "T 105 1 3 c 5 6");
    expect("nothing to cancel", f.cancel(106), "");
    expect("no such finger", f.set(10, true, 1, 1, 107), "");

    expect("battery", wingsi::batteryLine(80, "Discharging", false), "B 80 0 0");
    expect("charging", wingsi::batteryLine(80, "Charging", false), "B 80 1 1");
    expect("full", wingsi::batteryLine(100, "Full", true), "B 100 1 0");
    expect("no battery", wingsi::batteryLine(-1, "", true), "B -1 1 0");

    expect("no network", wingsi::networkLine("", 2), "N none 0 0 - 2");
    expect("Wi-Fi", wingsi::networkLine("wlan0", 3), "N wifi 0 1 wlan0 3");
    expect("mobile data", wingsi::networkLine("rmnet_data1", 1), "N cell 1 1 rmnet_data1 1");

    // A panel of 1080 by 2400 has 240 rows of black above and below a phone's picture.
    const wingsi::Fit p = wingsi::fit(1440, 2560, 1080, 2400, true);
    if (p.scaleX != .75f || p.scaleY != .75f || p.left != 0 || p.top != 240) gFailed++, printf("FAIL fit\n");
    expect("middle", at(.5f, .5f, 1440, 2560, 1080, 2400, true), "720 1280");
    expect("first row", at(0, .1f, 1440, 2560, 1080, 2400, true), "0 0");
    expect("above it", at(0, 0, 1440, 2560, 1080, 2400, true), "0 0");
    expect("below it", at(1, 1, 1440, 2560, 1080, 2400, true), "1439 2559");
    expect("a tablet", at(.5f, 1, 1440, 2560, 1600, 2560, true), "720 2559");
    expect("filled", at(.5f, .25f, 1000, 2000, 1080, 2400, false), "500 500");

    if (!gFailed) printf("ok\n");
    return gFailed != 0;
}
