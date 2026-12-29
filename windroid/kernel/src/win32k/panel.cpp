// The panel of the phone: its size, and the scale Windows gives a display of that size.
//
// Windows takes the size from the driver (or the EDID) and works out the scale from it: how large a pixel looks at the
// distance such a screen is held at. The shell and all apps lay themselves out by that scale, so the size is one of a
// real phone, not of the window the app has: 5.2 inches across, as the Lumia 950 with the same 1440x2560, gives the 400
// percent that phone had. The image itself states neither a size nor a scale.
#include "panel.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "../boot.hpp"
#include "../syscall.hpp"
#include "internal.hpp"
#include "window.hpp"

namespace pn::win32k {

constexpr double kDiagonal = 5.2 * 25.4;  // mm
constexpr u32 kDistance = 180;            // tenths of an inch from the eye, for any screen below 9 inches
constexpr u32 kSmallest[2] = {320, 480};  // what must be left of the screen's pixels after scaling

// The scales of Windows 10 Mobile, and how far each goes: 100 below 120 percent, 125 below 139 ...
constexpr u32 kScales[12] = {100, 125, 150, 175, 200, 225, 250, 300, 350, 400, 450, 500};
constexpr u32 kLimits[11] = {120, 139, 163, 178, 213, 232, 275, 325, 375, 425, 450};

namespace {

struct Details : Panel {
    u32 wanted[2] = {};   // the angular DPI in percent of 96
    u32 step = 0, last = 0;  // of kScales: the one taken, and the largest the screen has room for
};

Details measure() {
    const u32 px[2] = {static_cast<u32>(screen_w()), static_cast<u32>(screen_h())};
    Details d;
    const double mm = kDiagonal / std::hypot(px[0], px[1]);
    u32 size[2];
    for (int i : {0, 1}) {
        size[i] = std::max(1u, static_cast<u32>(std::lround(px[i] * mm)));
        d.dpi[i] = px[i] * 254 / (size[i] * 10);
        d.wanted[i] = d.dpi[i] * kDistance * 100 / (280 * 96);
        d.angular_dpi[i] = d.wanted[i] * 96 / 100;
    }
    d.width_mm = size[0];
    d.height_mm = size[1];
    const u32 lesser = std::min(px[0], px[1]), greater = std::max(px[0], px[1]);
    for (u32 i = 1; i < std::size(kScales); ++i)
        if (lesser * 100 / kScales[i] >= kSmallest[0] && greater * 100 / kScales[i] >= kSmallest[1]) d.last = i;
    while (d.step < d.last && (d.wanted[0] + d.wanted[1]) / 2 >= kLimits[d.step]) ++d.step;
    d.scale = kScales[d.step];
    return d;
}

const Details& details() {
    static const Details d = measure();
    return d;
}

}  // namespace

const Panel& panel() { return details(); }

// NtGdiGetCurrentDpiInfo(monitor, info*): an NTSTATUS
NTSYS(NtGdiGetCurrentDpiInfo) {
    struct Info {
        u32 unscaled[2];       // 100, 100
        u32 scale, suggested;  // the one in use, and the one worked out from the size
        u32 pad[2];
        u32 mm[2], pixels[2];
        u32 dpi[2], preferred_dpi[2];  // the second differs once the user says how much should fit on the screen
        u32 wanted[2], distance;
        u32 unknown[3];
        i32 smallest, step, largest;  // the scales to choose from, counted from the one suggested
        u32 flags;
    };
    static_assert(sizeof(Info) == 0x60);
    // Others: 1 shown twice, 2 at least twice the pixels the panel has, 8 no monitor, 0x40 no size, 0x80 turned by 90 degrees
    constexpr u32 kInternal = 4, kPrimary = 0x20;
    if (c.arg(0) != the_monitor()) {
        set_last_error(c, 1461);  // ERROR_INVALID_MONITOR_HANDLE
        return st::INVALID_HANDLE;
    }
    if (!c.arg(1)) return st::ACCESS_VIOLATION;
    const Details& d = details();
    Info i{};
    i.unscaled[0] = i.unscaled[1] = 100;
    i.scale = i.suggested = d.scale;
    i.mm[0] = d.width_mm;
    i.mm[1] = d.height_mm;
    i.pixels[0] = static_cast<u32>(screen_w());
    i.pixels[1] = static_cast<u32>(screen_h());
    std::memcpy(i.dpi, d.dpi, sizeof i.dpi);
    std::memcpy(i.preferred_dpi, d.dpi, sizeof i.dpi);
    std::memcpy(i.wanted, d.wanted, sizeof i.wanted);
    i.distance = kDistance;
    i.smallest = -static_cast<i32>(d.step);
    i.largest = static_cast<i32>(d.last - d.step);
    i.flags = kInternal | kPrimary;
    std::memcpy(gp<void>(c.arg(1)), &i, sizeof i);
    return st::SUCCESS;
}

}  // namespace pn::win32k
