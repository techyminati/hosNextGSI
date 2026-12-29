// The one display: the device's own panel, as the size of a real one gives its scale (panel.cpp).
#pragma once
#include "../nt.hpp"

namespace pn::win32k {

struct Panel {
    u32 width_mm = 0, height_mm = 0;
    u32 scale = 100;           // percent
    u32 dpi[2] = {};           // the glass', across and down
    u32 angular_dpi[2] = {};   // at which a pixel of 96 DPI looks as at 28 inches
};
const Panel& panel();

// The names of the monitor behind it, the same wherever they are asked for (nt/pnp.cpp lists the interface).
constexpr char16_t kMonitorId[] = u"DISPLAY\\Default_Monitor\\1&0&0&UID0";
constexpr char16_t kMonitorInterface[] = u"\\\\?\\DISPLAY#Default_Monitor#1&0&0&UID0#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}";

}  // namespace pn::win32k
