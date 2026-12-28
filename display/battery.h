// SPDX-License-Identifier: GPL-3.0-or-later
// The phone's battery as PocketNT's session takes it (Session.java's "B" line).
#pragma once

#include <string>

namespace wingsi {

// The kernel's words for it: `capacity` in per cent, `status` and whether it is plugged in.
inline int batteryState(int capacity, const std::string& status, bool plugged) {
    if (capacity < 0 || capacity > 100) return 0;  // none
    int state = 0x100 | capacity;
    if (plugged || status == "Charging" || status == "Full" || status == "Not charging")
        state |= 0x200;
    if (status == "Charging") state |= 0x400;
    if (status == "Discharging") state |= 0x800;
    return state;
}

}  // namespace wingsi
