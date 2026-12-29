// SPDX-License-Identifier: GPL-3.0-or-later
//
// What Windows 10 Mobile hears of the phone, in the lines of WinDroid's session
// (windroid/kernel/src/win32k/host.cpp and src/phone.hpp). It is a phone's Windows: it takes the
// fingers themselves, not a mouse, and wants to know the battery, the network and the time zone.
// No device and no socket here: tested by phone_test.cpp.
#pragma once

#include <stdint.h>

#include <string>

namespace wingsi {

// The size it is always drawn in: it has its pictures and layouts for this one only.
constexpr int kPhoneWidth = 1440, kPhoneHeight = 2560;

// "T ms count {finger state x y}...": every finger that is down is named each time; the states are
// d (down), m (moves or rests), u (up) and c (taken away).
class Fingers {
public:
    static constexpr int kCount = 10;

    // The line for a finger that is at x, y now, or was there last; empty for nothing new.
    std::string set(int id, bool down, int x, int y, int64_t ms) {
        if (id < 0 || id >= kCount) return "";
        Finger& f = mFingers[id];
        if (!down && !f.down) return "";
        if (down && f.down && f.x == x && f.y == y) return "";
        const char state = !down ? 'u' : f.down ? 'm' : 'd';
        if (down) f.x = x, f.y = y;
        f.down = true;  // named this once more if it goes up
        const std::string line = all(ms, id, state);
        f.down = down;
        return line;
    }

    // All of them are gone, and none has tapped anything.
    std::string cancel(int64_t ms) {
        const std::string line = all(ms, -1, 'c');
        for (Finger& f : mFingers) f.down = false;
        return line;
    }

private:
    struct Finger {
        bool down = false;
        int x = 0, y = 0;
    };

    // `state` is that of `which`, or of all with -1. The others rest.
    std::string all(int64_t ms, int which, char state) const {
        int count = 0;
        std::string fingers;
        for (int i = 0; i < kCount; i++) {
            const Finger& f = mFingers[i];
            if (!f.down) continue;
            count++;
            fingers += " " + std::to_string(i) + " " + (which < 0 || i == which ? state : 'm') +
                       " " + std::to_string(f.x) + " " + std::to_string(f.y);
        }
        if (!count) return "";
        return "T " + std::to_string(ms) + " " + std::to_string(count) + fingers;
    }

    Finger mFingers[kCount];
};

// "B percent plugged charging", from the kernel's words; -1 per cent: there is no battery.
inline std::string batteryLine(int capacity, const std::string& status, bool plugged) {
    const bool charging = status == "Charging";
    const bool power = plugged || charging || status == "Full" || status == "Not charging";
    if (capacity < 0 || capacity > 100) capacity = -1;
    return "B " + std::to_string(capacity) + (power ? " 1" : " 0") + (charging ? " 1" : " 0");
}

// "N kind metered validated interface change", for the network interface that is in use, or "".
// `change` is another number whenever its addresses may be others.
inline std::string networkLine(const std::string& interface, int change) {
    const auto begins = [&](const char* with) { return interface.rfind(with, 0) == 0; };
    if (interface.empty()) return "N none 0 0 - " + std::to_string(change);
    const char* kind = begins("wlan")                       ? "wifi"
                       : begins("eth") || begins("usb")     ? "eth"
                       : begins("rmnet") || begins("ccmni") ? "cell"
                                                            : "other";
    return std::string("N ") + kind + (kind[0] == 'c' ? " 1" : " 0") + " 1 " + interface + " " +
           std::to_string(change);
}

}  // namespace wingsi
