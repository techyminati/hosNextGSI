// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's app/src/main/java/moe/n4tsu/ash/Main.java. What HarmonyOS reads of input: pipes
// that it takes for the kernel's event devices, described in its /sys as the kernel would.
#pragma once

#include <stdint.h>
#include <sys/types.h>

#include <string>
#include <vector>

namespace hosnext {

// struct input_event of a 64-bit kernel.
struct GuestEvent {
    int64_t sec, usec;
    uint16_t type, code;
    int32_t value;
};
static_assert(sizeof(GuestEvent) == 24);

struct Triple {
    int type, code, value;
};

// The events with their time and the SYN_REPORT that ends them.
std::vector<GuestEvent> packet(const std::vector<Triple>& events, int64_t nanoseconds);

// The fingers as the kernel tells them (multitouch protocol B).
class GuestTouch {
public:
    static constexpr int kSlots = 10;
    void set(int slot, bool down, int x, int y);
    void liftAll();
    // What has changed since the last time, without the SYN_REPORT; empty: nothing.
    std::vector<Triple> take();

private:
    std::vector<Triple> mEvents;
    unsigned mDown = 0, mWasDown = 0;
    int mTrack = 0;
    bool mPlaced = false;  // ABS_X and ABS_Y are one finger's per report
};

// The container's /dev/input/eventN with its description in /sys, both for its user. `root` is
// HarmonyOS' "/", `description` the capabilities of the sysfs uevent.
bool makeDevice(const std::string& root, int n, const std::string& name,
                const std::string& description, uid_t owner);
void removeDevice(const std::string& root, int n);

}  // namespace hosnext
