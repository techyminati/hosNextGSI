// SPDX-License-Identifier: GPL-3.0-or-later
// evdev for hosnext-display: the phone's screen and buttons, and what is plugged in.
#pragma once

#include <linux/input.h>
#include <poll.h>

#include <functional>
#include <string>
#include <vector>

namespace hosnext {

struct InputEvents {
    // A finger of the phone's screen at u, v (0..1), or gone.
    std::function<void(int id, bool down, float u, float v)> finger;
    std::function<void()> fingersLost;
    // A key of any device, but for mouse buttons.
    std::function<void(int code, bool down)> key;
    // A mouse: how far it went, its buttons (1 left, 2 right, 4 middle) and its wheels' notches.
    std::function<void(int dx, int dy, int buttons, int wheel, int sideways)> mouse;
    // All fingers that changed at once have been told.
    std::function<void()> fingersDone;
    // Whether a keyboard and a mouse are plugged in now.
    std::function<void(bool keyboard, bool mouse)> devices;
};

class Input {
public:
    explicit Input(InputEvents events) : mEvents(std::move(events)) {}
    // Opens what is there, and what comes later.
    void start();
    // The descriptors to wait for, added to `fds`; then what poll() said of them.
    void poll(std::vector<pollfd>* fds) const;
    void handle(const pollfd* fds, size_t count);

private:
    static constexpr int kSlots = 10;
    struct Finger {
        bool down = false, changed = false, sent = false;
        int x = 0, y = 0;
    };
    struct Device {
        int fd = -1;
        std::string name;
        bool touch = false, slots = false, mouse = false, keyboard = false;
        input_absinfo x{}, y{};
        int slot = 0;
        Finger fingers[kSlots];
        int dx = 0, dy = 0, wheel = 0, sideways = 0, buttons = 0;
        bool moved = false;
        std::vector<int> held;
    };
    void add(const std::string& name);
    void remove(size_t index);
    void event(Device& d, const input_event& e);
    void report(Device& d);
    void tellDevices() const;

    const InputEvents mEvents;
    std::vector<Device> mDevices;
    int mWatch = -1;
};

}  // namespace hosnext
