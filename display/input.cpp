// SPDX-License-Identifier: GPL-3.0-or-later
#include "input.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <algorithm>

namespace hosnext {
namespace {

constexpr char kDir[] = "/dev/input";

bool bit(const uint8_t* bits, int n) {
    return bits[n / 8] & (1 << (n % 8));
}

}  // namespace

void Input::start() {
    mWatch = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    // IN_ATTRIB: ueventd sets a node's owner after it has made it.
    if (mWatch >= 0) inotify_add_watch(mWatch, kDir, IN_CREATE | IN_ATTRIB);
    if (DIR* dir = opendir(kDir)) {
        while (dirent* e = readdir(dir)) add(e->d_name);
        closedir(dir);
    }
}

void Input::add(const std::string& name) {
    if (name.rfind("event", 0) != 0) return;
    for (const Device& d : mDevices) {
        if (d.name == name) return;
    }
    Device d;
    d.name = name;
    d.fd = open((std::string(kDir) + "/" + name).c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (d.fd < 0) return;
    uint8_t abs[ABS_MAX / 8 + 1] = {}, rel[REL_MAX / 8 + 1] = {}, keys[KEY_MAX / 8 + 1] = {},
            props[INPUT_PROP_MAX / 8 + 1] = {};
    ioctl(d.fd, EVIOCGBIT(EV_ABS, sizeof abs), abs);
    ioctl(d.fd, EVIOCGBIT(EV_REL, sizeof rel), rel);
    ioctl(d.fd, EVIOCGBIT(EV_KEY, sizeof keys), keys);
    ioctl(d.fd, EVIOCGPROP(sizeof props), props);
    d.touch = bit(props, INPUT_PROP_DIRECT) && bit(abs, ABS_MT_POSITION_X) &&
              ioctl(d.fd, EVIOCGABS(ABS_MT_POSITION_X), &d.x) == 0 &&
              ioctl(d.fd, EVIOCGABS(ABS_MT_POSITION_Y), &d.y) == 0 &&
              d.x.maximum > d.x.minimum && d.y.maximum > d.y.minimum;
    d.slots = d.touch && bit(abs, ABS_MT_SLOT);
    d.mouse = bit(rel, REL_X) && bit(rel, REL_Y) && bit(keys, BTN_LEFT);
    // The phone's own buttons have no letters.
    d.keyboard = bit(keys, KEY_A) && bit(keys, KEY_Z) && bit(keys, KEY_ENTER);
    mDevices.push_back(std::move(d));
    tellDevices();
}

void Input::tellDevices() const {
    bool keyboard = false, mouse = false;
    for (const Device& d : mDevices) keyboard |= d.keyboard, mouse |= d.mouse;
    mEvents.devices(keyboard, mouse);
}

// What it held is let go of.
void Input::remove(size_t index) {
    Device d = std::move(mDevices[index]);
    mDevices.erase(mDevices.begin() + ptrdiff_t(index));
    close(d.fd);
    for (int code : d.held) mEvents.key(code, false);
    if (d.buttons) mEvents.mouse(0, 0, 0, 0, 0);
    if (d.touch) mEvents.fingersLost();
    tellDevices();
}

void Input::poll(std::vector<pollfd>* fds) const {
    fds->push_back({mWatch, POLLIN, 0});
    for (const Device& d : mDevices) fds->push_back({d.fd, POLLIN, 0});
}

void Input::handle(const pollfd* fds, size_t count) {
    // From the end, so that one which goes does not move those still to come.
    for (size_t i = count; i-- > 1;) {
        if (!fds[i].revents) continue;
        input_event events[64];
        ssize_t n;
        while ((n = read(fds[i].fd, events, sizeof events)) > 0) {
            for (size_t k = 0; k < size_t(n) / sizeof events[0]; k++) {
                event(mDevices[i - 1], events[k]);
            }
        }
        if (n == 0 || (errno != EAGAIN && errno != EINTR)) remove(i - 1);
    }
    if (count && fds[0].revents & POLLIN) {
        alignas(inotify_event) char data[4096];
        for (ssize_t n; (n = read(mWatch, data, sizeof data)) > 0;) {
            for (ssize_t at = 0; at < n;) {
                const auto* e = reinterpret_cast<const inotify_event*>(data + at);
                if (e->len) add(e->name);
                at += ssize_t(sizeof *e + e->len);
            }
        }
    }
}

void Input::event(Device& d, const input_event& e) {
    if (e.type == EV_KEY) {
        if (d.mouse && e.code >= BTN_LEFT && e.code <= BTN_MIDDLE) {
            const int button = e.code == BTN_LEFT ? 1 : e.code == BTN_RIGHT ? 2 : 4;
            d.buttons = e.value ? d.buttons | button : d.buttons & ~button;
            d.moved = true;
        } else if (d.touch && e.code == BTN_TOUCH) {
            // A screen without slots says when its one finger is down with this.
            if (!d.slots) d.fingers[0].down = e.value != 0, d.fingers[0].changed = true;
        } else if (e.code < BTN_MISC || e.code >= KEY_OK) {
            if (e.value) {
                // 2 is a key that repeats: HarmonyOS is told again, as by a keyboard.
                if (e.value == 1) d.held.push_back(e.code);
            } else {
                std::erase(d.held, int(e.code));
            }
            mEvents.key(e.code, e.value != 0);
        }
    } else if (e.type == EV_REL && d.mouse) {
        switch (e.code) {
        case REL_X: d.dx += e.value; break;
        case REL_Y: d.dy += e.value; break;
        case REL_WHEEL: d.wheel += e.value; break;
        case REL_HWHEEL: d.sideways += e.value; break;
        default: return;
        }
        d.moved = true;
    } else if (e.type == EV_ABS && d.touch) {
        if (e.code == ABS_MT_SLOT) {
            d.slot = e.value;
            return;
        }
        if (d.slot < 0 || d.slot >= kSlots) return;
        Finger& f = d.fingers[d.slot];
        switch (e.code) {
        case ABS_MT_TRACKING_ID:
            if (d.slots) f.down = e.value >= 0;
            break;
        case ABS_MT_POSITION_X: f.x = e.value; break;
        case ABS_MT_POSITION_Y: f.y = e.value; break;
        default: return;
        }
        f.changed = true;
    } else if (e.type == EV_SYN && e.code == SYN_REPORT) {
        report(d);
    } else if (e.type == EV_SYN && e.code == SYN_DROPPED && d.touch) {
        // Lifts may be lost: end them all.
        for (Finger& f : d.fingers) f = {};
        mEvents.fingersLost();
    }
}

void Input::report(Device& d) {
    for (int i = 0; d.touch && i < kSlots; i++) {
        Finger& f = d.fingers[i];
        if (!f.changed) continue;
        f.changed = false;
        if (!f.down && !f.sent) continue;
        f.sent = f.down;
        mEvents.finger(i, f.down, float(f.x - d.x.minimum) / float(d.x.maximum - d.x.minimum + 1),
                       float(f.y - d.y.minimum) / float(d.y.maximum - d.y.minimum + 1));
    }
    if (d.touch) mEvents.fingersDone();
    if (d.moved) {
        mEvents.mouse(d.dx, d.dy, d.buttons, d.wheel, d.sideways);
        d.dx = d.dy = d.wheel = d.sideways = 0;
        d.moved = false;
    }
}

}  // namespace hosnext
