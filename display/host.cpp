// SPDX-License-Identifier: GPL-3.0-or-later
//
// wingsi-display: Windows on the phone's own screen, with no Android framework. It does what
// PocketNT's app does for its desktop (Link.java, Session.java, PanelView.java): it shows the
// picture of PocketNT's session, gives it touches, keys, a mouse and the battery, and starts its
// shell. The power key turns the screen off and on.
//
//   wingsi-display                 as init starts it
//   wingsi-display --print-size    the screen as Windows is to have it, WIDTHxHEIGHT
//   wingsi-display --print-dpi     and its DPI
//
// Properties: persist.wingsi.rotation (0, 90, 180 or 270, clockwise), .dpi (96 to 480),
// .brightness (1 to 100), .screen_timeout (seconds without input until the screen goes off, 0
// never), .theme (dark or light).
#define LOG_TAG "wingsi-display"

#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/system_properties.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#include <android-base/file.h>
#include <android-base/properties.h>
#include <android-base/strings.h>
#include <log/log.h>

#include "battery.h"
#include "input.h"
#include "keys.h"
#include "screen.h"
#include "session.h"
#include "touch.h"

using android::base::GetIntProperty;
using android::base::GetProperty;
using android::base::SetProperty;

namespace {

constexpr char kSession[] = "wingsi.session";  // pocketnt --session (rootdir/wingsi-boot.sh)
constexpr uid_t kUid = 2900;                   // its user (rootdir/init.wingsi.rc)
constexpr int kKeyboardHoldMs = 1000;

int64_t now() {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

int rotation() {
    const int r = GetIntProperty("persist.wingsi.rotation", 0);
    return r == 90 || r == 180 || r == 270 ? r : 0;
}

// As the app sizes Windows on a phone: PanelActivity's density / 1.4.
int dpi() {
    const int chosen = GetIntProperty("persist.wingsi.dpi", 0);
    if (chosen >= 96 && chosen <= 480) return chosen;
    const int density = GetIntProperty("ro.sf.lcd_density", 420);
    return std::clamp(density * 96 / 224, 96, 480);
}

wingsi::screen::Mode windowsSize(wingsi::screen::Mode m) {
    if (rotation() % 180) std::swap(m.width, m.height);
    return m;
}

class Host {
public:
    int run();

private:
    void connect();
    void line(const std::string& l);
    void finger(int id, bool down, float u, float v);
    void key(int code, bool down);
    void mouse(int dx, int dy, int buttons, int wheel, int sideways);
    void setPower(bool on);
    void activity() { mActive = now(); }
    void battery();
    int wait();  // until something is due, in milliseconds

    wingsi::Session mSession;
    std::unique_ptr<wingsi::Touch> mTouch;
    std::unique_ptr<wingsi::Input> mInput;
    wingsi::screen::Mode mSize;
    bool mOn = true, mAwake = false, mPictured = false;
    int mTimeout = 0;         // ms
    int64_t mActive = 0, mRetry = 0, mBatteryAt = 0;
    int mBattery = -1;
    int mX = 0, mY = 0;       // the mouse
    int mButtons = 0;
    bool mPointer = false;
    wingsi::Box mClip;
    int64_t mVolumeUp = 0;    // since when it is held, 0: it is not, or has done its work
};

void Host::connect() {
    if (mSession.fd() >= 0 || now() < mRetry) return;
    mRetry = now() + 200;
    if (!mSession.open(kSession, kUid)) return;
    ALOGI("connected to the session");
    mBattery = -1, mBatteryAt = 0;
    mClip = {};
    mButtons = 0;
    SetProperty("wingsi.bye", "");
    mSession.send(mOn ? "z " + std::to_string(mSize.width) + " " + std::to_string(mSize.height)
                      : "z 0 0");
    mSession.send("f");
    // The shell is started once for each session, though this may have started again since.
    const std::string pid = GetProperty("init.svc_debug_pid.wingsi-kernel", "");
    if (!pid.empty() && GetProperty("wingsi.shell", "") == pid) return;
    const std::string theme = GetProperty("persist.wingsi.theme", "") == "dark" ? "dark" : "light";
    mSession.send("r\tpntshell.exe\tedge\t0\t" + theme);
    SetProperty("wingsi.shell", pid);
}

void Host::line(const std::string& l) {
    int a = 0, b = 0, c = 0, d = 0;
    if (sscanf(l.c_str(), "g %d", &a) == 1) {
        mTouch->kind(a);
    } else if (sscanf(l.c_str(), "k %d %d %d %d", &a, &b, &c, &d) == 4) {
        mClip = {a, b, c, d};
    } else if (sscanf(l.c_str(), "c %d %d", &a, &b) == 2) {
        // Where a program or a finger has put it: the mouse goes on from there.
        mX = a, mY = b;
        if (mPointer) wingsi::screen::pointer(true, mX, mY, mSession.width(), mSession.height());
    } else if (sscanf(l.c_str(), "y %d", &a) == 1) {
        mAwake = a != 0;
        activity();
    } else if (sscanf(l.c_str(), "x %d", &a) == 1) {
        ALOGI("Windows has ended, %s", a ? "to start again" : "and is shut down");
        SetProperty("wingsi.bye", a ? "restart" : "shutdown");  // wingsi-watch
    } else if (l.rfind("s ", 0) == 0) {
        ALOGI("not here, there is no Android to do it: %s", l.substr(2, l.find(' ', 2) - 2).c_str());
    }
}

void Host::finger(int id, bool down, float u, float v) {
    activity();
    if (!mOn) return;
    if (mPointer) {
        mPointer = false;
        wingsi::screen::pointer(false, 0, 0, mSize.width, mSize.height);
    }
    int x, y;
    const bool pictured = mSession.pixels() != nullptr;
    wingsi::screen::toPicture(u, v, pictured ? mSession.width() : mSize.width,
                              pictured ? mSession.height() : mSize.height, &x, &y);
    if (!down) {
        mTouch->up(id, now());
    } else {
        // down() leaves one that is down already alone.
        mTouch->down(id, x, y, now());
        mTouch->move(id, x, y);
    }
}

void Host::key(int code, bool down) {
    activity();
    if (code == KEY_POWER) {
        if (down) setPower(!mOn);
        return;
    }
    if (code == KEY_WAKEUP) {
        if (down) setPower(true);
        return;
    }
    // Held, Volume Up brings Windows' own on-screen keyboard: a phone has no other.
    if (code == KEY_VOLUMEUP && mOn) {
        if (down) {
            if (!mVolumeUp) mVolumeUp = now();
        } else if (mVolumeUp > 0) {
            mSession.send("k 175 1");
            mSession.send("k 175 0");
            mVolumeUp = 0;
        } else {
            mVolumeUp = 0;
        }
        return;
    }
    const int vk = wingsi::virtualKey(code);
    if (!vk) return;
    if (!mOn && down) {
        // The volume keys work in the dark, a keyboard's turn the screen on.
        if (code != KEY_VOLUMEUP && code != KEY_VOLUMEDOWN) setPower(true);
    }
    mSession.send("k " + std::to_string(vk) + (down ? " 1" : " 0"));
}

void Host::mouse(int dx, int dy, int buttons, int wheel, int sideways) {
    activity();
    if (!mOn) {
        if (buttons) setPower(true);
        return;
    }
    if (!mSession.pixels()) return;
    const int width = mSession.width(), height = mSession.height();
    wingsi::Box in = mClip.within(width, height);
    if (in.empty()) in = {0, 0, width, height};
    // As fast at every DPI.
    const float speed = std::max(1.f, dpi() / 96.f);
    mX = std::clamp(mX + int(float(dx) * speed), in.left, in.right - 1);
    mY = std::clamp(mY + int(float(dy) * speed), in.top, in.bottom - 1);
    if (dx || dy || buttons != mButtons) {
        char s[96];
        snprintf(s, sizeof s, "m %d %d %d %d %d", mX, mY, buttons, dx, dy);
        mSession.send(s);
        mButtons = buttons;
    }
    if (wheel) mSession.send("w " + std::to_string(wheel * 120));
    if (sideways) mSession.send("h " + std::to_string(sideways * 120));
    mPointer = true;
    wingsi::screen::pointer(true, mX, mY, width, height);
}

void Host::setPower(bool on) {
    if (on == mOn) return;
    mOn = on;
    activity();
    mTouch->cancel();
    // Windows draws nothing while nobody sees it.
    if (!on) mSession.send("z 0 0");
    wingsi::screen::power(on);
    if (on) {
        mSession.send("z " + std::to_string(mSize.width) + " " + std::to_string(mSize.height));
        mSession.send("f");
    }
    SetProperty("wingsi.screen", on ? "1" : "0");
    ALOGI("screen %s", on ? "on" : "off");
}

void Host::battery() {
    if (now() < mBatteryAt || mSession.fd() < 0) return;
    mBatteryAt = now() + 15000;
    const std::string dir = "/sys/class/power_supply/battery/";
    std::string capacity, status, online;
    android::base::ReadFileToString(dir + "capacity", &capacity);
    android::base::ReadFileToString(dir + "status", &status);
    android::base::ReadFileToString("/sys/class/power_supply/usb/online", &online);
    capacity = android::base::Trim(capacity);
    const int state = wingsi::batteryState(capacity.empty() ? -1 : atoi(capacity.c_str()),
                                           android::base::Trim(status), atoi(online.c_str()) > 0);
    if (state == mBattery) return;
    mBattery = state;
    mSession.send("B " + std::to_string(state));
}

int Host::wait() {
    const int64_t t = now();
    int64_t due = mSession.fd() < 0 ? mRetry : mBatteryAt;
    if (const int left = mTouch->tick(t); left >= 0) due = std::min(due, t + left);
    if (mVolumeUp > 0) due = std::min(due, mVolumeUp + kKeyboardHoldMs);
    if (mOn && mTimeout && !mAwake && mPictured) due = std::min(due, mActive + mTimeout);
    return int(std::clamp<int64_t>(due - t, 0, 15000));
}

int Host::run() {
    // Blocked before binder's threads start: the loop takes them, and leaves the panel on.
    sigset_t ends;
    sigemptyset(&ends);
    sigaddset(&ends, SIGTERM);
    sigaddset(&ends, SIGINT);
    sigprocmask(SIG_BLOCK, &ends, nullptr);
    const int signals = signalfd(-1, &ends, SFD_CLOEXEC);

    if (!wingsi::screen::open(rotation())) {
        ALOGE("cannot set up the screen");
        return 1;
    }
    mSize = windowsSize(wingsi::screen::size());
    mX = mSize.width / 2, mY = mSize.height / 2;
    mTimeout = std::clamp(GetIntProperty("persist.wingsi.screen_timeout", 300), 0, 86400) * 1000;
    wingsi::screen::power(true);
    wingsi::screen::brightness(
            float(std::clamp(GetIntProperty("persist.wingsi.brightness", 60), 1, 100)) / 100.f);
    SetProperty("wingsi.screen", "1");
    activity();

    const int d = dpi();
    mTouch = std::make_unique<wingsi::Touch>(std::max(6, d / 12), std::max(20, d / 2),
                                             [this](const std::string& s) { mSession.send(s); });
    mInput = std::make_unique<wingsi::Input>(wingsi::InputEvents{
            [this](int id, bool down, float u, float v) { finger(id, down, u, v); },
            [this] { mTouch->cancel(); },
            [this](int code, bool down) { key(code, down); },
            [this](int dx, int dy, int b, int w, int h) { mouse(dx, dy, b, w, h); }});
    mInput->start();

    std::vector<pollfd> fds;
    for (;;) {
        connect();
        battery();
        fds.assign({{signals, POLLIN, 0}, {mSession.fd(), POLLIN, 0}});
        mInput->poll(&fds);
        if (::poll(fds.data(), fds.size(), wait()) < 0) continue;
        if (fds[0].revents) {
            wingsi::screen::power(true);  // never left dark with nobody to say otherwise
            return 0;
        }
        // Input first: what it leads to is then in the picture sooner.
        mInput->handle(fds.data() + 2, fds.size() - 2);
        if (fds[1].revents) {
            const bool open = mSession.receive();
            for (std::string l; mSession.next(&l);) line(l);
            const wingsi::Box dirty = mSession.takeDirty();
            if (mOn && mSession.pixels() && !dirty.empty()) {
                wingsi::screen::draw(mSession.pixels(), mSession.width(), mSession.height(),
                                     mSession.stride(), dirty);
                if (!mPictured) {
                    mPictured = true;
                    activity();
                    SetProperty("service.bootanim.exit", "1");
                    SetProperty("wingsi.boot.ok", "windows");  // init may count the boot
                    ALOGI("Windows is on the screen, %dx%d", mSession.width(), mSession.height());
                }
            }
            if (!open) {
                ALOGI("the session closed the connection");
                mSession.close();
                mTouch->cancel();
                mAwake = false;
                mPictured = false;  // the screen stays on until there is a new picture
                activity();
                mRetry = now() + 200;
                setPower(true);
            }
        }
        const int64_t t = now();
        if (mVolumeUp > 0 && t - mVolumeUp >= kKeyboardHoldMs) {
            mVolumeUp = -1;
            mSession.send("r\tosk.exe");
        }
        if (mOn && mTimeout && !mAwake && mPictured && t - mActive >= mTimeout) setPower(false);
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && !strcmp(argv[1], "--print-size")) {
        wingsi::screen::Mode m;
        if (!wingsi::screen::mode(&m)) return 1;
        m = windowsSize(m);
        printf("%dx%d\n", m.width, m.height);
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--print-dpi")) {
        printf("%d\n", dpi());
        return 0;
    }
    return Host().run();
}
