// SPDX-License-Identifier: GPL-3.0-or-later
//
// hosnext-display: Windows on the phone's own screen, with no Android framework. It does what
// PocketNT's app does for its desktop (Link.java, Session.java, PanelView.java): it shows the
// picture of PocketNT's session, gives it touches, keys, a mouse and the battery, and starts its
// shell. The power key turns the screen off and on.
//
// Windows 10 Mobile runs on WinDroid's kernel, a modified PocketNT with the same session
// (persist.hosnext.system=mobile, which HosNextGSI Recovery sets). It has a shell of its own, takes the
// fingers themselves, and is drawn in one size only (phone.h). Its sound is played here
// (speaker.h). The power key, held for three seconds, shuts it down.
//
//   hosnext-display                 as init starts it
//   hosnext-display --print-size    the screen as Windows is to have it, WIDTHxHEIGHT
//   hosnext-display --print-dpi     and its DPI
//
// Properties: persist.hosnext.rotation (0, 90, 180 or 270, clockwise), .dpi (96 to 480),
// .brightness (1 to 100), .screen_timeout (seconds without input until the screen goes off, 0
// never), .theme (dark or light).
#define LOG_TAG "hosnext-display"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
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
#include "phone.h"
#include "screen.h"
#include "session.h"
#include "speaker.h"
#include "touch.h"

using android::base::GetIntProperty;
using android::base::GetProperty;
using android::base::SetProperty;

namespace {

constexpr char kSession[] = "hosnext.session";  // pocketnt --session (rootdir/hosnext-boot.sh)
constexpr uid_t kUid = 2900;                   // its user (rootdir/init.hosnext.rc)
constexpr int kKeyboardHoldMs = 1000;
constexpr int kPowerHoldMs = 3000;  // Windows 10 Mobile only: Windows 11 has it in Start
constexpr int kMouseFinger = 9;

int64_t now() {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

int rotation() {
    const int r = GetIntProperty("persist.hosnext.rotation", 0);
    return r == 90 || r == 180 || r == 270 ? r : 0;
}

// As the app sizes Windows on a phone: PanelActivity's density / 1.4.
int dpi() {
    const int chosen = GetIntProperty("persist.hosnext.dpi", 0);
    if (chosen >= 96 && chosen <= 480) return chosen;
    const int density = GetIntProperty("ro.sf.lcd_density", 420);
    return std::clamp(density * 96 / 224, 96, 480);
}

hosnext::screen::Mode windowsSize(hosnext::screen::Mode m) {
    if (rotation() % 180) std::swap(m.width, m.height);
    return m;
}

// The network interface that is in use, Wi-Fi's first, and all addresses in one text; both empty
// without one.
void network(std::string* interface, std::string* addresses) {
    ifaddrs* all = nullptr;
    if (getifaddrs(&all) != 0) return;
    for (const ifaddrs* i = all; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || (i->ifa_flags & IFF_LOOPBACK) ||
            !(i->ifa_flags & IFF_RUNNING)) {
            continue;
        }
        char text[INET_ADDRSTRLEN] = "";
        inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(i->ifa_addr)->sin_addr, text,
                  sizeof text);
        *addresses += std::string(i->ifa_name) + "=" + text + " ";
        if (interface->empty() || !strncmp(i->ifa_name, "wlan", 4)) *interface = i->ifa_name;
    }
    freeifaddrs(all);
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
    void phone();  // what Windows 10 Mobile is told
    void show(bool seen);  // the size Windows is to have; it draws nothing while nobody sees it
    void fingers(const std::string& line) { if (!line.empty()) mSession.send(line); }
    int wait();  // until something is due, in milliseconds

    hosnext::Session mSession;
    std::unique_ptr<hosnext::Touch> mTouch;
    std::unique_ptr<hosnext::Input> mInput;
    hosnext::screen::Mode mSize;
    bool mOn = true, mAwake = false, mPictured = false;
    int mTimeout = 0;         // ms
    int64_t mActive = 0, mRetry = 0, mBatteryAt = 0;
    int mBattery = -1;
    int mX = 0, mY = 0;       // the mouse
    int mButtons = 0;
    bool mPointer = false;
    hosnext::Box mClip;
    int64_t mVolumeUp = 0;    // since when it is held, 0: it is not, or has done its work
    // Windows 10 Mobile's.
    bool mMobile = false;
    hosnext::Fingers mFingers;
    hosnext::Speaker mSpeaker;
    int64_t mPower = 0;       // as mVolumeUp
    bool mPowerDown = false;
    std::string mBatteryLine, mZone, mAddresses = "?";
    int mChange = 0;
};

void Host::connect() {
    if (mSession.fd() >= 0 || now() < mRetry) return;
    mRetry = now() + 200;
    if (!mSession.open(kSession, kUid)) return;
    ALOGI("connected to the session");
    mBattery = -1, mBatteryAt = 0;
    mClip = {};
    mButtons = 0;
    SetProperty("hosnext.bye", "");
    mMobile = GetProperty("persist.hosnext.system", "") == "mobile";
    hosnext::screen::keepShape(mMobile);
    mSize = mMobile ? hosnext::screen::Mode{hosnext::kPhoneWidth, hosnext::kPhoneHeight}
                    : windowsSize(hosnext::screen::size());
    mX = mSize.width / 2, mY = mSize.height / 2;
    show(mOn);
    if (mMobile) {
        mFingers = {};
        mBatteryLine = mZone = "", mAddresses = "?";
        return;  // it starts its shell itself
    }
    // The shell is started once for each session, though this may have started again since.
    const std::string pid = GetProperty("init.svc_debug_pid.hosnext-kernel", "");
    if (!pid.empty() && GetProperty("hosnext.shell", "") == pid) return;
    const std::string theme = GetProperty("persist.hosnext.theme", "") == "dark" ? "dark" : "light";
    mSession.send("r\tpntshell.exe\tedge\t0\t" + theme);
    SetProperty("hosnext.shell", pid);
}

void Host::show(bool seen) {
    mSession.send(seen ? "z " + std::to_string(mSize.width) + " " + std::to_string(mSize.height)
                       : "z 0 0");
    if (seen) mSession.send("f");
}

void Host::line(const std::string& l) {
    int a = 0, b = 0, c = 0, d = 0;
    if (mMobile) {
        // The other lines are of the camera, Wi-Fi's list, colours, and a desktop's.
        if (sscanf(l.c_str(), "x %d", &a) != 1) return;
        ALOGI("Windows has ended, %s", a ? "to start again" : "and is shut down");
        // It says the same of a restart that is asked for and of the end of a process that it
        // cannot do without: hosnext-watch counts these, but allows more of them.
        SetProperty("hosnext.bye", a ? "again" : "shutdown");
        return;
    }
    if (sscanf(l.c_str(), "g %d", &a) == 1) {
        mTouch->kind(a);
    } else if (sscanf(l.c_str(), "k %d %d %d %d", &a, &b, &c, &d) == 4) {
        mClip = {a, b, c, d};
    } else if (sscanf(l.c_str(), "c %d %d", &a, &b) == 2) {
        // Where a program or a finger has put it: the mouse goes on from there.
        mX = a, mY = b;
        if (mPointer) hosnext::screen::pointer(true, mX, mY, mSession.width(), mSession.height());
    } else if (sscanf(l.c_str(), "y %d", &a) == 1) {
        mAwake = a != 0;
        activity();
    } else if (sscanf(l.c_str(), "x %d", &a) == 1) {
        ALOGI("Windows has ended, %s", a ? "to start again" : "and is shut down");
        SetProperty("hosnext.bye", a ? "restart" : "shutdown");  // hosnext-watch
    } else if (l.rfind("s ", 0) == 0) {
        ALOGI("not here, there is no Android to do it: %s", l.substr(2, l.find(' ', 2) - 2).c_str());
    }
}

void Host::finger(int id, bool down, float u, float v) {
    activity();
    if (!mOn) return;
    if (mPointer) {
        mPointer = false;
        hosnext::screen::pointer(false, 0, 0, mSize.width, mSize.height);
    }
    int x, y;
    const bool pictured = mSession.pixels() != nullptr;
    hosnext::screen::toPicture(u, v, pictured ? mSession.width() : mSize.width,
                              pictured ? mSession.height() : mSize.height, &x, &y);
    if (mMobile) {
        fingers(mFingers.set(id, down, x, y, now()));
    } else if (!down) {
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
        if (down && mPowerDown) return;  // a key that repeats
        mPowerDown = down;
        if (down) setPower(!mOn);
        mPower = down && mMobile ? now() : 0;
        return;
    }
    if (code == KEY_WAKEUP) {
        if (down) setPower(true);
        return;
    }
    // Held, Volume Up brings Windows' own on-screen keyboard: a phone has no other.
    if (code == KEY_VOLUMEUP && mOn && !mMobile) {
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
    const int vk = hosnext::virtualKey(code);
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
    hosnext::Box in = mClip.within(width, height);
    if (in.empty()) in = {0, 0, width, height};
    // As fast at every DPI.
    const float speed = mMobile ? 2.f : std::max(1.f, dpi() / 96.f);
    mX = std::clamp(mX + int(float(dx) * speed), in.left, in.right - 1);
    mY = std::clamp(mY + int(float(dy) * speed), in.top, in.bottom - 1);
    if (mMobile) {
        // A phone's Windows has no mouse: the left button is a finger.
        if ((buttons | mButtons) & 1) {
            fingers(mFingers.set(kMouseFinger, buttons & 1, mX, mY, now()));
        }
        mButtons = buttons;
        mPointer = true;
        hosnext::screen::pointer(true, mX, mY, width, height);
        return;
    }
    if (dx || dy || buttons != mButtons) {
        char s[96];
        snprintf(s, sizeof s, "m %d %d %d %d %d", mX, mY, buttons, dx, dy);
        mSession.send(s);
        mButtons = buttons;
    }
    if (wheel) mSession.send("w " + std::to_string(wheel * 120));
    if (sideways) mSession.send("h " + std::to_string(sideways * 120));
    mPointer = true;
    hosnext::screen::pointer(true, mX, mY, width, height);
}

void Host::setPower(bool on) {
    if (on == mOn) return;
    mOn = on;
    activity();
    if (mMobile) fingers(mFingers.cancel(now()));
    else mTouch->cancel();
    if (!on) show(false);
    hosnext::screen::power(on);
    if (on) show(true);
    SetProperty("hosnext.screen", on ? "1" : "0");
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
    status = android::base::Trim(status);
    const int percent = capacity.empty() ? -1 : atoi(capacity.c_str());
    if (mMobile) {
        const std::string l = hosnext::batteryLine(percent, status, atoi(online.c_str()) > 0);
        if (l != mBatteryLine) mSession.send(l);
        mBatteryLine = l;
        phone();
        return;
    }
    const int state = hosnext::batteryState(percent, status, atoi(online.c_str()) > 0);
    if (state == mBattery) return;
    mBattery = state;
    mSession.send("B " + std::to_string(state));
}

void Host::phone() {
    std::string interface, addresses;
    network(&interface, &addresses);
    if (addresses != mAddresses) mSession.send(hosnext::networkLine(interface, ++mChange));
    mAddresses = addresses;
    const std::string zone = GetProperty("persist.sys.timezone", "");
    if (!zone.empty() && zone != mZone) mSession.send("Z " + zone);
    mZone = zone;
    // Wi-Fi may have come up only now: sooner than the battery asks for.
    mBatteryAt = std::min(mBatteryAt, now() + 5000);
}

int Host::wait() {
    const int64_t t = now();
    int64_t due = mSession.fd() < 0 ? mRetry : mBatteryAt;
    if (const int left = mTouch->tick(t); left >= 0) due = std::min(due, t + left);
    if (mVolumeUp > 0) due = std::min(due, mVolumeUp + kKeyboardHoldMs);
    if (mPower > 0) due = std::min(due, mPower + kPowerHoldMs);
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

    if (!hosnext::screen::open(rotation())) {
        ALOGE("cannot set up the screen");
        return 1;
    }
    mSize = windowsSize(hosnext::screen::size());
    mX = mSize.width / 2, mY = mSize.height / 2;
    mTimeout = std::clamp(GetIntProperty("persist.hosnext.screen_timeout", 300), 0, 86400) * 1000;
    hosnext::screen::power(true);
    hosnext::screen::brightness(
            float(std::clamp(GetIntProperty("persist.hosnext.brightness", 60), 1, 100)) / 100.f);
    SetProperty("hosnext.screen", "1");
    activity();

    const int d = dpi();
    mTouch = std::make_unique<hosnext::Touch>(std::max(6, d / 12), std::max(20, d / 2),
                                             [this](const std::string& s) { mSession.send(s); });
    mInput = std::make_unique<hosnext::Input>(hosnext::InputEvents{
            [this](int id, bool down, float u, float v) { finger(id, down, u, v); },
            [this] {
                if (mMobile) fingers(mFingers.cancel(now()));
                else mTouch->cancel();
            },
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
            hosnext::screen::power(true);  // never left dark with nobody to say otherwise
            return 0;
        }
        // Input first: what it leads to is then in the picture sooner.
        mInput->handle(fds.data() + 2, fds.size() - 2);
        if (fds[1].revents) {
            const bool open = mSession.receive();
            for (std::string l; mSession.next(&l);) line(l);
            if (const int sound = mSession.takeSound(); sound >= 0) mSpeaker.open(sound);
            const hosnext::Box dirty = mSession.takeDirty();
            if (mOn && mSession.pixels() && !dirty.empty()) {
                hosnext::screen::draw(mSession.pixels(), mSession.width(), mSession.height(),
                                     mSession.stride(), dirty);
                if (!mPictured) {
                    mPictured = true;
                    activity();
                    SetProperty("service.bootanim.exit", "1");
                    SetProperty("hosnext.boot.ok", "windows");  // init may count the boot
                    ALOGI("Windows is on the screen, %dx%d", mSession.width(), mSession.height());
                }
            }
            if (!open) {
                ALOGI("the session closed the connection");
                mSession.close();
                mSpeaker.close();
                mTouch->cancel();
                mFingers = {};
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
        if (mPower > 0 && t - mPower >= kPowerHoldMs) {
            mPower = 0;
            ALOGI("the power key is held: Windows shuts down");
            setPower(true);
            mSession.send("X");
        }
        if (mOn && mTimeout && !mAwake && mPictured && t - mActive >= mTimeout) setPower(false);
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && !strcmp(argv[1], "--print-size")) {
        hosnext::screen::Mode m;
        if (!hosnext::screen::mode(&m)) return 1;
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
