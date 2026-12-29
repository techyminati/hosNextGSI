// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's native/screen.cc and app/src/main/java/moe/n4tsu/ash/Main.java.
//
// hosnext-display: HarmonyOS on the phone's own screen, with no Android framework. HarmonyOS'
// drivers connect to it for memory, pictures, sound and video, and it gives HarmonyOS the screen's
// touches, the buttons, and a keyboard and a mouse that are plugged in.
//
//   hosnext-display                 as init starts it
//   hosnext-display --print-size    the screen as HarmonyOS is to have it, WIDTHxHEIGHT
//   hosnext-display --print-dpi     Android's density
//   hosnext-display --print-ppi     and the panel's pixels per inch
//
// Properties: persist.hosnext.system (phone or pc), .rotation (0, 90, 180 or 270, clockwise) and
// .brightness (1 to 100).
#define LOG_TAG "hosnext-display"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <android-base/properties.h>
#include <log/log.h>

#include "buffers.h"
#include "guestinput.h"
#include "input.h"
#include "media.h"
#include "screen.h"
#include "wire.h"

using android::base::GetIntProperty;
using android::base::GetProperty;
using android::base::SetProperty;

namespace hosnext {
namespace {

constexpr uid_t kUid = 2900;        // HarmonyOS' user
constexpr int kLookMs = 200;        // how often the arena is looked at
constexpr int kNewDeviceMs = 1200;  // HarmonyOS drops what a device says before it has looked at it
constexpr int kPowerHoldMs = 10000;

int64_t nanoseconds() {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

int64_t now() {
    return nanoseconds() / 1000000;
}

bool pc() {
    return GetProperty("persist.hosnext.system", "") == "pc";
}

int density() {
    return GetIntProperty("ro.sf.lcd_density", 420);
}

// How the picture lies on the panel. A computer's screen is wider than high.
Viewport viewport(const screen::Mode& m) {
    const int chosen = GetIntProperty("persist.hosnext.rotation", -1);
    Viewport v;
    v.fit(m.width, m.height, chosen >= 0 ? chosen : pc() && m.height > m.width ? 90 : 0);
    return v;
}

// What the connections' threads share.
struct Shared {
    Buffers buffers;
    Viewport view;
    int hz = 60;
    std::atomic<bool> off = false;  // HarmonyOS has switched its screen off
    std::atomic<bool> pictured = false;
    std::mutex lock;  // of the socket of the display driver
    int compositor = -1;

    void tell(u32 type, u64 seq, int flags = MSG_NOSIGNAL) {
        std::lock_guard guard(lock);
        if (compositor < 0) return;
        DMsg m;
        memset(&m, 0, D_HEAD);
        m.type = type;
        m.seq = seq;
        sendMessage(compositor, m, D_HEAD, -1, flags);
    }
} gShared;

void show(DMsg& m, const int* fds, int count) {
    // The picture goes to Android only when the GPU has finished it: with the fence alone the panel
    // showed pictures that were still being drawn.
    for (int i = 0; i < count; i++) {
        pollfd p{fds[i], POLLIN, 0};
        poll(&p, 1, 1000);
    }
    const u64 seq = m.seq;
    screen::show(m, gShared.buffers, [seq] { gShared.tell(D_DONE, seq); });
    if (!gShared.pictured.exchange(true)) {
        SetProperty("service.bootanim.exit", "1");
        SetProperty("hosnext.boot.ok", "harmony");  // init may count the boot
        ALOGI("HarmonyOS is on the screen, %u layers", m.n);
    }
}

// One connection of HarmonyOS' drivers, on a thread of its own.
void serve(int s) {
    DMsg m;
    std::unique_ptr<Sound> sound;
    constexpr int kFiles = D_MAXL + 1;
    int fds[kFiles];
    for (bool over = false; !over;) {
        const int n = receiveMessage(s, &m, fds, kFiles);
        if (n < 0) break;
        switch (m.type) {
        case D_ALLOC: gShared.buffers.allocate(s, m); break;
        case D_PLAIN: Buffers::plain(s, m); break;
        case D_FREE: gShared.buffers.free(m.seq); break;
        case D_SHOW: show(m, fds, n); break;
        case D_POWER:
            gShared.off = m.n != 0;
            screen::power(m.n == 0);
            ALOGI("HarmonyOS' screen: %s", m.n ? "off" : "on");
            break;
        case D_LIGHT: screen::brightness(float(m.n) / 255.f); break;
        case D_AUDIO:
        case D_MIC:
            sound.reset();
            sound = Sound::open(s, m);
            break;
        case D_VIDEO:
            serveVideo(s, m, n ? fds[0] : -1);
            over = true;
            break;
        case D_VIBRATOR:
            serveVibrator(s);
            over = true;
            break;
        case D_CAMERA: over = true; break;  // there is no camera yet
        case D_DISPLAY: {
            m.type = D_HELLO;
            m.w = gShared.view.width;
            m.h = gShared.view.height;
            m.hz = gShared.hz;
            m.dpi = density();
            sendMessage(s, m, D_HEAD);
            setpriority(PRIO_PROCESS, 0, -8);
            std::lock_guard guard(gShared.lock);
            gShared.compositor = s;
            ALOGI("display driver connected: %dx%d %d Hz", m.w, m.h, m.hz);
            break;
        }
        }
        for (int i = 0; i < n; i++) close(fds[i]);
    }
    {
        std::lock_guard guard(gShared.lock);
        if (gShared.compositor == s) {
            // HarmonyOS has ended, maybe in the dark and while it buzzed.
            gShared.compositor = -1;
            gShared.off = false;
            screen::power(true);
            stopVibrator();
        }
    }
    close(s);
}

void accepts(int listener) {
    for (;;) {
        const int s = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (s < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno == EMFILE || errno == ENFILE) {
                usleep(10000);
                continue;
            }
            break;  // shut down: there is a new run
        }
        ucred who{};
        socklen_t length = sizeof who;
        if (getsockopt(s, SOL_SOCKET, SO_PEERCRED, &who, &length) ||
            (who.uid != kUid && who.uid != 0)) {
            close(s);
            continue;
        }
        std::thread(serve, s).detach();
    }
    close(listener);
}

// The address the runtime makes of MSHDISP, with the number of this run of HarmonyOS in it.
int listenFor(const char* digits) {
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    const int name = snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "m%.8s%s", digits, MSHDISP);
    const int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    if (bind(s, reinterpret_cast<sockaddr*>(&a),
             socklen_t(offsetof(sockaddr_un, sun_path) + 1 + name)) ||
        listen(s, 64)) {
        ALOGE("listen: %s", strerror(errno));
        close(s);
        return -1;
    }
    return s;
}

class Host {
public:
    int run();

private:
    // Touches, the buttons, a keyboard, a mouse: event0 to event3.
    static constexpr int kTouch = 0, kButtons = 1, kKeyboard = 2, kMouse = 3, kDevices = 4;

    void look();  // for a new run of HarmonyOS
    void forget();
    void key(int code, bool down);
    void mouse(int dx, int dy, int buttons, int wheel, int sideways);
    void devices(bool keyboard, bool mouse);
    void open(int n);
    void plug(int n, bool yes);
    void send(int n, const std::vector<Triple>& events);  // to /dev/input/eventN
    void write(int n, const std::vector<GuestEvent>& packet);
    void flush();  // what waited for a new device
    int wait() const;

    std::string mRoot;  // HarmonyOS' "/"
    int mPipes[kDevices] = {-1, -1, -1, -1};
    int64_t mReady[kDevices] = {};
    std::vector<std::vector<GuestEvent>> mWaiting[kDevices];
    bool mKeyboard = false, mMouse = false;  // plugged into the phone
    std::unique_ptr<Input> mInput;
    GuestTouch mFingers;
    std::set<int> mHeld;  // of the keyboard
    int mButtons = 0;
    uint64_t mMagic = 0;  // of HarmonyOS' run
    int mListener = -1;
    int64_t mPower = 0;  // since when the power key is held, 0: it is not
};

void Host::look() {
    uint64_t magic = 0;
    const int arena =
            ::open((mRoot + "/../run/arena").c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (arena < 0) return;
    const bool read = pread(arena, &magic, sizeof magic, 0) == sizeof magic;
    close(arena);
    if (!read || !magic || magic == mMagic) return;
    forget();
    char digits[17];
    snprintf(digits, sizeof digits, "%016" PRIx64, magic);
    mListener = listenFor(digits);
    if (mListener < 0) return;  // try again
    mMagic = magic;
    std::thread(accepts, mListener).detach();
    open(kTouch);
    open(kButtons);
    devices(mKeyboard, mMouse);
    SetProperty("hosnext.display", digits);  // hosnext-boot goes on
}

// Nobody of the last run will ask for anything again. Its last picture stays until the new one.
void Host::forget() {
    if (!mMagic) return;
    mMagic = 0;
    if (mListener >= 0) shutdown(mListener, SHUT_RDWR);  // its thread closes it
    mListener = -1;
    plug(kKeyboard, false);
    plug(kMouse, false);
    for (int n : {kTouch, kButtons}) {
        if (mPipes[n] >= 0) close(mPipes[n]);
        mPipes[n] = -1;
    }
    mFingers = {};
    stopVibrator();
    screen::forget(gShared.buffers);
    gShared.buffers.forget();
    gShared.off = false;
    gShared.pictured = false;
    screen::power(true);
}

void Host::open(int n) {
    const std::string path = mRoot + "/dev/input/event" + std::to_string(n);
    mPipes[n] = ::open(path.c_str(), O_RDWR | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (mPipes[n] < 0) ALOGW("%s: %s", path.c_str(), strerror(errno));
}

void Host::write(int n, const std::vector<GuestEvent>& p) {
    if (::write(mPipes[n], p.data(), p.size() * sizeof p[0]) < 0) {
        ALOGW("event%d: %s", n, strerror(errno));
    }
}

void Host::send(int n, const std::vector<Triple>& events) {
    if (mPipes[n] < 0 || events.empty()) return;
    std::vector<GuestEvent> p = packet(events, nanoseconds());
    if (now() < mReady[n]) mWaiting[n].push_back(std::move(p));
    else write(n, p);
}

void Host::flush() {
    for (int n = 0; n < kDevices; n++) {
        if (now() < mReady[n]) continue;
        for (const auto& p : mWaiting[n]) write(n, p);
        mWaiting[n].clear();
    }
}

void Host::plug(int n, bool yes) {
    if (yes == (mPipes[n] >= 0)) return;
    mWaiting[n].clear();
    if (n == kKeyboard) mHeld.clear();
    else mButtons = 0;
    if (!yes) {
        close(mPipes[n]);
        mPipes[n] = -1;
        removeDevice(mRoot, n);
        return;
    }
    const bool made =
            n == kKeyboard
                    ? makeDevice(mRoot, n, "msh keyboard",
                                 "PROP=0\nEV=100003\nKEY=1ffffffffffffff ffffffffffffffff "
                                 "ffffffffffffffff fffffffffffffffe\n",
                                 kUid)
                    : makeDevice(mRoot, n, "msh mouse",
                                 "PROP=0\nEV=7\nKEY=1f0000 0 0 0 0\nREL=1943\n", kUid);
    if (!made) {
        ALOGW("event%d: cannot make it: %s", n, strerror(errno));
        return;
    }
    open(n);
    mReady[n] = now() + kNewDeviceMs;
}

void Host::devices(bool keyboard, bool mouse) {
    mKeyboard = keyboard;
    mMouse = mouse;
    if (!mMagic) return;  // no HarmonyOS to have them yet
    plug(kKeyboard, keyboard);
    plug(kMouse, mouse);
}

void Host::key(int code, bool down) {
    if (code == KEY_WAKEUP) code = KEY_POWER;
    // What these do, and whether the screen goes off or on, is HarmonyOS' to say.
    if (code == KEY_POWER || code == KEY_MUTE || code == KEY_VOLUMEDOWN || code == KEY_VOLUMEUP) {
        if (code == KEY_POWER) mPower = !down ? 0 : mPower ? mPower : now();
        send(kButtons, {{EV_KEY, code, down}});
        return;
    }
    // A key that repeats is not told again: HarmonyOS repeats it itself.
    if (down ? mHeld.insert(code).second : mHeld.erase(code) > 0) {
        send(kKeyboard, {{EV_KEY, code, down}});
    }
}

void Host::mouse(int dx, int dy, int buttons, int wheel, int sideways) {
    std::vector<Triple> events;
    gShared.view.motion(&dx, &dy);
    if (dx) events.push_back({EV_REL, REL_X, dx});
    if (dy) events.push_back({EV_REL, REL_Y, dy});
    if (wheel) {
        events.push_back({EV_REL, REL_WHEEL, wheel});
        events.push_back({EV_REL, REL_WHEEL_HI_RES, wheel * 120});
    }
    if (sideways) {
        events.push_back({EV_REL, REL_HWHEEL, sideways});
        events.push_back({EV_REL, REL_HWHEEL_HI_RES, sideways * 120});
    }
    for (int i = 0; i < 3; i++) {
        if ((buttons ^ mButtons) >> i & 1) {
            events.push_back({EV_KEY, BTN_LEFT + i, buttons >> i & 1});
        }
    }
    mButtons = buttons;
    send(kMouse, events);
}

int Host::wait() const {
    const int64_t t = now();
    int64_t due = t + kLookMs;
    for (int n = 0; n < kDevices; n++) {
        if (!mWaiting[n].empty()) due = std::min(due, mReady[n]);
    }
    if (mPower) due = std::min(due, mPower + kPowerHoldMs);
    return int(std::max<int64_t>(due - t, 0));
}

int Host::run() {
    // Blocked before any thread starts: the loop takes them, and leaves the panel on.
    sigset_t ends;
    sigemptyset(&ends);
    sigaddset(&ends, SIGTERM);
    sigaddset(&ends, SIGINT);
    sigprocmask(SIG_BLOCK, &ends, nullptr);
    const int signals = signalfd(-1, &ends, SFD_CLOEXEC);
    signal(SIGPIPE, SIG_IGN);

    mRoot = std::string("/data/hosnext/") + (pc() ? "pc" : "phone") + "/root";
    screen::Mode mode;
    if (!screen::mode(&mode)) {
        ALOGE("there is no screen");
        return 1;
    }
    gShared.view = viewport(mode);
    gShared.hz = mode.hz > 0 ? mode.hz : 60;
    if (!screen::open(gShared.view)) {
        ALOGE("cannot set up the screen");
        return 1;
    }
    screen::power(true);
    screen::brightness(
            float(std::clamp(GetIntProperty("persist.hosnext.brightness", 60), 1, 100)) / 100.f);
    // A beat that finds no room is dropped, nothing may wait behind it.
    screen::beats([](int64_t t) {
        if (!gShared.off) gShared.tell(D_VSYNC, u64(t), MSG_DONTWAIT | MSG_NOSIGNAL);
    });

    mInput = std::make_unique<Input>(InputEvents{
            [this](int id, bool down, float u, float v) {
                int x, y;
                gShared.view.touch(u, v, &x, &y);
                // A finger that lands on a dark screen is none.
                mFingers.set(id, down && !gShared.off, x, y);
            },
            [this] {
                mFingers.liftAll();
                send(kTouch, mFingers.take());
            },
            [this](int code, bool down) { key(code, down); },
            [this](int dx, int dy, int b, int w, int h) { mouse(dx, dy, b, w, h); },
            [this] { send(kTouch, mFingers.take()); },
            [this](bool keyboard, bool mouse) { devices(keyboard, mouse); }});
    mInput->start();

    std::vector<pollfd> fds;
    for (;;) {
        look();
        fds.assign({{signals, POLLIN, 0}});
        mInput->poll(&fds);
        if (::poll(fds.data(), fds.size(), wait()) < 0) continue;
        if (fds[0].revents) {
            screen::power(true);  // never left dark with nobody to say otherwise
            _exit(0);             // the other threads are still at work
        }
        mInput->handle(fds.data() + 1, fds.size() - 1);
        flush();
        if (mPower && now() - mPower >= kPowerHoldMs) {
            mPower = 0;
            ALOGI("the power key is held: restarting");
            SetProperty("sys.powerctl", "reboot");
        }
    }
}

}  // namespace
}  // namespace hosnext

int main(int argc, char** argv) {
    using namespace hosnext;
    if (argc == 2 && !strcmp(argv[1], "--print-dpi")) {
        printf("%d\n", density());
        return 0;
    }
    const bool size = argc == 2 && !strcmp(argv[1], "--print-size");
    if (size || (argc == 2 && !strcmp(argv[1], "--print-ppi"))) {
        screen::Mode m;
        if (!screen::mode(&m)) return 1;
        const Viewport v = viewport(m);
        if (size) printf("%dx%d\n", v.width, v.height);
        else printf("%d\n", m.ppi > 0 ? m.ppi : density());
        return 0;
    }
    return Host().run();
}
