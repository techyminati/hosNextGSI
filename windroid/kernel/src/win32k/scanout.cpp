// The display as the graphics kernel offers it to the window manager: one source with one picture, which a present
// with the flag Flip changes, and a vertical blank 60 times a second.
//
// There is no picture to exchange: the frame buffer is the one that the app shows (host.hpp). A flip copies the parts
// that are new, so that the buffer it came from is free again when the present returns.
#include <sys/mman.h>
#include <sys/resource.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdlib>
#include <mutex>
#include <thread>

#include "../boot.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "dxgk.hpp"
#include "host.hpp"
#include "session.hpp"
#include "win32k.hpp"
#include "window.hpp"

namespace pn::win32k {

using namespace dxgk;

namespace {

u32* frame_buffer() {
    static u8* at = [] {
        void* p = mmap(nullptr, kFrameSize, PROT_READ | PROT_WRITE, MAP_SHARED, kFrameFd, 0);
        if (p == MAP_FAILED) fatal("cannot map the frame buffer");
        return static_cast<u8*>(p);
    }();
    return reinterpret_cast<u32*>(at + kFrameHeader);
}

// The refreshes of the display are counted by the performance counter: 60 a second, number n at time_of(n).
constexpr u64 kSecond = 10'000'000, kRate = 60;
u32 refresh_at(u64 t) { return static_cast<u32>(t * kRate / kSecond); }
u64 time_of(u64 n) { return (n * kSecond + kRate - 1) / kRate; }

// The vertical blank as an event of this process. The window manager says with SetSyncRefreshCountWaitTarget for which
// refresh it waits, and is woken at that one. Until it does so for the first time there is an event for each.
struct Clock {
    std::mutex mu;
    std::condition_variable cv;
    std::shared_ptr<pn::Event> event = std::make_shared<pn::Event>(false, false);
    u32 target = 0;
    bool targets = false, waited_for = true;

    // From here on under mu.
    // Flips that wait for their refresh, and the last one that had it: {present count, refresh, time}.
    struct Shown {
        u32 count = 0, refresh = 0;
        u64 time = 0;
    } shown;
    std::vector<Shown> coming;
    void go_on(u32 now) {
        while (!coming.empty() && static_cast<i32>(now - coming.front().refresh) >= 0) {
            shown = coming.front();
            coming.erase(coming.begin());
        }
    }

    [[noreturn]] void run() {
        block_signals();
        std::unique_lock lk(mu);
        for (;;) {
            if (!waited_for) {
                cv.wait(lk);
                continue;
            }
            u64 now = interrupt_time_100ns();
            u32 refresh = refresh_at(now), wanted = targets ? target : refresh + 1;
            if (targets && static_cast<i32>(refresh - wanted) >= 0) {
                waited_for = false;
                lk.unlock();
                {
                    std::lock_guard all_waits(wait_mutex());
                    event->set(true);
                }
                lk.lock();
                continue;
            }
            u64 at = time_of(now * kRate / kSecond + (wanted - refresh));
            bool changed = cv.wait_for(lk, std::chrono::nanoseconds((at - now) * 100)) == std::cv_status::no_timeout;
            if (targets || changed) continue;
            lk.unlock();
            {
                std::lock_guard all_waits(wait_mutex());
                event->set(true);
            }
            lk.lock();
        }
    }
};
Clock& display_clock() {
    static Clock* clock = [] {
        auto* c = new Clock;
        std::thread([c] { c->run(); }).detach();
        return c;
    }();
    return *clock;
}

// POCKETNT_FLIPSTATS=1: every two seconds a line about the flips of that time, for measuring what composing costs:
// how many, the time between them, how many pixels changed, the time copying took, and the processor time of the whole
// process (all threads: the compositor and WARP).
struct FlipStats {
    bool on = std::getenv("POCKETNT_FLIPSTATS") != nullptr;
    std::mutex mu;
    u64 begin = 0, last = 0, longest = 0, copying = 0, pixels = 0, cpu = 0;
    u32 n = 0;
    static u64 cpu_now() {
        rusage u{};
        getrusage(RUSAGE_SELF, &u);
        return (u64(u.ru_utime.tv_sec) + u64(u.ru_stime.tv_sec)) * 1000000 + u64(u.ru_utime.tv_usec) + u64(u.ru_stime.tv_usec);
    }
    void add(u64 start, u64 end, u64 changed, size_t parts, Rect all) {
        std::lock_guard lk(mu);
        if (!begin) {
            begin = last = end;
            cpu = cpu_now();
            return;
        }
        ++n;
        longest = std::max(longest, end - last);
        last = end;
        copying += end - start;
        pixels += changed;
        if (end - begin < 2 * kSecond) return;
        u64 c = cpu_now(), span = end - begin;
        logf("[scanout] %.1f s: %u flips (%.1f/s), %.1f ms apart on average, at most %.1f ms; %.2f Mpixels changed and %.2f ms "
             "copying per flip; processor %.0f%% (%.1f ms per flip); the last flip %zu parts in %d,%d,%d,%d",
             span / 1e7, n, n * 1e7 / span, span / 1e4 / n, longest / 1e4, pixels / 1e6 / n, copying / 1e4 / n,
             (c - cpu) * 100.0 / (span / 10.0), (c - cpu) / 1e3 / n, parts, all.left, all.top, all.right, all.bottom);
        begin = end, cpu = c, n = 0, longest = copying = pixels = 0;
    }
};
FlipStats& flip_stats() {
    static FlipStats s;
    return s;
}

}  // namespace

bool flip(const u8* pixels, u32 pitch, i32 w, i32 h, const std::vector<Rect>& parts, bool rgba, u32 count) {
    if (w != screen_w() || h != screen_h()) {
        PN_INFO("[display] a picture of %dx%d for a screen of %dx%d", w, h, screen_w(), screen_h());
        return false;
    }
    u32* to = frame_buffer();
    u64 started = flip_stats().on ? interrupt_time_100ns() : 0, changed = 0;
    Rect all;
    for (Rect r : parts) {
        r = intersect(r, Rect{0, 0, w, h});
        if (r.empty()) continue;
        all = unite(all, r);
        changed += u64(r.right - r.left) * u64(r.bottom - r.top);
        for (i32 y = r.top; y < r.bottom; ++y) {
            const u32* in = reinterpret_cast<const u32*>(pixels + u64(y) * pitch);
            u32* out = to + size_t(y) * size_t(w);
            if (!rgba) std::copy(in + r.left, in + r.right, out + r.left);
            else
                for (i32 x = r.left; x < r.right; ++x) out[x] = (in[x] & 0xFF00FF00) | (in[x] >> 16 & 0xFF) | (in[x] & 0xFF) << 16;
        }
    }
    {
        UserGuard g;
        display().dirty = unite(display().dirty, all);
        ++display().flips;
    }
    display().ev.notify_all();
    if (started) flip_stats().add(started, interrupt_time_100ns(), changed, parts.size(), all);
    auto& c = display_clock();
    std::lock_guard lk(c.mu);
    u64 now = interrupt_time_100ns();
    c.go_on(refresh_at(now));
    c.coming.push_back({count, refresh_at(now) + 1, time_of(now * kRate / kSecond + 1)});
    return true;
}

// D3DKMT_DEVICEPRESENT_STATE_DWM {source, present count@8, its refresh@0xC, its time@0x10, last refresh@0x18, its time@0x20,
// a duration of its own@0x28}
void flip_statistics(u64 at) {
    auto& c = display_clock();
    std::lock_guard lk(c.mu);
    u64 now = interrupt_time_100ns();
    u32 refresh = refresh_at(now);
    c.go_on(refresh);
    *gp<u32>(at + 8) = c.shown.count;
    *gp<u32>(at + 0xC) = c.shown.refresh;
    *gp<u64>(at + 0x10) = c.shown.time;
    *gp<u32>(at + 0x18) = refresh;
    *gp<u64>(at + 0x20) = time_of(now * kRate / kSecond);
    *gp<u32>(at + 0x28) = 0;
}

// D3DKMT_GETVERTICALBLANKEVENT {hAdapter, hDevice, source, event*@0x10}
NTSYS(NtGdiDdDDIGetDWMVerticalBlankEvent) {
    u64 p = c.arg(0);
    if (!p || !*gp<u64>(p + 0x10) || !is_adapter(*gp<u32>(p))) return st::INVALID_PARAMETER;
    *gp<u64>(*gp<u64>(p + 0x10)) = handles().insert(display_clock().event, 0x1F0003);
    return st::SUCCESS;
}
// D3DKMT_WAITFORVERTICALBLANKEVENT {hAdapter, hDevice, source}: returns at the next refresh. An app that has a thread for
// its frames waits like this (IDXGIOutput::WaitForVBlank).
NTSYS(NtGdiDdDDIWaitForVerticalBlankEvent) {
    const u64 p = c.arg(0);
    if (!p || !is_adapter(*gp<u32>(p))) return st::INVALID_PARAMETER;
    const u64 now = interrupt_time_100ns();
    std::this_thread::sleep_for(std::chrono::nanoseconds((time_of(now * kRate / kSecond + 1) - now) * 100));
    return st::SUCCESS;
}
// D3DKMT_SETSYNCREFRESHCOUNTWAITTARGET {hAdapter, hDevice, source, refresh}
NTSYS(NtGdiDdDDISetSyncRefreshCountWaitTarget) {
    u64 p = c.arg(0);
    if (!p || !is_adapter(*gp<u32>(p))) return st::INVALID_PARAMETER;
    auto& k = display_clock();
    {
        std::lock_guard all_waits(wait_mutex());
        k.event->set(false);  // left from a refresh before
    }
    {
        std::lock_guard lk(k.mu);
        k.target = *gp<u32>(p + 0xC);
        k.targets = k.waited_for = true;
    }
    k.cv.notify_one();
    return st::SUCCESS;
}

// D3DKMT_SETVIDPNSOURCEOWNER {hDevice, types*, sources*, count}, D3DKMT_CHECKVIDPNEXCLUSIVEOWNERSHIP {hAdapter, source}
// and D3DKMT_CHECKMONITORPOWERSTATE {hAdapter, source}. The window manager is the only one who takes the display, and
// the display is always on.
static NTSTATUS for_device(u64 p) { return p && find(*gp<u32>(p), Object::Device) ? st::SUCCESS : st::INVALID_PARAMETER; }
NTSYS(NtGdiDdDDISetVidPnSourceOwner) { return for_device(c.arg(0)); }
NTSYS(NtGdiDdDDISetVidPnSourceOwner1) { return for_device(c.arg(0)); }
// D3DKMT_SETDISPLAYMODE {hDevice, primary allocation, ...}: there is one mode (NtUserEnumDisplaySettings).
NTSYS(NtGdiDdDDISetDisplayMode) { return for_device(c.arg(0)); }
NTSYS(NtGdiDdDDICheckVidPnExclusiveOwnership) { return c.arg(0) && is_adapter(*gp<u32>(c.arg(0))) ? st::SUCCESS : st::INVALID_PARAMETER; }
NTSYS(NtGdiDdDDICheckMonitorPowerState) { return c.arg(0) && is_adapter(*gp<u32>(c.arg(0))) ? st::SUCCESS : st::INVALID_PARAMETER; }

// The window manager gives the display the pointer's place and picture, for a cursor that the hardware draws over the
// picture. The phone shows no pointer: taken and dropped.
NTSYS(NtHWCursorUpdatePointer) { return st::SUCCESS; }

// (process that was in front, process that is now, monitor), from the window manager. win32kmin.sys counts for how long
// each app is used, and keeps the process for IsProcessForeground, which nothing here has asked for so far. A BOOL.
NTSYS(NtCompositorNotifyForegroundChanged) { return 1; }

// {hDevice, YieldPercentage}: how much of its time slice a device gives up when it waits on the GPU. One engine, which
// nobody shares: nothing.
NTSYS(NtGdiDdDDIGetYieldPercentage) {
    if (NTSTATUS s = for_device(c.arg(0)); !nt_success(s)) return s;
    gp<u32>(c.arg(0))[1] = 0;
    return st::SUCCESS;
}

// D3DKMT_GETDISPLAYMODELIST {hAdapter, source, D3DKMT_DISPLAYMODE* list@8, count@0x10}: the panel's one mode. Without
// a list the count is told; a list that is too short gets the count and BUFFER_TOO_SMALL. D3DKMT_DISPLAYMODE (44 bytes):
// {width, height, D3DDDIFORMAT, rate, rate as a fraction, scan line order, rotation, fixed output, flags, more flags} (that
// dxgi.dll counts 44 is in its code, 0x55AD8; the last four bytes say stereo, and a program then gets no mode). It makes
// DXGI_MODE_DESC of them; UIXRender looks for the first one in B8G8R8A8_UNORM (D3DDDIFMT_A8R8G8B8), else R8G8B8A8_UNORM.
NTSYS(NtGdiDdDDIGetDisplayModeList) {
    u64 p = c.arg(0);
    if (!p || !is_adapter(*gp<u32>(p)) || gp<u32>(p)[1] != 0) return st::INVALID_PARAMETER;
    constexpr u32 kModes = 1, kA8R8G8B8 = 21, kProgressive = 1, kIdentity = 1, kValidatedAgainstMonitor = 1;
    u64 list = *gp<u64>(p + 8);
    u32& count = *gp<u32>(p + 0x10);
    if (!list) {
        count = kModes;
        return st::SUCCESS;
    }
    if (count < kModes) {
        count = kModes;
        return st::BUFFER_TOO_SMALL;
    }
    u32* m = gp<u32>(list);
    const u32 mode[11] = {u32(screen_w()), u32(screen_h()), kA8R8G8B8, u32(kRate), u32(kRate), 1, kProgressive, kIdentity, 0,
                          kValidatedAgainstMonitor, 0};
    std::copy(mode, mode + 11, m);
    count = kModes;
    return st::SUCCESS;
}

}  // namespace pn::win32k
