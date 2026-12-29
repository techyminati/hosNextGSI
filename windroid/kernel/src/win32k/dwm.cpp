// The desktop window manager's side of dwmapi.dll. Programs reach the window manager through a port,
// \Sessions\1\Windows\DwmApiPort; here the kernel answers. The composing itself is in host.cpp.
//
// A request starts with the number of its function. Its answer goes into the same block.
#include <cstdio>
#include <cstdlib>

#include "../dcomp/driver.hpp"
#include "../log.hpp"
#include "../nt/token.hpp"
#include "../syscall.hpp"
#include "internal.hpp"
#include "win32k.hpp"
#include "window.hpp"

namespace pn::win32k {

constexpr u32 kDisabled = 0x80263001, kInvalid = 0x80070057;  // DWM_E_COMPOSITIONDISABLED, E_INVALIDARG

u32 dwm_request(u64 data, u32 len) {
    if (len < 4) return kInvalid;
    user_lock();
    struct Unlock { ~Unlock() { user_unlock(); } } unlock;
    u32 what = *gp<u32>(data);
    switch (what) {
        case 0x4000001A: {  // DwmExtendFrameIntoClientArea {function, hwnd:64, MARGINS {left, right, top, bottom}}
            Window* w = len >= 0x1C ? window(*gp<u64>(data + 4)) : nullptr;
            if (!w) return kInvalid;
            const i32* m = gp<i32>(data + 0x0C);
            w->glass_margins = Rect{m[0], m[2], m[1], m[3]};
            w->glass = m[0] || m[1] || m[2] || m[3];
            damage(w);
            return 0;
        }
        case 0x40000018: {  // DwmDefWindowProc {function, hwnd:64, message, x, y, wParam:64, lParam:64, -2, result, answered}
            Window* w = len >= 0x34 ? window(*gp<u64>(data + 4)) : nullptr;
            if (!w) return kInvalid;
            i32 x = *gp<i32>(data + 0x10), y = *gp<i32>(data + 0x14);
            for (u32 hit : {20u, 9u, 8u}) {
                Rect b = button_rect(w, hit);
                if (x < b.left || x >= b.right || y < b.top || y >= b.bottom) continue;
                *gp<u32>(data + 0x2C) = hit;
                *gp<u32>(data + 0x30) = 1;
            }
            return 0;
        }
        case 0x4000001B: return 0;  // DwmDefWindowProc: the mouse left
    }
    if (g_verbose >= 1) {
        char text[9 * 20 + 1] = {};
        for (u32 i = 0; i + 4 <= std::min(len, 80u); i += 4) std::snprintf(text + i / 4 * 9, 10, "%08x ", *gp<u32>(data + i));
        PN_INFO("[dwm] request 0x%x, %u bytes: %s", what, len, text);
    }
    return kDisabled;
}

// The window manager says that it is there: from now on it may have the screen's connection to DirectComposition.
// Its port is for the desktop's thumbnails and the like, and it comes without one on the phone. Only the first gets
// it. Who may ask: win32kbase.sys of 15254 (at 0x71320) checks the caller's token for the Window Manager group
// (S-1-5-90-0, else STATUS_MEMBER_NOT_IN_GROUP) only where the API set ext-ms-win-mobilecore-boot-l1-1-0 is missing
// (0x71668), that is, not on the phone; there any caller may. The phone's dwm.exe, which LaunchAppSvc starts, does not
// run as the system account, and dwm.exe ends with 0x88980003 when the call fails.
NTSYS(NtUserRegisterSessionPort) {
    dcomp::set_window_manager(true);
    return dcomp::window_manager();
}
NTSYS(NtUserUnregisterSessionPort) {
    dcomp::set_window_manager(false);
    return 1;
}

// Composition begins and ends. Nothing here depends on it: no program draws without the window manager.
NTSYS(NtUserDwmKernelStartup) { return dcomp::window_manager(); }
NTSYS(NtUserDwmKernelShutdown) { return 1; }

bool watched_pixel_changed() {
    static const auto at = [] {
        struct { int x = -1, y = -1; } p;
        if (const char* e = std::getenv("POCKETNT_WATCH")) std::sscanf(e, "%d,%d", &p.x, &p.y);
        return p;
    }();
    if (at.x < 0) return false;
    static u32 last = 0;
    static u64 of = 0;
    for (Window* w = desktop()->first_child(); w; w = w->next()) {
        const Rect& r = w->rect();
        if (!w->visible() || !w->surf || at.x < r.left || at.x >= r.right || at.y < r.top || at.y >= r.bottom) continue;
        i32 x = at.x - r.left, y = at.y - r.top;
        if (x >= w->surf_w || y >= w->surf_h) return false;
        u32 now = w->surf[size_t(y) * w->surf_w + x];
        bool changed = now != last || of != w->hwnd;
        if (changed) logf("[watch] window %llx: %08x to %08x", static_cast<unsigned long long>(w->hwnd), last, now);
        last = now;
        of = w->hwnd;
        return changed;
    }
    return false;
}

}  // namespace pn::win32k
