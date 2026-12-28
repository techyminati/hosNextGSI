#include "switcher.hpp"

#include "taskbar.hpp"

#include <windowsx.h>

#include <algorithm>
#include <string>
#include <vector>

using ui::px;

namespace switcher {

struct Entry {
    HWND window;
    std::wstring title;
    HICON icon;
    Canvas *picture;  // null for a minimized one
};
static std::vector<Entry> g_all;
static HWND g_window;
static int g_selected;
static bool g_shown, g_held;  // held: until Alt is let go
static int g_columns;
static constexpr UINT_PTR kWatch = 1;

static int tile_width() { return px(216); }
static int tile_height() { return px(164); }

static RECT tile(int i) {
    int x = px(12) + i % g_columns * tile_width(), y = px(12) + i / g_columns * tile_height();
    return {x, y, x + tile_width(), y + tile_height()};
}
static RECT close_button(int i) {
    RECT r = tile(i);
    return {r.right - px(36), r.top + px(6), r.right - px(8), r.top + px(34)};
}

// What the window looks like, small. Its picture is there even if other windows cover it.
static Canvas *picture_of(HWND w) {
    RECT r;
    // Some programs have an empty window on the taskbar, and the one to look at belongs to it.
    if (GetWindowRect(w, &r) && (r.right <= r.left || r.bottom <= r.top)) w = GetLastActivePopup(w);
    if (IsIconic(w) || !GetWindowRect(w, &r) || r.right <= r.left || r.bottom <= r.top) return nullptr;
    int ww = r.right - r.left, wh = r.bottom - r.top, mw = tile_width() - px(24), mh = tile_height() - px(52);
    int cw = mw, ch = MulDiv(wh, mw, ww);
    if (ch > mh) ch = mh, cw = std::max(1, MulDiv(ww, mh, wh));
    auto *c = new Canvas(cw, std::max(1, ch));
    HDC from = GetWindowDC(w);
    StretchBlt(c->dc, 0, 0, cw, c->height, from, 0, 0, ww, wh, SRCCOPY);
    ReleaseDC(w, from);
    return c;
}

static void collect() {
    for (Entry &e : g_all) delete e.picture;
    g_all.clear();
    EnumWindows([](HWND w, LPARAM) -> BOOL {
        if (!taskbar::on_taskbar(w)) return TRUE;
        wchar_t title[128] = L"";
        InternalGetWindowText(w, title, 128);
        g_all.push_back({w, title, taskbar::icon_of(w), picture_of(w)});
        return g_all.size() < 24;
    }, 0);
}

static void draw() {
    RECT work = ui::work_area();
    int n = static_cast<int>(g_all.size());
    g_columns = std::clamp<int>((work.right - work.left - px(48)) / tile_width(), 1, std::max(1, std::min(n, 6)));
    int w = px(24) + g_columns * tile_width(), h = px(24) + (n + g_columns - 1) / g_columns * tile_height();
    Canvas c(w, h);
    c.fill({0, 0, w, h}, ui::kPanel);
    for (int i = 0; i < n; i++) {
        const Entry &e = g_all[i];
        RECT r = tile(i);
        if (i == g_selected) {
            c.round({r.left + px(2), r.top + px(2), r.right - px(2), r.bottom - px(2)}, px(8), ui::kAccent);
            c.round({r.left + px(4), r.top + px(4), r.right - px(4), r.bottom - px(4)}, px(6), ui::kPanel);
        }
        c.icon(e.icon, r.left + px(12), r.top + px(12), px(16));
        c.text(e.title.c_str(), {r.left + px(36), r.top + px(8), r.right - px(g_held ? 12 : 40), r.top + px(32)}, ui::kText, ui::font(12));
        if (!g_held) c.symbol(0xE711, close_button(i), ui::kFaint, 10);
        int top = r.top + px(38), room = r.bottom - px(12) - top;
        if (e.picture)
            c.picture(*e.picture, r.left + (tile_width() - e.picture->width) / 2, top + (room - e.picture->height) / 2);
        else
            c.icon(e.icon, r.left + (tile_width() - px(32)) / 2, top + (room - px(32)) / 2, px(32));
    }
    c.panel(px(8), ui::kBorder);
    c.show(g_window, (work.left + work.right - w) / 2, std::max<int>(work.top, (work.top + work.bottom - h) / 2));
}

static void hide() {
    KillTimer(g_window, kWatch);
    g_shown = false;
    ShowWindow(g_window, SW_HIDE);
    for (Entry &e : g_all) delete e.picture;
    g_all.clear();
}

static void choose(int i) {
    HWND w = i >= 0 && i < static_cast<int>(g_all.size()) ? g_all[i].window : nullptr;
    hide();
    if (w) taskbar::bring(w);
}

static bool show(bool held) {
    collect();
    if (g_all.empty()) return false;
    g_held = held;
    g_shown = true;
    g_selected = 0;
    return true;
}

void step(bool back) {
    if (!g_shown) {
        if (!show(true)) return;
        // From a program's window to the one before it; from the desktop to the first.
        if (GetForegroundWindow() != g_all[0].window) g_selected = back ? 0 : -1;
        SetTimer(g_window, kWatch, 30, nullptr);
    }
    int n = static_cast<int>(g_all.size());
    g_selected = (g_selected + (back ? n - 1 : 1)) % n;
    draw();
    ShowWindow(g_window, SW_SHOWNOACTIVATE);
}

void toggle() {
    if (g_shown) return hide();
    if (!show(false)) return;
    draw();
    ShowWindow(g_window, SW_SHOW);
    SetForegroundWindow(g_window);
}

static LRESULT CALLBACK proc(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_TIMER:
            if (g_shown && g_held && !(GetAsyncKeyState(VK_MENU) & 0x8000)) choose(g_selected);
            return 0;
        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE && g_shown && !g_held) hide();
            return 0;
        case WM_LBUTTONUP: {
            const POINT p = Canvas::pointer(w, lp);
            for (int i = 0; i < static_cast<int>(g_all.size()); i++) {
                RECT r = tile(i), x = close_button(i);
                if (!PtInRect(&r, p)) continue;
                if (g_held || !PtInRect(&x, p)) {
                    choose(i);
                    return 0;
                }
                PostMessageW(g_all[i].window, WM_SYSCOMMAND, SC_CLOSE, 0);
                delete g_all[i].picture;
                g_all.erase(g_all.begin() + i);
                g_selected = 0;
                if (g_all.empty()) hide();
                else draw();
                return 0;
            }
            return 0;
        }
        case WM_KEYDOWN: {
            int n = static_cast<int>(g_all.size()), by = 0;
            if (wp == VK_ESCAPE) return hide(), 0;
            if (wp == VK_RETURN || wp == VK_SPACE) return choose(g_selected), 0;
            if (wp == VK_LEFT) by = Canvas::from_right ? 1 : -1;
            if (wp == VK_RIGHT) by = Canvas::from_right ? -1 : 1;
            if (wp == VK_TAB) by = 1;
            if (wp == VK_UP) by = -g_columns;
            if (wp == VK_DOWN) by = g_columns;
            if (by && n) {
                g_selected = std::clamp(g_selected + by, 0, n - 1);
                draw();
            }
            return 0;
        }
        case WM_CLOSE: hide(); return 0;
    }
    return DefWindowProcW(w, msg, wp, lp);
}

void init() { g_window = ui::popup(L"PntSwitcher", proc); }

}
