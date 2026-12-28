#include "start.hpp"

#include "programs.hpp"
#include "taskbar.hpp"

#include <objbase.h>

#include <shlobj.h>
#include <windowsx.h>

#include <algorithm>
#include <cwctype>

using programs::Program;
using ui::px;

namespace start {

static constexpr UINT kFound = WM_APP;  // lParam: the programs
static constexpr UINT kBack = WM_APP + 1;  // to the front again
static ULONGLONG g_begun;
static constexpr UINT_PTR kSlide = 1;

static HWND g_window;
static bool g_shown, g_looking, g_stale;
static std::vector<Program> g_all;
static std::vector<std::wstring> g_pins;
static std::wstring g_typed;
static int g_scroll, g_height, g_selected = -1, g_step;

static bool g_caret;  // in the search box, once it was touched or something was typed

// A finger or the pointer that is down: dragging scrolls.
static bool g_down, g_dragged;
static int g_down_y, g_down_scroll;

struct Item {
    RECT r;       // in the scrolled content
    int program;
    bool tile;
};
static std::vector<Item> g_items;
static int g_pinned_title = -1, g_apps_title = -1;

static SIZE size() {
    RECT work = ui::work_area();
    int w = px(600), h = px(620), gap = px(12);
    return {std::min<int>(w, work.right - work.left - 2 * gap), std::min<int>(h, work.bottom - work.top - 2 * gap)};
}
static RECT search_box() { return {px(28), px(20), size().cx - px(28), px(56)}; }
static RECT view() { return {px(12), px(68), size().cx - px(12), size().cy - px(56)}; }
static RECT power_button() {
    SIZE s = size();
    return {s.cx - px(68), s.cy - px(48), s.cx - px(28), s.cy - px(8)};
}

static int index_of(const std::wstring &path) {
    for (size_t i = 0; i < g_all.size(); i++)
        if (!lstrcmpiW(g_all[i].path.c_str(), path.c_str())) return static_cast<int>(i);
    return -1;
}

// Where what was typed is in the name; -1: nowhere. Android's keyboards put a space after a word that was chosen: it does not count.
static int found_at(const std::wstring &name) {
    std::wstring what = g_typed;
    while (!what.empty() && iswspace(what.back())) what.pop_back();
    if (what.empty()) return 0;
    for (const wchar_t *locale : {static_cast<const wchar_t *>(LOCALE_NAME_USER_DEFAULT), static_cast<const wchar_t *>(LOCALE_NAME_INVARIANT)}) {  // a region Windows does not know finds nothing
        SetLastError(0);
        const int at = FindNLSStringEx(locale, FIND_FROMSTART | LINGUISTIC_IGNORECASE, name.c_str(), -1, what.c_str(), -1, nullptr, nullptr, nullptr, 0);
        if (at >= 0 || !GetLastError()) return at;
    }
    return -1;
}

static void layout() {
    g_items.clear();
    RECT v = view();
    int width = v.right - v.left, y = 0;
    g_pinned_title = g_apps_title = -1;
    if (!g_typed.empty()) {
        // Best first: found in the name, then in the other names, the English one leading; earlier is better.
        std::vector<std::pair<int, int>> found;
        for (size_t i = 0; i < g_all.size(); i++) {
            int in_name = found_at(g_all[i].name), in_also = found_at(g_all[i].also);
            if (in_name >= 0) found.push_back({in_name, static_cast<int>(i)});
            else if (in_also >= 0) found.push_back({1000 + in_also, static_cast<int>(i)});
        }
        std::sort(found.begin(), found.end());
        for (auto &[rank, i] : found) {
            g_items.push_back({{px(8), y, width - px(8), y + px(44)}, i, false});
            y += px(44);
        }
    } else {
        int margin = px(12), columns = std::max(1, (width - 2 * margin) / px(88)), cell = (width - 2 * margin) / columns, n = 0;
        g_pinned_title = y;
        y += px(36);
        for (const std::wstring &path : g_pins) {
            int i = index_of(path);
            if (i < 0) continue;
            int x = margin + n % columns * cell, top = y + n / columns * px(84);
            g_items.push_back({{x, top, x + cell, top + px(84)}, i, true});
            n++;
        }
        y += (n + columns - 1) / columns * px(84) + px(8);
        g_apps_title = y;
        y += px(36);
        int half = (width - 2 * margin) / 2;
        for (size_t i = 0; i < g_all.size(); i++) {
            int x = margin + static_cast<int>(i) % 2 * half, top = y + static_cast<int>(i) / 2 * px(44);
            g_items.push_back({{x, top, x + half, top + px(44)}, static_cast<int>(i), false});
        }
        y += static_cast<int>(g_all.size() + 1) / 2 * px(44);
    }
    g_height = y;
    int most = std::max(0, g_height - static_cast<int>(v.bottom - v.top));
    g_scroll = std::clamp(g_scroll, 0, most);
    if (g_selected >= static_cast<int>(g_items.size())) g_selected = -1;
}

static void draw() {
    if (!g_shown) return;
    SIZE s = size();
    Canvas c(s.cx, s.cy);
    c.fill({0, 0, s.cx, s.cy}, ui::kPanel);

    RECT v = view();
    auto title = [&](int y, const wchar_t *text) {
        if (y < 0) return;
        RECT r{v.left + px(20), v.top + y - g_scroll, v.right, v.top + y - g_scroll + px(32)};
        c.text(text, r, ui::kText, ui::font(13, true));
    };
    title(g_pinned_title, ui::word(ui::Word::Pinned));
    title(g_apps_title, ui::word(ui::Word::Apps));
    for (size_t i = 0; i < g_items.size(); i++) {
        RECT r = g_items[i].r;
        OffsetRect(&r, v.left, v.top - g_scroll);
        if (r.bottom <= v.top || r.top >= v.bottom) continue;
        const Program &p = g_all[g_items[i].program];
        if (static_cast<int>(i) == g_selected) c.round({r.left + px(2), r.top + px(2), r.right - px(2), r.bottom - px(2)}, px(5), ui::kHover);
        int side = px(32);
        if (g_items[i].tile) {
            c.icon(p.icon, (r.left + r.right - side) / 2, r.top + px(12), side);
            c.text(p.name.c_str(), {r.left + px(4), r.top + px(50), r.right - px(4), r.top + px(72)}, ui::kText, ui::font(12), DT_CENTER);
        } else {
            side = px(24);
            c.icon(p.icon, r.left + px(12), (r.top + r.bottom - side) / 2, side);
            c.text(p.name.c_str(), {r.left + px(46), r.top, r.right - px(8), r.bottom}, ui::kText, ui::font(12));
        }
    }
    if (g_items.empty() && !g_typed.empty())
        c.text(ui::word(ui::Word::NoMatch), {v.left, v.top, v.right, v.top + px(60)}, ui::kFaint, ui::font(12), DT_CENTER);
    int tall = v.bottom - v.top;
    if (g_height > tall) {  // where the view is in the whole
        int len = std::max(px(24), tall * tall / g_height), at = v.top + (tall - len) * g_scroll / (g_height - tall);
        c.round({s.cx - px(8), at, s.cx - px(5), at + len}, px(1), ui::kFaint, 160);
    }

    // What scrolled out of the view is painted over.
    c.fill({0, 0, s.cx, v.top}, ui::kPanel);
    c.fill({0, v.bottom, s.cx, s.cy}, ui::kBar);
    c.fill({0, v.bottom, s.cx, v.bottom + 1}, ui::kBorder);
    RECT box = search_box();
    c.round(box, px(17), ui::kBorder);
    c.round({box.left + 1, box.top + 1, box.right - 1, box.bottom - 1}, px(16), ui::kField);
    c.symbol(0xE721, {box.left + px(6), box.top, box.left + px(38), box.bottom}, ui::kFaint, 14);
    RECT text{box.left + px(42), box.top, box.right - px(12), box.bottom};
    c.text(g_typed.empty() ? ui::word(ui::Word::SearchHint) : g_typed.c_str(), text, g_typed.empty() ? ui::kFaint : ui::kText, ui::font(13));
    SIZE typed{};
    SelectObject(c.dc, ui::font(13));
    GetTextExtentPoint32W(c.dc, g_typed.c_str(), static_cast<int>(g_typed.size()), &typed);

    wchar_t user[64] = L"";
    GetEnvironmentVariableW(L"USERNAME", user, 64);
    RECT foot{px(28), v.bottom, s.cx / 2, s.cy};
    c.round({foot.left, s.cy - px(42), foot.left + px(28), s.cy - px(14)}, px(14), ui::kActive);
    c.symbol(0xE77B, {foot.left, s.cy - px(42), foot.left + px(28), s.cy - px(14)}, ui::kText, 14);
    c.text(user, {foot.left + px(38), foot.top, foot.right, foot.bottom}, ui::kText, ui::font(12));
    c.symbol(0xE7E8, power_button(), ui::kText, 16);
    c.panel(px(8), ui::kBorder);

    RECT work = ui::work_area();
    c.show(g_window, work.left + px(12), work.bottom - px(12) - s.cy + g_step * px(8), 255 - g_step * 50);
    const int at = std::min<int>(text.left + typed.cx, text.right);
    SetCaretPos(Canvas::from_right ? s.cx - 1 - at : at, box.top + px(9));
}

// The phone's keyboard comes when a window that was touched has the caret, so the menu has it only while the search box is meant.
static void caret(bool on) {
    if (on == g_caret) return;
    g_caret = on;
    if (on) {
        CreateCaret(g_window, nullptr, 1, px(18));
        ShowCaret(g_window);
        draw();  // and puts it in its place
    } else {
        DestroyCaret();
    }
}

static void look() {
    if (g_looking) return;
    g_looking = true;
    HANDLE t = CreateThread(nullptr, 0, [](void *) -> DWORD {
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        auto *all = programs::find();
        CoUninitialize();
        PostMessageW(g_window, kFound, 0, reinterpret_cast<LPARAM>(all));
        return 0;
    }, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
}

static void hide() {
    if (!g_shown) return;
    g_shown = false;
    g_down = false;
    KillTimer(g_window, kSlide);
    ShowWindow(g_window, SW_HIDE);
}

static void show() {
    g_shown = true;
    g_typed.clear();
    g_scroll = 0;
    g_selected = -1;
    g_step = 3;
    layout();
    draw();
    ShowWindow(g_window, SW_SHOW);
    SetForegroundWindow(g_window);
    SetFocus(g_window);
    SetTimer(g_window, kSlide, 15, nullptr);
    if (g_stale) look();  // for next time: what was installed since
    g_stale = true;
}

static void launch(int item) {
    if (item < 0 && !g_typed.empty()) {
        // Not a program of the menu: a command, as in Run.
        std::wstring file = g_typed, args;
        bool quoted = file[0] == L'"';
        size_t end = quoted ? file.find(L'"', 1) : file.find(L' ');
        if (end != std::wstring::npos) {
            args = file.substr(end + 1);
            file = file.substr(quoted ? 1 : 0, end - (quoted ? 1 : 0));
        }
        hide();
        ui::open(file.c_str(), args.c_str());
    } else if (item >= 0 && item < static_cast<int>(g_items.size())) {
        hide();
        programs::start(g_all[g_items[item].program]);
    }
}

static int item_at(int x, int y) {
    RECT v = view();
    POINT p{x, y};
    if (!PtInRect(&v, p)) return -1;
    p.x -= v.left;
    p.y += g_scroll - v.top;
    for (size_t i = 0; i < g_items.size(); i++)
        if (PtInRect(&g_items[i].r, p)) return static_cast<int>(i);
    return -1;
}

static void select(int item) {
    if (item == g_selected) return;
    g_selected = item;
    draw();
}

static void scroll_to(int y) {
    int before = g_scroll;
    g_scroll = y;
    layout();
    if (g_scroll != before) draw();
}

// With the arrow keys: the nearest item in that direction.
static void move(int dx, int dy) {
    if (g_items.empty()) return;
    int best = -1;
    if (g_selected < 0) {
        best = 0;
    } else {
        const RECT &from = g_items[g_selected].r;
        LONG least = 0x7FFFFFFF, fx = (from.left + from.right) / 2, fy = (from.top + from.bottom) / 2;
        for (size_t i = 0; i < g_items.size(); i++) {
            const RECT &r = g_items[i].r;
            LONG x = (r.left + r.right) / 2 - fx, y = (r.top + r.bottom) / 2 - fy;
            if (dx ? (x * dx <= 0 || y) : y * dy <= 0) continue;
            LONG away = labs(x) + labs(y) * 8;
            if (away < least) least = away, best = static_cast<int>(i);
        }
    }
    if (best < 0) return;
    g_selected = best;
    RECT v = view();
    const RECT &r = g_items[best].r;
    if (r.top < g_scroll) g_scroll = r.top - px(36);
    if (r.bottom > g_scroll + v.bottom - v.top) g_scroll = r.bottom - (v.bottom - v.top);
    layout();
    draw();
}

static void typed_changed() {
    caret(true);
    g_scroll = 0;
    layout();
    g_selected = !g_typed.empty() && !g_items.empty() ? 0 : -1;
    draw();
}

static void item_menu(int item, POINT at) {
    std::wstring path = g_all[g_items[item].program].path;
    auto pinned = std::find_if(g_pins.begin(), g_pins.end(), [&](const std::wstring &p) { return !lstrcmpiW(p.c_str(), path.c_str()); });
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, 1, ui::word(pinned == g_pins.end() ? ui::Word::Pin : ui::Word::Unpin));
    UINT command = TrackPopupMenu(menu, Canvas::menu(TPM_RETURNCMD), at.x, at.y, 0, g_window, nullptr);
    DestroyMenu(menu);
    if (command != 1) return;
    if (pinned == g_pins.end()) g_pins.push_back(path);
    else g_pins.erase(pinned);
    programs::set_pins(g_pins);
    layout();
    draw();
}

void power_menu(HWND owner, POINT at) {
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, 1, ui::word(ui::Word::ShutDown));
    AppendMenuW(menu, MF_STRING, 2, ui::word(ui::Word::Restart));
    UINT command = TrackPopupMenu(menu, Canvas::menu(TPM_RETURNCMD | TPM_BOTTOMALIGN | TPM_RIGHTALIGN), at.x, at.y, 0, owner, nullptr);
    DestroyMenu(menu);
    if (!command) return;
    hide();
    ui::end_session(command == 2);
}

static LRESULT CALLBACK proc(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    const POINT pointer = Canvas::pointer(w, lp);
    const int x = pointer.x, y = pointer.y;
    switch (msg) {
        case kFound: {
            auto *all = reinterpret_cast<std::vector<Program> *>(lp);
            std::swap(g_all, *all);
            for (Program &p : *all)
                if (p.icon) DestroyIcon(p.icon);
            delete all;
            g_looking = false;
            layout();
            draw();
            return 0;
        }
        case WM_TIMER:
            if (wp == kSlide) {
                if (g_step > 0) g_step--;
                if (!g_step) KillTimer(w, kSlide);
                draw();
            }
            return 0;
        case WM_ACTIVATE:
            if (LOWORD(wp) != WA_INACTIVE) return 0;
            // The desktop takes the keyboard when its icons are there, some seconds after the taskbar: a menu that was opened
            // meanwhile stays, unless a tap on the desktop closes it.
            if (g_shown && GetTickCount64() - g_begun < 30000 && reinterpret_cast<HWND>(lp) == taskbar::desktop() && GetAsyncKeyState(VK_LBUTTON) >= 0)
                PostMessageW(w, kBack, 0, 0);
            else hide();
            return 0;
        case kBack:
            if (g_shown) SetForegroundWindow(w), SetFocus(w);
            return 0;
        case WM_KILLFOCUS: caret(false); return 0;
        case WM_LBUTTONDOWN:
            g_down = true;
            g_dragged = false;
            g_down_y = y;
            g_down_scroll = g_scroll;
            SetCapture(w);
            select(item_at(x, y));
            return 0;
        case WM_MOUSEMOVE:
            if (g_down && (g_dragged || abs(y - g_down_y) > px(8))) {
                g_dragged = true;
                scroll_to(g_down_scroll + g_down_y - y);
            } else if (!g_down) {
                select(item_at(x, y));
            }
            return 0;
        case WM_LBUTTONUP: {
            bool click = g_down && !g_dragged;
            g_down = false;
            ReleaseCapture();
            if (!click) return 0;
            RECT power = power_button(), search = search_box();
            POINT p{x, y};
            caret(PtInRect(&search, p));
            if (PtInRect(&power, p)) {
                power_menu(w, Canvas::on_screen(w, {power.right, power.top}));
            } else if (int item = item_at(x, y); item >= 0) {
                launch(item);
            }
            return 0;
        }
        case WM_RBUTTONUP:
            if (int item = item_at(x, y); item >= 0) {
                select(item);
                item_menu(item, Canvas::on_screen(w, pointer));
            }
            return 0;
        case WM_MOUSEWHEEL: scroll_to(g_scroll - GET_WHEEL_DELTA_WPARAM(wp) * px(60) / WHEEL_DELTA); return 0;
        case WM_KEYDOWN:
            switch (wp) {
                case VK_ESCAPE:
                    if (g_typed.empty()) hide();
                    else g_typed.clear(), typed_changed();
                    return 0;
                case VK_RETURN: launch(g_selected); return 0;
                case VK_LEFT: move(Canvas::from_right ? 1 : -1, 0); return 0;
                case VK_RIGHT: move(Canvas::from_right ? -1 : 1, 0); return 0;
                case VK_UP: move(0, -1); return 0;
                case VK_DOWN: move(0, 1); return 0;
            }
            return 0;
        case WM_CHAR:
            if (wp == VK_BACK) {
                if (!g_typed.empty()) g_typed.pop_back();
            } else if (wp >= 32) {
                g_typed += static_cast<wchar_t>(wp);
            } else {
                return 0;
            }
            typed_changed();
            return 0;
        case WM_CLOSE: hide(); return 0;
    }
    return DefWindowProcW(w, msg, wp, lp);
}

void init() {
    g_begun = GetTickCount64();
    g_window = ui::popup(L"PntStart", proc);
    g_pins = programs::pins();
    look();
}

void toggle() {
    if (g_shown) hide();
    else show();
}

bool shown() { return g_shown; }

}
