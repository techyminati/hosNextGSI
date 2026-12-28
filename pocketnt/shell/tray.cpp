#include "tray.hpp"

#include "taskbar.hpp"

#include <shellapi.h>
#include <windowsx.h>

#include <algorithm>
#include <string>
#include <vector>

using ui::px;

namespace tray {

// What Shell_NotifyIcon sends, whatever the size of the program's own structure: handles and all in
// 32 bits each.
struct Wire {
    DWORD signature, message;
    struct {
        DWORD size, window, id, flags, callback, icon;
        wchar_t tip[128];
        DWORD state, state_mask;
        wchar_t info[256];
        DWORD version;
        wchar_t title[64];
        DWORD info_flags;
        GUID guid;
        DWORD balloon_icon;
    } data;
};
static constexpr DWORD kSignature = 0x34753423;

// And Shell_NotifyIconGetRect, which asks for the size (2), then for the place (1).
struct Where {
    DWORD signature, what, size, unused, window, id;
    GUID guid;
};

struct Icon {
    HWND window;
    UINT id, callback, version;
    GUID guid;
    HICON icon;
    std::wstring tip;
    bool hidden;
};
static std::vector<Icon> g_icons;

struct Note {
    std::wstring title, text;
    SYSTEMTIME at;
    HICON icon;
    HWND window;
    UINT id;
    GUID guid;
};
static std::vector<Note> g_notes;  // the newest last
static int g_unread;

static HWND g_toast, g_list;
static bool g_list_shown;
static int g_step, g_shown_ms;
static constexpr UINT_PTR kTick = 1;

static std::vector<int> visible() {
    std::vector<int> out;
    for (size_t i = 0; i < g_icons.size(); i++)
        if (!g_icons[i].hidden && g_icons[i].icon) out.push_back(static_cast<int>(i));
    return out;
}

static bool same(const Icon &i, HWND window, UINT id, const GUID &guid) {
    if (!IsEqualGUID(guid, GUID{})) return IsEqualGUID(i.guid, guid);
    return i.window == window && i.id == id && IsEqualGUID(i.guid, GUID{});
}

// To the program, in the form its version of the interface wants.
static void tell(const Icon &i, UINT msg, POINT at) {
    if (i.version >= NOTIFYICON_VERSION_4) SendNotifyMessageW(i.window, i.callback, MAKEWPARAM(at.x, at.y), MAKELPARAM(msg, i.id));
    else SendNotifyMessageW(i.window, i.callback, i.id, msg);
}

static void tell_about(const Note &n, UINT msg) {
    for (const Icon &i : g_icons)
        if (same(i, n.window, n.id, n.guid)) tell(i, msg, {0, 0});
}

// ---- notifications ------------------------------------------------------------------------------

static int text_height(const wchar_t *text, int width) {
    HDC dc = GetDC(nullptr);
    HGDIOBJ old = SelectObject(dc, ui::font(12));
    RECT r{0, 0, width, 0};
    DrawTextW(dc, text, -1, &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, old);
    ReleaseDC(nullptr, dc);
    return std::min<int>(r.bottom, px(80));
}

static int note_height(const Note &n, int width) { return px(44) + text_height(n.text.c_str(), width - px(64)) + px(12); }

static void draw_note(Canvas &c, const Note &n, const RECT &r) {
    c.icon(n.icon, r.left + px(16), r.top + px(16), px(24));
    c.text(n.title.c_str(), {r.left + px(52), r.top + px(12), r.right - px(60), r.top + px(36)}, ui::kText, ui::font(13, true));
    c.text(n.text.c_str(), {r.left + px(52), r.top + px(40), r.right - px(12), r.bottom - px(8)}, ui::kFaint, ui::font(12), DT_WORDBREAK);
}

static void draw_toast() {
    if (g_notes.empty()) return;
    const Note &n = g_notes.back();
    int w = px(360), h = std::max(note_height(n, w), px(64));
    Canvas c(w, h);
    c.fill({0, 0, w, h}, ui::kPanel);
    draw_note(c, n, {0, 0, w, h});
    c.symbol(0xE711, {w - px(36), px(8), w - px(8), px(36)}, ui::kFaint, 10);
    c.panel(px(8), ui::kBorder);
    RECT work = ui::work_area();
    c.show(g_toast, work.right - px(12) - w + g_step * px(24), work.bottom - px(12) - h, 255 - g_step * 50);
}

static void end_toast() {
    KillTimer(g_toast, kTick);
    ShowWindow(g_toast, SW_HIDE);
}

static LRESULT CALLBACK toast_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_TIMER:
            if (g_step > 0) {  // it comes in from the side
                g_step--;
                draw_toast();
                if (!g_step) SetTimer(w, kTick, 250, nullptr);
            } else if ((g_shown_ms += 250) >= 6000) {
                end_toast();
                if (!g_notes.empty()) tell_about(g_notes.back(), NIN_BALLOONTIMEOUT);
            }
            return 0;
        case WM_MOUSEMOVE: g_shown_ms = 0; return 0;
        case WM_LBUTTONUP: {
            RECT r;
            GetClientRect(w, &r);
            const POINT p = Canvas::pointer(w, lp);
            bool closed = p.x > r.right - px(40) && p.y < px(40);
            end_toast();
            if (!g_notes.empty()) tell_about(g_notes.back(), closed ? NIN_BALLOONTIMEOUT : NIN_BALLOONUSERCLICK);
            if (!closed) g_unread = 0, taskbar::changed();
            return 0;
        }
        case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
        case WM_CLOSE: return 0;
    }
    return DefWindowProcW(w, msg, wp, lp);
}

static void notify(const Icon &i, const wchar_t *title, const wchar_t *text, DWORD flags, HICON balloon) {
    if (g_notes.size() >= 20) {
        DestroyIcon(g_notes.front().icon);
        g_notes.erase(g_notes.begin());
    }
    static const PCWSTR kinds[] = {nullptr, IDI_INFORMATION, IDI_WARNING, IDI_ERROR};
    UINT kind = flags & NIIF_ICON_MASK;
    HICON icon = kind == NIIF_USER && balloon ? balloon : kind >= 1 && kind <= 3 ? LoadIconW(nullptr, kinds[kind]) : i.icon;
    Note n{title, text, {}, CopyIcon(icon ? icon : i.icon), i.window, i.id, i.guid};
    GetLocalTime(&n.at);
    g_notes.push_back(n);
    g_unread++;
    g_step = 4;
    g_shown_ms = 0;
    draw_toast();
    ShowWindow(g_toast, SW_SHOWNOACTIVATE);
    SetTimer(g_toast, kTick, 15, nullptr);
    tell(i, NIN_BALLOONSHOW, {0, 0});
    taskbar::changed();
}

// ---- the list of them ---------------------------------------------------------------------------

static void draw_list() {
    RECT work = ui::work_area();
    int w = px(380), most = work.bottom - work.top - px(24), h = px(52);
    size_t first = g_notes.size();
    while (first > 0 && h + note_height(g_notes[first - 1], w - px(16)) + px(8) <= most) h += note_height(g_notes[--first], w - px(16)) + px(8);
    if (g_notes.empty()) h += px(60);
    Canvas c(w, h);
    c.fill({0, 0, w, h}, ui::kPanel);
    c.text(ui::word(ui::Word::Notifications), {px(20), px(8), w - px(60), px(44)}, ui::kText, ui::font(13, true));
    if (g_notes.empty()) c.text(ui::word(ui::Word::NoNotifications), {0, px(44), w, h - px(8)}, ui::kFaint, ui::font(12), DT_CENTER);
    else c.symbol(0xE74D, {w - px(48), px(10), w - px(12), px(42)}, ui::kText, 14);
    int y = px(48);
    for (size_t i = g_notes.size(); i-- > first;) {
        const Note &n = g_notes[i];
        RECT r{px(8), y, w - px(8), y + note_height(n, w - px(16))};
        c.round(r, px(6), ui::kHover);
        draw_note(c, n, r);
        wchar_t time[20];
        GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, TIME_NOSECONDS, &n.at, nullptr, time, 20);
        c.text(time, {r.right - px(64), r.top + px(12), r.right - px(12), r.top + px(36)}, ui::kFaint, ui::font(11), DT_RIGHT);
        y = r.bottom + px(8);
    }
    c.panel(px(8), ui::kBorder);
    c.show(g_list, work.right - px(12) - w, work.bottom - px(12) - h);
}

static void hide_list() {
    g_list_shown = false;
    ShowWindow(g_list, SW_HIDE);
}

static LRESULT CALLBACK list_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE) hide_list();
            return 0;
        case WM_KEYDOWN:
            if (wp == VK_ESCAPE) hide_list();
            return 0;
        case WM_LBUTTONUP: {
            RECT r;
            GetClientRect(w, &r);
            const POINT p = Canvas::pointer(w, lp);
            if (p.x > r.right - px(52) && p.y < px(46)) {
                for (Note &n : g_notes) DestroyIcon(n.icon);
                g_notes.clear();
                draw_list();
            }
            return 0;
        }
        case WM_CLOSE: hide_list(); return 0;
    }
    return DefWindowProcW(w, msg, wp, lp);
}

void toggle_list() {
    if (g_list_shown) return hide_list();
    g_list_shown = true;
    g_unread = 0;
    end_toast();
    draw_list();
    ShowWindow(g_list, SW_SHOW);
    SetForegroundWindow(g_list);
    taskbar::changed();
}

int unread() { return g_unread; }

// ---- icons --------------------------------------------------------------------------------------

static HWND wide(DWORD h) { return reinterpret_cast<HWND>(static_cast<LONG_PTR>(static_cast<LONG>(h))); }
static HICON wide_icon(DWORD h) { return reinterpret_cast<HICON>(static_cast<LONG_PTR>(static_cast<LONG>(h))); }

static LRESULT change(const Wire &m) {
    const auto &d = m.data;
    GUID guid = d.flags & NIF_GUID ? d.guid : GUID{};
    auto it = std::find_if(g_icons.begin(), g_icons.end(), [&](const Icon &i) { return same(i, wide(d.window), d.id, guid); });
    if (m.message == NIM_ADD) {
        if (it != g_icons.end()) return FALSE;
        g_icons.push_back({wide(d.window), d.id, 0, 0, guid, nullptr, L"", false});
        it = g_icons.end() - 1;
    } else if (it == g_icons.end()) {
        return FALSE;
    }
    switch (m.message) {
        case NIM_DELETE:
            if (!g_notes.empty() && g_notes.back().window == it->window) end_toast();
            if (it->icon) DestroyIcon(it->icon);
            g_icons.erase(it);
            break;
        case NIM_SETVERSION: it->version = d.version; return TRUE;
        case NIM_ADD:
        case NIM_MODIFY:
            if (d.flags & NIF_MESSAGE) it->callback = d.callback;
            if (d.flags & NIF_ICON) {
                if (it->icon) DestroyIcon(it->icon);
                it->icon = CopyIcon(wide_icon(d.icon));
            }
            if (d.flags & NIF_TIP) it->tip.assign(d.tip, wcsnlen(d.tip, 128));
            if ((d.flags & NIF_STATE) && (d.state_mask & NIS_HIDDEN)) it->hidden = d.state & NIS_HIDDEN;
            if (d.flags & NIF_INFO) {
                std::wstring title(d.title, wcsnlen(d.title, 64)), text(d.info, wcsnlen(d.info, 256));
                if (!text.empty()) notify(*it, title.c_str(), text.c_str(), d.info_flags, wide_icon(d.balloon_icon));
                else if (!g_notes.empty() && g_notes.back().window == it->window) end_toast();
            }
            break;
        case NIM_SETFOCUS: return TRUE;
        default: return FALSE;
    }
    taskbar::changed();
    return TRUE;
}

LRESULT message(const COPYDATASTRUCT &data) {
    if (data.dwData == 1 && data.cbData >= sizeof(DWORD) * 8) {
        Wire m{};
        memcpy(&m, data.lpData, std::min<size_t>(data.cbData, sizeof m));
        return m.signature == kSignature ? change(m) : FALSE;
    }
    if (data.dwData == 3 && data.cbData >= sizeof(Where)) {
        const auto &q = *static_cast<const Where *>(data.lpData);
        std::vector<int> all = visible();
        for (size_t i = 0; i < all.size(); i++)
            if (same(g_icons[all[i]], wide(q.window), q.id, q.guid)) {
                RECT r = taskbar::tray_rect(static_cast<int>(i));
                return q.what == 1 ? MAKELPARAM(r.left, r.top) : MAKELPARAM(r.right - r.left, r.bottom - r.top);
            }
    }
    return FALSE;
}

bool tidy() {
    size_t before = g_icons.size();
    std::erase_if(g_icons, [](const Icon &i) {
        if (IsWindow(i.window)) return false;
        if (i.icon) DestroyIcon(i.icon);
        return true;
    });
    return g_icons.size() != before;
}

int count() { return static_cast<int>(visible().size()); }
HICON icon(int i) { return g_icons[visible()[i]].icon; }
const wchar_t *tip(int i) { return g_icons[visible()[i]].tip.c_str(); }

void mouse(int n, UINT msg, POINT at) {
    std::vector<int> all = visible();
    if (n < 0 || n >= static_cast<int>(all.size())) return;
    const Icon i = g_icons[all[n]];
    // Its menu may only come to the front if it is allowed to.
    if (msg == WM_RBUTTONUP || msg == WM_LBUTTONUP) AllowSetForegroundWindow(ASFW_ANY);
    tell(i, msg, at);
    if (i.version >= NOTIFYICON_VERSION) {
        if (msg == WM_LBUTTONUP) tell(i, NIN_SELECT, at);
        if (msg == WM_RBUTTONUP) tell(i, WM_CONTEXTMENU, at);
    }
}

void init() {
    g_toast = ui::popup(L"PntToast", toast_proc, WS_EX_NOACTIVATE);
    g_list = ui::popup(L"PntNotifications", list_proc);
}

}
