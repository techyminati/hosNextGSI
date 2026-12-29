// Scroll bars: their state, the ones in a window's frame, and following the mouse on them.
#include <cstring>

#include "../log.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "gdi.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

struct Bars {
    smap<u64, ScrollState> by_key;  // hwnd << 2 | bar
};
Bars& bars() { return shared_state<Bars>(SLOT_SCROLL); }

constexpr i32 kArrow = 17;  // at 96 DPI
enum Part { NONE = 0, LINE_UP = 0x3C, PAGE_UP = 0x3E, THUMB = 0x40, PAGE_DOWN = 0x3F, LINE_DOWN = 0x3D };

struct Geometry {
    i32 length, track, thumb, thumb_at;  // along the bar; thumb 0: nothing to scroll
};

Geometry geometry(const ScrollState& s, i32 length) {
    Geometry g{length, std::max(0, length - 2 * dp(kArrow)), 0, 0};
    i64 range = i64(s.max) - s.min + 1;
    i64 page = std::max(s.page, 1);
    if (s.disabled || range <= page || (s.page == 0 && range <= 1) || g.track < dp(8)) return g;
    g.thumb = s.page ? static_cast<i32>(std::max<i64>(dp(8), i64(g.track) * s.page / range)) : dp(17);
    g.thumb = std::min(g.thumb, g.track);
    i64 span = range - page;
    i32 pos = s.tracking ? s.track : s.pos;
    g.thumb_at = span > 0 ? static_cast<i32>(i64(g.track - g.thumb) * (i64(pos) - s.min) / span) : 0;
    g.thumb_at = std::clamp(g.thumb_at, 0, g.track - g.thumb);
    return g;
}

i32 position_at(const ScrollState& s, const Geometry& g, i32 thumb_at) {
    i64 span = i64(s.max) - s.min + 1 - std::max(s.page, 1);
    i32 room = g.track - g.thumb;
    if (room <= 0) return s.min;
    return s.min + static_cast<i32>((i64(std::clamp(thumb_at, 0, room)) * span + room / 2) / room);
}

Part part_at(const Geometry& g, i32 at) {
    if (at < dp(kArrow)) return LINE_UP;
    if (at >= g.length - dp(kArrow)) return LINE_DOWN;
    if (!g.thumb) return NONE;
    at -= dp(kArrow);
    if (at < g.thumb_at) return PAGE_UP;
    if (at >= g.thumb_at + g.thumb) return PAGE_DOWN;
    return THUMB;
}

void arrow(Painter& p, i32 cx, i32 cy, int dir, u32 px) {  // 0 up, 1 down, 2 left, 3 right
    const i32 n = dp(4);
    for (i32 i = 0; i < n; ++i) {
        i32 d = (dir == 0 || dir == 2) ? i - n / 2 : n / 2 - 1 - i;
        if (dir < 2) p.fill(Rect{cx - i, cy + d, cx + i + 1, cy + d + 1}, px);
        else p.fill(Rect{cx + d, cy - i, cx + d + 1, cy + i + 1}, px);
    }
}

}  // namespace

ScrollState& scroll_state(u64 hwnd, u32 bar) { return bars().by_key[hwnd << 2 | (bar & 3)]; }

// What user32 and uxtheme read of a window's own bars, without asking: SBINFO {flags, {min, max, page, pos} across, the same down}
// on the desktop heap. GetScrollInfo fails for a window that has none.
void scroll_share(Window* w, bool changed) {
    u64& at = w->f<u64>(wnd::pSBInfo);
    if (!at) {
        at = heap_alloc(0x24);
        for (u32 b = 0; b < 2; ++b)
            if (!bars().by_key.count(w->hwnd << 2 | b)) scroll_state(w->hwnd, b).max = 100;
    } else if (!changed) {
        return;
    }
    u32 flags = 0;
    for (u32 b = 0; b < 2; ++b) {
        const ScrollState& s = scroll_state(w->hwnd, b);
        const i32 v[4] = {s.min, s.max, s.page, s.pos};
        std::memcpy(gp<void>(at + 4 + 16 * b), v, sizeof v);
        if (s.disabled) flags |= 3u << 2 * b;
    }
    *gp<u32>(at) = flags;
}

void scroll_forget(u64 hwnd) {
    for (u64 b = 0; b < 3; ++b) bars().by_key.erase(hwnd << 2 | b);
}

bool bar_on_left(const Window* w) { return ((w->exstyle() & 0x4000 /*WS_EX_LEFTSCROLLBAR*/) != 0) != mirrored(w); }

Rect scroll_bar_rect(Window* w, u32 bar) {
    Rect cl = w->client();
    if (bar == 2) return cl;
    if (bar == 1 && bar_on_left(w)) return Rect{cl.left - dp(17), cl.top, cl.left, cl.bottom};
    return bar == 1 ? Rect{cl.right, cl.top, cl.right + dp(17), cl.bottom} : Rect{cl.left, cl.bottom, cl.right, cl.bottom + dp(17)};
}

void draw_scroll_bar(Painter& p, Window* w, u32 bar, const Rect& at) {
    if (at.empty()) return;
    const Rect r = in_frame(w, at);  // the painter turns it back
    const ScrollState& s = scroll_state(w->hwnd, bar);
    bool v = bar == 1 || (bar == 2 && (w->style() & 1 /*SBS_VERT*/));
    Geometry g = geometry(s, v ? r.height() : r.width());
    const bool dark = bar < 2 && w->dark_bars;
    p.fill(r, dark ? 0x2B2B2B : 0xF0F0F0);
    const u32 ink = dark ? (g.thumb ? 0xA0A0A0 : 0x5A5A5A) : g.thumb ? 0x606060 : 0xBFBFBF;
    const u32 thumb = dark ? (s.tracking ? 0xA0A0A0 : 0x6B6B6B) : s.tracking ? 0x606060 : 0xCDCDCD;
    i32 mx = (r.left + r.right) / 2, my = (r.top + r.bottom) / 2;
    if (v) {
        arrow(p, mx, r.top + dp(kArrow) / 2, 0, ink);
        arrow(p, mx, r.bottom - dp(kArrow) / 2 - 1, 1, ink);
        if (g.thumb) {
            i32 y = r.top + dp(kArrow) + g.thumb_at;
            p.fill(Rect{r.left + dp(2), y, r.right - dp(2), y + g.thumb}, thumb);
        }
    } else {
        arrow(p, r.left + dp(kArrow) / 2, my, 2, ink);
        arrow(p, r.right - dp(kArrow) / 2 - 1, my, 3, ink);
        if (g.thumb) {
            i32 x = r.left + dp(kArrow) + g.thumb_at;
            p.fill(Rect{x, r.top + dp(2), x + g.thumb, r.bottom - dp(2)}, thumb);
        }
    }
}

static void redraw(Window* w, u32 bar) {
    if (bar < 2 && !(w->style() & (bar == 1 ? WS_VSCROLL : WS_HSCROLL))) return;
    if (!really_visible(w)) return;
    Painter p(w, bar < 2);
    draw_scroll_bar(p, w, bar, scroll_bar_rect(w, bar));
}

void draw_scroll_bars(Window* w) {
    // A program that has its client area where the bar would be wants none.
    const Rect all = w->rect();
    for (u32 bar = 0; bar < 2; ++bar) {
        const Rect r = scroll_bar_rect(w, bar);
        if (r.left >= all.left && r.top >= all.top && r.right <= all.right && r.bottom <= all.bottom) redraw(w, bar);
    }
}

void match_scroll_bars(Window* w) {
    // Controls that uxtheme draws may be dark. The name of the theme (SetWindowTheme) stays with uxtheme, so what is painted
    // beside the bars decides.
    if (!(w->style() & (WS_VSCROLL | WS_HSCROLL)) || w->frame_ours || !really_visible(w)) return;
    Painter p(w, false);
    const Rect in = offset(w->client(), -p.d.top_x, -p.d.top_y);
    if (!p.d.surface || !p.d.surface->external || in.empty()) return;
    int dark = 0, seen = 0;
    for (int i = 1; i < 6; ++i)
        for (int k = 1; k < 6; ++k) {
            const i32 x = in.left + in.width() * i / 6, y = in.top + in.height() * k / 6;
            if (x < 0 || y < 0 || x >= p.d.surface->width || y >= p.d.surface->height) continue;
            const u32 c = p.d.surface->row(y)[x];
            ++seen, dark += (c >> 16 & 0xFF) * 3 + (c >> 8 & 0xFF) * 6 + (c & 0xFF) < 800;
        }
    if (!seen || w->dark_bars == (dark * 2 > seen)) return;
    w->dark_bars = !w->dark_bars;
    draw_scroll_bars(w);
}

void track_scroll_bar(Call& c, Window* w, u32 bar, i32 x, i32 y) {
    u64 h = w->hwnd;
    bool v = bar == 1 || (bar == 2 && (w->style() & 1));
    Queue& q = queue_of(w->tid);
    Window* to = bar == 2 ? w->parent() : w;
    if (!to) return;
    u64 hto = to->hwnd, ctl = bar == 2 ? h : 0;
    u32 msg = v ? 0x115 : 0x114;  // WM_VSCROLL, WM_HSCROLL
    auto along = [&](i32 px, i32 py) {
        Rect r = scroll_bar_rect(w, bar);
        return v ? py - r.top : mirrored(w) ? r.right - 1 - px : px - r.left;
    };
    auto length = [&] {
        Rect r = scroll_bar_rect(w, bar);
        return v ? r.height() : r.width();
    };
    Geometry g = geometry(scroll_state(h, bar), length());
    Part part = part_at(g, along(x, y));
    if (part == NONE || !g.thumb) return;
    i32 grab = along(x, y) - dp(kArrow) - g.thumb_at;
    set_capture(q, h);
    auto send = [&](u32 code, i32 pos) {
        if (Window* t = window(hto)) send_message(c, t, msg, code | (u64(u32(pos) & 0xFFFF) << 16), ctl);
        return window(h) != nullptr;
    };
    // SB_LINEUP 0, SB_LINEDOWN 1, SB_PAGEUP 2, SB_PAGEDOWN 3, SB_THUMBPOSITION 4, SB_THUMBTRACK 5
    u32 code = part == LINE_UP ? 0 : part == LINE_DOWN ? 1 : part == PAGE_UP ? 2 : 3;
    if (part == THUMB) {
        ScrollState& s = scroll_state(h, bar);
        s.tracking = true;
        s.track = s.pos;
        redraw(w, bar);
    } else if (!send(code, 0)) {
        return;
    }
    u64 next = now_ms() + 400;
    while (window(h) && q.capture == h) {
        Msg m;
        const u32 seen = q.ev.seq.load();
        if (!next_message(c, q, 0, 0x200, 0x20E, true, m)) {
            if (part != THUMB && now_ms() >= next) {
                next = now_ms() + 50;
                i32 px, py;
                cursor_pos(px, py);
                Rect r = scroll_bar_rect(w, bar);
                bool over = px >= r.left && px < r.right && py >= r.top && py < r.bottom;
                if (over && part_at(geometry(scroll_state(h, bar), length()), along(px, py)) == part && !send(code, 0)) return;
            }
            // Let the window show what it scrolled to.
            Msg pm;
            if (next_message(c, q, 0, 0x0F, 0x0F, true, pm)) dispatch(c, pm);
            else if (!wait_for_mouse(q, seen, part == THUMB ? 500 : 25)) break;
            continue;
        }
        if (part == THUMB && (m.message == 0x200 || m.message == 0x202)) {
            ScrollState& s = scroll_state(h, bar);
            i32 pos = position_at(s, geometry(s, length()), along(m.x, m.y) - dp(kArrow) - grab);
            if (pos != s.track) {
                s.track = pos;
                redraw(w, bar);
                if (!send(5, pos)) return;
            }
        }
        if (m.message == 0x202) break;
    }
    Window* again = window(h);
    if (!again) return;
    if (q.capture == h) set_capture(q, 0);
    ScrollState& s = scroll_state(h, bar);
    i32 pos = s.track;
    s.tracking = false;
    if (part == THUMB && !send(4, pos)) return;
    if (!send(8 /*SB_ENDSCROLL*/, 0)) return;
    redraw(again, bar);
}

// NtUserSetScrollInfo(hwnd, bar, SCROLLINFO*, redraw) -> new position. SCROLLINFO {cbSize,
// fMask, nMin, nMax, nPage, nPos, nTrackPos}
NTSYS(NtUserSetScrollInfo) {
    u64 si = c.arg(2);
    Window* w = window(c.arg(0));
    if (!si || !w) return 0;
    u32 bar = c.arg32(1), mask = *gp<u32>(si + 4);
    PN_TRACE("    scroll bar %u: mask %x, %d..%d, page %d, pos %d", bar, mask, *gp<i32>(si + 8), *gp<i32>(si + 12), *gp<i32>(si + 16), *gp<i32>(si + 20));
    if (bar < 2) scroll_share(w, false);
    ScrollState& s = scroll_state(w->hwnd, bar);
    ScrollState old = s;
    if (mask & 1) {
        s.min = *gp<i32>(si + 8);
        s.max = std::max(s.min, *gp<i32>(si + 12));
    }
    if (mask & 2) s.page = std::clamp<i32>(*gp<i32>(si + 16), 0, s.max - s.min + 1);
    if (mask & 4) s.pos = *gp<i32>(si + 20);
    s.pos = std::max(std::min(s.pos, s.max - std::max(s.page - 1, 0)), s.min);
    bool scrolls = s.max - s.min + 1 > std::max(s.page, 1);
    if (bar < 2 && (mask & 3)) {
        // A bar with nothing to scroll is hidden, unless it is to be shown disabled.
        if (mask & 8 /*SIF_DISABLENOSCROLL*/) {
            s.disabled = !scrolls;
            scroll_share(w, true);
        } else {
            u32 bit = bar ? WS_VSCROLL : WS_HSCROLL;
            bool shown = (w->style() & bit) != 0;
            s.disabled = false;
            scroll_share(w, true);
            if (shown != scrolls) {
                w->style() ^= bit;
                const i32 pos = mask & 0x1000 ? old.pos : s.pos;
                set_window_pos(c, w, 0, 0, 0, 0, 0, 0x37 /*NOSIZE|NOMOVE|NOZORDER|NOACTIVATE|FRAMECHANGED*/);
                return static_cast<u64>(static_cast<u32>(pos));
            }
        }
    }
    if (bar < 2) scroll_share(w, true);
    const i32 pos = mask & 0x1000 ? old.pos : s.pos;  // SIF_RETURNOLDPOS, from SetScrollPos
    // uxtheme sets it without drawing first, and then once more.
    s.stale |= old.min != s.min || old.max != s.max || old.page != s.page || old.pos != s.pos || old.disabled != s.disabled;
    if (c.arg32(3) && s.stale) {
        s.stale = false;
        redraw(w, bar);
    }
    return static_cast<u64>(static_cast<u32>(pos));
}

// NtUserSBGetParms(hwnd, bar, SBDATA*, SCROLLINFO*)
NTSYS(NtUserSBGetParms) {
    u64 si = c.arg(3);
    if (!si || !window(c.arg(0))) return 0;
    const ScrollState& s = scroll_state(c.arg(0), c.arg32(1));
    u32 mask = *gp<u32>(si + 4);
    if (mask & 1) { *gp<i32>(si + 8) = s.min; *gp<i32>(si + 12) = s.max; }
    if (mask & 2) *gp<i32>(si + 16) = s.page;
    if (mask & 4) *gp<i32>(si + 20) = s.pos;
    if (mask & 0x10) *gp<i32>(si + 24) = s.tracking ? s.track : s.pos;
    return 1;
}

// NtUserShowScrollBar(hwnd, bar, show): SB_BOTH 3
NTSYS(NtUserShowScrollBar) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    u32 bar = c.arg32(1);
    if (bar == 2) {
        show_window(c, w, c.arg32(2) ? 5 : 0);
        return 1;
    }
    u32 bits = (bar != 1 ? WS_HSCROLL : 0) | (bar != 0 ? WS_VSCROLL : 0);
    u32 st = c.arg32(2) ? w->style() | bits : w->style() & ~bits;
    if (st != w->style()) {
        w->style() = st;
        set_window_pos(c, w, 0, 0, 0, 0, 0, 0x37);
    }
    return 1;
}

// NtUserEnableScrollBar(hwnd, bar, arrows): 3 disables both
NTSYS(NtUserEnableScrollBar) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    for (u32 b = 0; b < 3; ++b) {
        if (c.arg32(1) != b && !(c.arg32(1) == 3 && b < 2)) continue;
        scroll_state(w->hwnd, b).disabled = c.arg32(2) == 3;
        if (b < 2) scroll_share(w, true);
        redraw(w, b);
    }
    return 1;
}

// NtUserGetScrollBarInfo(hwnd, object, SCROLLBARINFO* {cbSize, rc@4, dxyLineButton@0x14, thumb top, bottom, reserved, state[6]})
NTSYS(NtUserGetScrollBarInfo) {
    Window* w = window(c.arg(0));
    u64 p = c.arg(2);
    if (!w || !p) return 0;
    i32 obj = static_cast<i32>(c.arg32(1));  // OBJID_HSCROLL -6, OBJID_VSCROLL -5, OBJID_CLIENT -4
    u32 bar = obj == -5 ? 1 : obj == -6 ? 0 : 2;
    Rect r = scroll_bar_rect(w, bar);
    bool v = bar == 1 || (bar == 2 && (w->style() & 1));
    Geometry g = geometry(scroll_state(w->hwnd, bar), v ? r.height() : r.width());
    *gp<Rect>(p + 4) = r;
    gp<i32>(p + 0x14)[0] = dp(kArrow);
    gp<i32>(p + 0x14)[1] = dp(kArrow) + g.thumb_at;
    gp<i32>(p + 0x14)[2] = dp(kArrow) + g.thumb_at + g.thumb;
    gp<i32>(p + 0x14)[3] = 0;
    for (int i = 0; i < 6; ++i) gp<u32>(p + 0x24)[i] = 0;
    bool there = bar == 2 || (w->style() & (bar == 1 ? WS_VSCROLL : WS_HSCROLL));
    gp<u32>(p + 0x24)[0] = there ? (g.thumb ? 0 : 1) : 0x8000;
    return 1;
}

}  // namespace pn::win32k
