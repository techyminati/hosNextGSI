// Moving and sizing a window with the pointer or the arrow keys.
#include "../boot.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "window.hpp"

namespace pn::win32k {

static u64 send_rect(Call& c, Window* w, u32 msg, u64 wp, Rect& r) {
    HeapBlock b(sizeof(Rect));
    *gp<Rect>(b.p) = r;
    u64 res = send_message(c, w, msg, wp, b.p);
    r = *gp<Rect>(b.p);
    return res;
}

// hit: HTCAPTION 2 moves; HTLEFT 10 ... HTBOTTOMRIGHT 17 size.
void move_size_loop(Call& c, Window* w, u32 hit, bool keyboard, u64 from) {
    u64 h = w->hwnd;
    Queue& q = queue_of(w->tid);
    i32 sx, sy;
    if (keyboard) set_cursor_pos((w->rect().left + w->rect().right) / 2, w->rect().top + 12);
    cursor_pos(sx, sy);
    if (!keyboard) {  // where the button went down; the pointer may be further by now
        sx = static_cast<i16>(from);
        sy = static_cast<i16>(from >> 16);
    }
    bool move = hit == 2;
    if (move && (w->style() & WS_MINIMIZE)) return;
    bool maximized = (w->style() & WS_MAXIMIZE) != 0;
    if (maximized && !move) return;
    bool left = hit == 10 || hit == 13 || hit == 16, right = hit == 11 || hit == 14 || hit == 17;
    bool top = hit == 12 || hit == 13 || hit == 14, bottom = hit == 15 || hit == 16 || hit == 17;
    MinMaxInfo mm = min_max_info(c, w);
    if (w->dead) return;
    Rect start = w->rect(), now = start;
    set_capture(q, h);
    q.move_size = h;
    send_message(c, w, 0x231 /*WM_ENTERSIZEMOVE*/, 0, 0);
    bool moved = false, cancelled = false;
    while (window(h) && q.capture == h) {
        Msg m;
        if (!next_message(c, q, 0, 0, 0, true, m)) {
            wait_for_message(q);
            continue;
        }
        bool done = false;
        if (m.message == 0x100 || m.message == 0x104) {
            i32 dx = 0, dy = 0;
            switch (m.wParam) {
            case 0x1B: cancelled = done = true; break;
            case 0x0D: done = true; break;
            case 0x25: dx = -10; break;
            case 0x27: dx = 10; break;
            case 0x26: dy = -10; break;
            case 0x28: dy = 10; break;
            }
            if (dx || dy) {
                i32 x, y;
                cursor_pos(x, y);
                set_cursor_pos(x + dx, y + dy);
                cursor_pos(m.x, m.y);
                if (keyboard && !move && !left && !right && !top && !bottom) {
                    left = dx < 0; right = dx > 0; top = dy < 0; bottom = dy > 0;
                }
                m.message = 0x200;
            }
        }
        if (m.message == 0x200 || m.message == 0x202) {
            i32 dx = m.x - sx, dy = m.y - sy;
            if (m.message == 0x202) done = true;
            if (!moved && !keyboard && std::abs(dx) < 4 && std::abs(dy) < 4) {
                if (done) break;
                continue;
            }
            if (maximized && move) {
                // Dragging a maximized window takes it off the maximized size, under the pointer.
                if (!moved && dy < 8 && std::abs(dx) < 24 && !done) continue;
                if (done && !moved) break;
                Rect n = w->have_normal ? w->normal : start;
                i32 off = static_cast<i32>(i64(sx - start.left) * n.width() / std::max(1, start.width()));
                w->normal = Rect{sx - off, start.top + 8, sx - off + n.width(), start.top + 8 + n.height()};
                w->have_normal = true;
                show_window(c, w, 9);
                if (w->dead) return;
                maximized = false;
                start = now = w->rect();
            }
            moved = true;
            Rect r = start;
            if (move) {
                // The caption stays where a finger can reach it.
                dy = std::max(dy, -start.top);
                dy = std::min(dy, screen_h() - 24 - start.top);
                r = offset(start, dx, dy);
            } else {
                if (left) r.left = std::clamp(r.left + dx, r.right - mm.max_track[0], r.right - mm.min_track[0]);
                if (right) r.right = std::clamp(r.right + dx, r.left + mm.min_track[0], r.left + mm.max_track[0]);
                if (top) r.top = std::clamp(r.top + dy, r.bottom - mm.max_track[1], r.bottom - mm.min_track[1]);
                if (bottom) r.bottom = std::clamp(r.bottom + dy, r.top + mm.min_track[1], r.top + mm.max_track[1]);
            }
            if (r.left != now.left || r.top != now.top || r.right != now.right || r.bottom != now.bottom) {
                static const u8 edge[] = {1, 2, 3, 4, 5, 6, 7, 8};  // WMSZ_* for HTLEFT..HTBOTTOMRIGHT
                send_rect(c, w, move ? 0x216 /*WM_MOVING*/ : 0x214 /*WM_SIZING*/, move ? 9 : edge[(hit - 10) & 7], r);
                if (w->dead) return;
                now = r;
                Rect pc = w->child() && w->parent() ? w->parent()->client() : Rect{};
                set_window_pos(c, w, 0, r.left - pc.left, r.top - pc.top, r.width(), r.height(), 0x14 | (move ? 1 : 0));
                if (w->dead) return;
                if (!move) update_now(c, w);
            }
            if (done) break;
            continue;
        }
        if (done) break;
        dispatch(c, m);
    }
    Window* again = window(h);
    q.move_size = 0;
    if (!again) return;
    if (q.capture == h) set_capture(q, 0);
    if (cancelled && moved) {
        Rect pc = w->child() && w->parent() ? w->parent()->client() : Rect{};
        set_window_pos(c, w, 0, start.left - pc.left, start.top - pc.top, start.width(), start.height(), 0x14);
    }
    if (!w->dead) send_message(c, w, 0x232 /*WM_EXITSIZEMOVE*/, 0, 0);
}

}  // namespace pn::win32k
