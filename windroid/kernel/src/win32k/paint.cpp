// Painting: visible regions, update areas, WM_PAINT, scrolling, and the window frame.
#include <cstring>

#include "../boot.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "window.hpp"

namespace pn::win32k {

Rects visible_region(Window* w, bool whole, bool clip_children, bool clip_siblings) {
    Rects v;
    if (!w || !really_visible(w)) return v;
    Rect r = whole ? w->rect() : intersect(w->client(), w->rect());
    Window* desk = desktop();
    for (Window* p = w->parent(); p && p != desk; p = p->parent()) r = intersect(r, p->client());
    if (r.empty()) return v;
    v.push_back(r);
    auto shown = [](Window* k) { return k->visible() && !k->destroying && !(k->exstyle() & WS_EX_TRANSPARENT); };
    if (clip_children)
        for (Window* k = w->first_child(); k; k = k->next())
            if (shown(k)) subtract(v, k->rect());
    // Siblings above it, and above the windows it is in. A top-level window has its own surface.
    for (Window* k = w; k->parent() && k->parent() != desk; k = k->parent()) {
        if (!(k->style() & WS_CLIPSIBLINGS) || (k == w && !clip_siblings)) continue;
        for (Window* o = k->prev(); o; o = o->prev())
            if (shown(o)) subtract(v, o->rect());
    }
    return v;
}

void damage(const Rect& r0) {
    Rect r = intersect(r0, Rect{0, 0, screen_w(), screen_h()});  // views are no larger
    if (r.empty()) return;
    Display& s = display();
    bool first = s.dirty.empty();
    s.dirty = unite(s.dirty, r);
    if (first) s.ev.notify_all();
}

void damage(Window* w) {
    if (w && w->visible()) damage(w->rect());
}

void invalidate(Window* w, const Rect* r, bool erase, bool children) {
    if (!w || w == desktop() || !w->tid) return;
    Rect area = r ? intersect(*r, w->rect()) : w->rect();
    if (area.empty() || !really_visible(w)) return;
    Rect cl = intersect(area, w->client());
    if (!cl.empty()) {
        w->set_update(unite(w->update, cl));
        w->erase = w->erase || erase;
    }
    // Any part outside the client area is frame.
    if (!r || area.left < w->client().left || area.top < w->client().top || area.right > w->client().right ||
        area.bottom > w->client().bottom)
        w->ncpaint = true;
    if (children)
        for (Window* k = w->first_child(); k; k = k->next())
            if (k->visible()) invalidate(k, &area, erase, true);
    Queue& q = queue_of(w->tid);
    q.paint_pending = true;
    q.notify(0x20 /*QS_PAINT*/);
}

// A window that does not clip its children draws over them, so they have to be drawn after it.
void repaint_children(Window* w, const Rect& area) {
    if ((w->style() & WS_CLIPCHILDREN) || area.empty()) return;
    for (Window* k = w->first_child(); k; k = k->next())
        if (k->visible() && !intersect(area, k->rect()).empty()) invalidate(k, &area, true, true);
}

Window* window_to_paint(u32 tid) {
    for (;;) {
        Window* found = nullptr;
        each_descendant(desktop(), [&](Window* w) {
            if (found || w->tid != tid || w->destroying || w->server_proc) return;
            if ((!w->update.empty() || w->ncpaint) && really_visible(w)) found = w;
        });
        // A window whose only damage is its frame gets the frame drawn here, without WM_PAINT.
        if (!found || !found->update.empty()) return found;
        found->ncpaint = false;
        draw_frame(found);
    }
}

void update_now(Call& c, Window* w) {
    if (!w || w->dead) return;
    if (really_visible(w) && w->tid == w32(c).tid) {
        if (!w->update.empty()) send_message(c, w, 0x0F /*WM_PAINT*/, 0, 0);
        else if (w->ncpaint) {
            w->ncpaint = false;
            draw_frame(w);
        }
        if (w->dead) return;
    }
    std::vector<Window*> kids;
    for (Window* k = w->first_child(); k; k = k->next()) kids.push_back(k);
    for (Window* k : kids)
        if (!k->dead) update_now(c, k);
}

// Erases what is to be painted now and leaves the painting for WM_PAINT. Windows does so when a
// window is shown, moved or sized; dialogs that take WM_PAINT themselves rely on it.
void erase_now(Call& c, Window* w) {
    if (!w || w->dead || !w->visible()) return;
    if (w->erase && w->tid == w32(c).tid && really_visible(w)) {
        Rect u = intersect(w->update, w->client());
        if (!u.empty()) {
            repaint_children(w, u);
            u64 hdc = window_dc(w, false, &u);
            if (send_message(c, w, 0x14 /*WM_ERASEBKGND*/, hdc, 0)) w->erase = false;
            release_dc(hdc);
            if (w->dead) return;
        }
    }
    std::vector<Window*> kids;
    for (Window* k = w->first_child(); k; k = k->next()) kids.push_back(k);
    for (Window* k : kids)
        if (!k->dead) erase_now(c, k);
}

// The glyphs of the caption buttons, centred in b.
static void caption_glyph(Painter& p, const Rect& b, int kind, u32 px) {
    i32 x = (b.left + b.right) / 2 - 5, y = (b.top + b.bottom) / 2 - 5;
    auto box = [&](i32 l, i32 t, i32 n) {
        p.fill(Rect{l, t, l + n, t + 1}, px);
        p.fill(Rect{l, t + n - 1, l + n, t + n}, px);
        p.fill(Rect{l, t, l + 1, t + n}, px);
        p.fill(Rect{l + n - 1, t, l + n, t + n}, px);
    };
    if (kind == 0) {  // close
        p.line(x, y, x + 9, y + 9, px);
        p.line(x + 9, y, x, y + 9, px);
    } else if (kind == 1) {  // maximize
        box(x, y, 10);
    } else if (kind == 2) {  // restore
        box(x, y + 2, 8);
        p.fill(Rect{x + 2, y, x + 10, y + 1}, px);
        p.fill(Rect{x + 9, y, x + 10, y + 8}, px);
        p.fill(Rect{x + 8, y + 7, x + 10, y + 8}, px);
        p.fill(Rect{x + 2, y, x + 3, y + 2}, px);
    } else {  // minimize
        p.fill(Rect{x, y + 5, x + 10, y + 6}, px);
    }
}

// The buttons at the end of the caption, y0 being its top and x1 its right end. Returns where they begin.
static i32 caption_buttons(Painter& p, Window* w, i32 x1, i32 y0) {
    u32 style = w->style(), ex = w->exstyle(), ink = w->nc_active ? 0x000000 : 0x808080;
    if (!(style & WS_SYSMENU)) return x1;
    i32 bx = x1, bw = (style & WS_MINIMIZE) || (ex & WS_EX_TOOLWINDOW) ? 28 : 46;
    auto button = [&](u32 hit, int kind, u32 px) {
        bx -= bw;
        if (w->pressed == hit) p.fill(Rect{bx, y0, bx + bw, y0 + 22}, hit == 20 ? 0xF1707A : 0xCCCCCC);
        caption_glyph(p, Rect{bx, y0, bx + bw, y0 + 22}, kind, px);
    };
    button(20, 0, ink);
    if (style & (WS_MAXIMIZEBOX | WS_MINIMIZEBOX)) {
        button(9, (style & (WS_MAXIMIZE | WS_MINIMIZE)) ? 2 : 1, (style & WS_MAXIMIZEBOX) ? ink : 0xC0C0C0);
        button(8, 3, (style & WS_MINIMIZEBOX) ? ink : 0xC0C0C0);
    }
    return bx;
}

// The frame where it is extended into the client area, for the compositor to put behind the window.
void draw_glass(Painter& p, Window* w) {
    Rect r = w->rect();
    p.fill(r, 0xFFFFFF);
    if (w->client().top > r.top || !(w->style() & WS_THICKFRAME)) return;
    u32 line = to_pixel(w->nc_active ? sys_color(13) : 0xAAAAAA);
    p.fill(Rect{r.left, r.top, r.right, r.top + 1}, line);
    p.fill(Rect{r.left, r.top, r.left + 1, r.bottom}, line);
    p.fill(Rect{r.right - 1, r.top, r.right, r.bottom}, line);
    if ((w->style() & WS_CAPTION) == WS_CAPTION) caption_buttons(p, w, r.right - 8, r.top + 8);
}

// The strips of the client area with the frame behind, in screen coordinates; and what frame there is
// beside the client area where that takes the caption's place.
Rects glass_region(Window* w) {
    if (!w->glass) return {};
    Rect cl = w->client();
    const Rect& m = w->glass_margins;
    if (m.left < 0 || m.top < 0 || m.right < 0 || m.bottom < 0) return {cl};
    Rects out;
    for (const Rect& s : {Rect{cl.left, cl.top, cl.right, cl.top + m.top}, Rect{cl.left, cl.bottom - m.bottom, cl.right, cl.bottom},
                          Rect{cl.left, cl.top + m.top, cl.left + m.left, cl.bottom - m.bottom},
                          Rect{cl.right - m.right, cl.top + m.top, cl.right, cl.bottom - m.bottom}})
        if (Rect k = intersect(s, cl); !k.empty()) out.push_back(k);
    if (!out.empty() && m.top > 0 && cl.top == w->rect().top) out[0].left = w->rect().left, out[0].right = w->rect().right;
    return out;
}

// The title or the icon changed. A program that draws them itself, on the extended frame, does so again.
void redraw_title(Window* w) {
    if ((w->style() & WS_CAPTION) == WS_CAPTION) draw_frame(w);
    for (const Rect& g : glass_region(w)) invalidate(w, &g, false, false);
}

void draw_frame(Window* w) {
    if (!w || w == desktop() || w->dead || !really_visible(w)) return;
    Rect r = w->rect(), cl = w->client();
    u32 style = w->style(), ex = w->exstyle();
    if (w->server_proc) return;
    Painter p(w);
    if (!(style & WS_MINIMIZE)) subtract(p.d.clips, offset(cl, -p.d.top_x, -p.d.top_y));
    for (const Rect& g : glass_region(w)) damage(g);
    bool active = w->nc_active, top = !w->child();
    i32 x0 = r.left, y0 = r.top, x1 = r.right, y1 = r.bottom;
    auto frame = [&](i32 n, u32 px) {
        for (i32 i = 0; i < n; ++i) {
            p.fill(Rect{x0, y0, x1, y0 + 1}, px);
            p.fill(Rect{x0, y1 - 1, x1, y1}, px);
            p.fill(Rect{x0, y0, x0 + 1, y1}, px);
            p.fill(Rect{x1 - 1, y0, x1, y1}, px);
            ++x0; ++y0; --x1; --y1;
        }
    };
    u32 face = (style & WS_CAPTION) == WS_CAPTION ? 0xFFFFFF : to_pixel(sys_color(15));
    if (style & WS_MINIMIZE) {
        frame(1, 0xAAAAAA);
    } else if ((style & (WS_THICKFRAME | WS_DLGFRAME | WS_BORDER)) || (ex & WS_EX_DLGMODALFRAME)) {
        // A one-pixel outline in the accent colour or grey, the rest of the frame face colour.
        frame(1, to_pixel(top ? (active ? sys_color(13) : 0xAAAAAA) : sys_color(6)));
        i32 rest = frame_width(w) - 1;
        if (rest > 0) frame(rest, face);
    }
    if ((style & WS_CAPTION) == WS_CAPTION) {
        Rect cap{x0, y0, x1, (style & WS_MINIMIZE) ? y1 : y0 + 23};
        bool small = (ex & WS_EX_TOOLWINDOW) != 0;
        p.fill(cap, 0xFFFFFF);
        i32 bx = x1, tx = x0 + 8;
        u32 ink = active ? 0x000000 : 0x808080;
        if (style & WS_SYSMENU) {
            if (!small && !(ex & WS_EX_DLGMODALFRAME)) {
                u64 icon = w->icon_small ? w->icon_small : w->icon ? w->icon : w->cls->icon_small ? w->cls->icon_small : w->cls->icon;
                Rect ir = offset(Rect{x0 + 6, y0 + 3, x0 + 22, y0 + 19}, -p.d.top_x, -p.d.top_y);
                if (!draw_icon(p.d, icon, ir.left, ir.top, 16, 16)) {
                    p.fill(Rect{x0 + 6, y0 + 4, x0 + 21, y0 + 18}, to_pixel(sys_color(13)));
                    p.fill(Rect{x0 + 7, y0 + 7, x0 + 20, y0 + 17}, 0xFFFFFF);
                }
                tx = x0 + 28;
            }
            bx = caption_buttons(p, w, x1, y0);
        }
        p.text(Rect{tx, y0, bx - 4, y0 + 23}, tx, y0 + 4, w->title(), ink);
        y0 += 23;
    }
    if (style & WS_MINIMIZE) return;
    // The menu bar of a top-level window.
    if (top && w->menu) {
        Rect bar{x0, y0, x1, std::min(y0 + menu_bar_height(w), cl.top)};
        if (!bar.empty()) menu_bar_paint(p, w, bar);
        y0 = bar.bottom;
    }
    bool vs = style & WS_VSCROLL, hs = style & WS_HSCROLL;
    if (ex & (WS_EX_CLIENTEDGE | WS_EX_STATICEDGE)) {
        i32 n = ((ex & WS_EX_CLIENTEDGE) ? 2 : 0) + ((ex & WS_EX_STATICEDGE) ? 1 : 0);
        Rect e{cl.left - n, cl.top - n, cl.right + n + (vs ? 17 : 0), cl.bottom + n + (hs ? 17 : 0)};
        x0 = e.left; y0 = e.top; x1 = e.right; y1 = e.bottom;
        frame(1, 0x7A7A7A);
        if (n > 1) frame(n - 1, 0xFFFFFF);
    }
    if (vs) draw_scroll_bar(p, w, 1, scroll_bar_rect(w, 1));
    if (hs) draw_scroll_bar(p, w, 0, scroll_bar_rect(w, 0));
    if (vs && hs) p.fill(Rect{cl.right, cl.bottom, cl.right + 17, cl.bottom + 17}, 0xF0F0F0);
}

// ---- services -----------------------------------------------------------------------------

static Rect client_to_screen(Window* w, const Rect& r) { return offset(r, w->client().left, w->client().top); }

// NtUserInvalidateRect(hwnd, RECT*, bErase)
NTSYS(NtUserInvalidateRect) {
    Window* w = c.arg(0) ? window(c.arg(0)) : nullptr;
    if (!w) {  // the whole screen
        for (Window* k = desktop()->first_child(); k; k = k->next()) invalidate(k, nullptr, true, true);
        return 1;
    }
    if (u64 p = c.arg(1)) {
        Rect r = client_to_screen(w, *gp<Rect>(p));
        r = intersect(r, w->client());
        invalidate(w, &r, c.arg32(2) != 0, (w->style() & WS_CLIPCHILDREN) == 0);
    } else {
        Rect r = w->client();
        invalidate(w, &r, c.arg32(2) != 0, (w->style() & WS_CLIPCHILDREN) == 0);
    }
    return 1;
}

// NtUserInvalidateRgn(hwnd, hrgn, bErase)
NTSYS(NtUserInvalidateRgn) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    Rect r = w->client();
    invalidate(w, &r, c.arg32(2) != 0, true);
    return 1;
}

// NtUserValidateRect(hwnd, RECT*)
NTSYS(NtUserValidateRect) {
    Window* w = window(c.arg(0));
    if (!w) return 1;
    if (!c.arg(1)) w->set_update(Rect{});
    else {
        Rect r = client_to_screen(w, *gp<Rect>(c.arg(1)));
        Rect i = intersect(r, w->update);
        if (i.left == w->update.left && i.top == w->update.top && i.right == w->update.right &&
            i.bottom == w->update.bottom)
            w->set_update(Rect{});
    }
    if (w->update.empty()) w->erase = false;
    return 1;
}

// NtUserRedrawWindow(hwnd, RECT*, hrgn, flags)
NTSYS(NtUserRedrawWindow) {
    Window* w = c.arg(0) ? window(c.arg(0)) : desktop();
    if (!w) return 0;
    u32 fl = c.arg32(3);
    constexpr u32 RDW_INVALIDATE = 1, RDW_ERASE = 4, RDW_VALIDATE = 8, RDW_NOCHILDREN = 0x40, RDW_ALLCHILDREN = 0x80,
                  RDW_UPDATENOW = 0x100, RDW_ERASENOW = 0x200, RDW_FRAME = 0x400, RDW_NOFRAME = 0x800;
    if (w == desktop()) {
        if (fl & RDW_INVALIDATE)
            for (Window* k = w->first_child(); k; k = k->next()) invalidate(k, nullptr, true, true);
        return 1;
    }
    if (fl & RDW_INVALIDATE) {
        Rect r = (fl & RDW_FRAME) ? w->rect() : w->client();
        if (c.arg(1)) r = client_to_screen(w, *gp<Rect>(c.arg(1)));
        else if (auto rg = get_region(c.arg(2))) r = client_to_screen(w, bounds(rg->rects));
        invalidate(w, &r, (fl & RDW_ERASE) != 0,
                   (fl & RDW_ALLCHILDREN) || (!(w->style() & WS_CLIPCHILDREN) && !(fl & RDW_NOCHILDREN)));
        if ((fl & RDW_FRAME) && really_visible(w)) w->ncpaint = true;
    }
    if (fl & RDW_VALIDATE) {
        w->set_update(Rect{});
        w->erase = false;
        if (fl & RDW_NOFRAME) w->ncpaint = false;
    }
    if (fl & RDW_UPDATENOW) update_now(c, w);
    else if (fl & RDW_ERASENOW) erase_now(c, w);
    return 1;
}

NTSYS(NtUserUpdateWindow) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    update_now(c, w);
    return 1;
}

NTSYS(NtUserValidateRgn) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    w->set_update(Rect{});
    w->erase = false;
    return 1;
}

// NtUserGetUpdateRect(hwnd, RECT*, bErase)
NTSYS(NtUserGetUpdateRect) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    Rect u = intersect(w->update, w->client());
    if (u64 p = c.arg(1)) *gp<Rect>(p) = u.empty() ? Rect{} : offset(u, -w->client().left, -w->client().top);
    if (c.arg32(2) && w->erase && !u.empty()) {
        u64 hdc = window_dc(w, false, &u);
        if (send_message(c, w, 0x14, hdc, 0)) w->erase = false;
        release_dc(hdc);
    }
    return !u.empty();
}

// NtUserGetUpdateRgn(hwnd, hrgn, bErase) -> region type
NTSYS(NtUserGetUpdateRgn) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    Rect u = intersect(w->update, w->client());
    if (auto rg = get_region(c.arg(1))) {
        rg->rects.clear();
        if (!u.empty()) rg->rects.push_back(offset(u, -w->client().left, -w->client().top));
        region_changed(*rg);
    }
    return u.empty() ? 1 /*NULLREGION*/ : 2 /*SIMPLEREGION*/;
}

// ---- scrolling ----------------------------------------------------------------------------

// Moves the pixels of `area` (screen coordinates) that w shows; returns what is to be drawn
// anew: the area the source did not cover.
static Rects scroll_bits(Window* w, i32 dx, i32 dy, const Rect& area, const Rect& clip) {
    Rect to = intersect(intersect(offset(area, dx, dy), clip), w->client());
    Rects vis = visible_region(w, false, false);
    Rects fresh = intersect_with(vis, intersect(intersect(area, clip), w->client()));
    // Only what is wholly visible, source and destination, can be copied.
    Rects ok = intersect_all(intersect_with(vis, to), shifted(vis, dx, dy));
    Window* t = w->top();
    ensure_surface(t);
    i32 ox = t->rect().left, oy = t->rect().top;
    if (!ok.empty()) {
        Rect b = intersect(bounds(ok), offset(Rect{0, 0, t->surf_w, t->surf_h}, ox, oy));
        std::vector<u32> copy(size_t(std::max(b.width(), 0)) * std::max(b.height(), 0));
        for (i32 y = b.top; y < b.bottom; ++y)
            for (i32 x = b.left; x < b.right; ++x) {
                i32 sx = x - dx - ox, sy = y - dy - oy;
                if (sx >= 0 && sy >= 0 && sx < t->surf_w && sy < t->surf_h)
                    copy[size_t(y - b.top) * b.width() + (x - b.left)] = t->surf[size_t(sy) * t->surf_w + sx];
            }
        for (const Rect& r0 : ok) {
            Rect r = intersect(r0, b);
            for (i32 y = r.top; y < r.bottom; ++y)
                std::memcpy(t->surf + size_t(y - oy) * t->surf_w + (r.left - ox),
                            copy.data() + size_t(y - b.top) * b.width() + (r.left - b.left), size_t(r.width()) * 4);
        }
        damage(b);
    }
    for (const Rect& r : intersect_with(vis, to)) add(fresh, r);
    for (const Rect& r : ok) subtract(fresh, r);
    return fresh;
}

static void give_update(u64 hrgn, u64 prect, const Rects& fresh, i32 ox, i32 oy) {
    Rects local = shifted(fresh, -ox, -oy);
    if (auto rg = get_region(hrgn)) {
        rg->rects = local;
        region_changed(*rg);
    }
    if (prect) *gp<Rect>(prect) = bounds(local);
}

// NtUserScrollWindowEx(hwnd, dx, dy, RECT* scroll, RECT* clip, hrgnUpdate, RECT* update, flags)
NTSYS(NtUserScrollWindowEx) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    i32 dx = static_cast<i32>(c.arg32(1)), dy = static_cast<i32>(c.arg32(2));
    Rect cl = w->client();
    Rect area = c.arg(3) ? offset(*gp<Rect>(c.arg(3)), cl.left, cl.top) : cl;
    Rect clip = c.arg(4) ? offset(*gp<Rect>(c.arg(4)), cl.left, cl.top) : cl;
    u32 fl = c.arg32(7);
    if (!really_visible(w)) return 1;
    // What was waiting to be painted moves along.
    if (!w->update.empty()) w->set_update(intersect(unite(w->update, offset(w->update, dx, dy)), cl));
    Rects fresh = scroll_bits(w, dx, dy, area, clip);
    if (fl & 1 /*SW_SCROLLCHILDREN*/) {
        std::vector<Window*> kids;
        for (Window* k = w->first_child(); k; k = k->next())
            if (!c.arg(3) || !intersect(k->rect(), area).empty()) kids.push_back(k);
        for (Window* k : kids) {
            offset_window(k, dx, dy);
            ++layout_generation();
            Rect r = k->rect();
            post_message(k, 0x03 /*WM_MOVE*/, 0, u64(u32(r.left - cl.left) & 0xFFFF) | (u64(u32(r.top - cl.top) & 0xFFFF) << 16));
        }
    }
    give_update(c.arg(5), c.arg(6), fresh, cl.left, cl.top);
    if (fl & 6 /*SW_INVALIDATE | SW_ERASE*/)
        for (const Rect& r : fresh) invalidate(w, &r, (fl & 4) != 0, true);
    return fresh.empty() ? 1 : fresh.size() == 1 ? 2 : 3;
}

// NtUserScrollDC(hdc, dx, dy, RECT* scroll, RECT* clip, hrgnUpdate, RECT* update)
NTSYS(NtUserScrollDC) {
    auto d = dc_get(c.arg(0));
    if (!d) return 0;
    Window* w = d->hwnd ? window(d->hwnd) : nullptr;
    i32 dx = static_cast<i32>(c.arg32(1)), dy = static_cast<i32>(c.arg32(2));
    if (!w || w == desktop()) {
        Rect a = c.arg(3) ? *gp<Rect>(c.arg(3)) : dc_bounds(*d);
        blit(*d, a.left + dx, a.top + dy, a.width(), a.height(), d.get(), a.left, a.top, a.width(), a.height(), 0xCC0020);
        return 1;
    }
    Rect cl = w->client();
    Rect area = c.arg(3) ? offset(*gp<Rect>(c.arg(3)), cl.left, cl.top) : cl;
    Rect clip = c.arg(4) ? offset(*gp<Rect>(c.arg(4)), cl.left, cl.top) : cl;
    give_update(c.arg(5), c.arg(6), scroll_bits(w, dx, dy, area, clip), cl.left, cl.top);
    return 1;
}

}  // namespace pn::win32k
