// Region objects, and the clip region of a DC.
#include <cstring>

#include "../log.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

std::shared_ptr<Region> region(u64 h) { return get_region(h); }
u64 kind(const Rects& r) { return r.empty() ? 1 : r.size() == 1 ? 2 : 3; }  // NULL, SIMPLE, COMPLEXREGION

u64 new_region(Rects r) {
    auto g = std::make_shared<Region>();
    g->rects = std::move(r);
    g->user = attr_alloc();
    region_changed(*g);
    return gdi_insert(g);
}

// Rows in order, as regions are given out: top to bottom, left to right, in bands.
Rects banded(const Rects& a) {
    std::vector<i32> ys;
    for (const Rect& r : a) {
        ys.push_back(r.top);
        ys.push_back(r.bottom);
    }
    std::sort(ys.begin(), ys.end());
    ys.erase(std::unique(ys.begin(), ys.end()), ys.end());
    Rects out;
    size_t before = 0;
    for (size_t i = 0; i + 1 < ys.size(); ++i) {
        Rects line;
        for (const Rect& r : a)
            if (r.top <= ys[i] && r.bottom >= ys[i + 1]) line.push_back(Rect{r.left, ys[i], r.right, ys[i + 1]});
        std::sort(line.begin(), line.end(), [](const Rect& p, const Rect& q) { return p.left < q.left; });
        Rects joined;
        for (const Rect& r : line) {
            if (!joined.empty() && joined.back().right == r.left) joined.back().right = r.right;
            else joined.push_back(r);
        }
        bool same = !joined.empty() && out.size() - before == joined.size();
        for (size_t k = 0; same && k < joined.size(); ++k)
            same = out[before + k].left == joined[k].left && out[before + k].right == joined[k].right && out[before + k].bottom == ys[i];
        if (same) {
            for (size_t k = before; k < out.size(); ++k) out[k].bottom = ys[i + 1];
        } else {
            before = out.size();
            out.insert(out.end(), joined.begin(), joined.end());
        }
    }
    return out;
}

Rects combine(const Rects& a, const Rects& b, u32 mode) {
    Rects out;
    switch (mode) {
    case 1: out = intersect_all(a, b); break;  // RGN_AND
    case 2:                                     // RGN_OR
        out = a;
        for (const Rect& r : b) add(out, r);
        break;
    case 3: {                                   // RGN_XOR
        out = a;
        for (const Rect& r : b) subtract(out, r);
        Rects other = b;
        for (const Rect& r : a) subtract(other, r);
        out.insert(out.end(), other.begin(), other.end());
        break;
    }
    case 4:                                     // RGN_DIFF
        out = a;
        for (const Rect& r : b) subtract(out, r);
        break;
    default: out = a;                           // RGN_COPY
    }
    return banded(out);
}

// The program's coordinates to those relative to the DC's device origin.
Rect device(Dc& d, Call& c, int at) {
    Rect r{i32(c.arg32(at)), i32(c.arg32(at + 1)), i32(c.arg32(at + 2)), i32(c.arg32(at + 3))};
    if (r.left > r.right) std::swap(r.left, r.right);
    if (r.top > r.bottom) std::swap(r.top, r.bottom);
    return offset(on_surface(d, r), -d.base_x, -d.base_y);
}

void set_clip(Dc& d, Rects r) {
    d.region = std::move(r);
    d.has_region = true;
    d.layout = ~0ull;
}

// What clips the DC now, for operations that start from "everything".
Rects current_clip(Dc& d) {
    if (d.has_region) return d.region;
    return Rects{Rect{-32768, -32768, 32767, 32767}};
}

}  // namespace

namespace {
constexpr u32 kRegionValid = 0x10, kRegionDirty = 0x20;
}

void region_changed(Region& r) {
    if (!r.user) return;
    *gp<u32>(r.user) = kRegionValid;
    *gp<u32>(r.user + 4) = static_cast<u32>(kind(r.rects));
    *gp<Rect>(r.user + 8) = bounds(r.rects);
}

std::shared_ptr<Region> get_region(u64 h) {
    auto r = gdi_get_as<Region>(h, GDI_REGION);
    if (r && r->user && (*gp<u32>(r->user) & kRegionDirty)) {
        Rect box = *gp<Rect>(r->user + 8);
        r->rects = *gp<u32>(r->user + 4) == 1 || box.empty() ? Rects{} : Rects{box};
        region_changed(*r);
    }
    return r;
}

NTSYS(NtGdiCreateRectRgn) {
    Rect r{i32(c.arg32(0)), i32(c.arg32(1)), i32(c.arg32(2)), i32(c.arg32(3))};
    if (r.left > r.right) std::swap(r.left, r.right);
    if (r.top > r.bottom) std::swap(r.top, r.bottom);
    return new_region(r.empty() ? Rects{} : Rects{r});
}

NTSYS(NtGdiCreateRoundRectRgn) {
    Rect r{i32(c.arg32(0)), i32(c.arg32(1)), i32(c.arg32(2)), i32(c.arg32(3))};
    return new_region(polygon_rects(ellipse_points(r, i32(c.arg32(4)), i32(c.arg32(5)))));
}

NTSYS(NtGdiCreateEllipticRgn) {
    Rect r{i32(c.arg32(0)), i32(c.arg32(1)), i32(c.arg32(2)), i32(c.arg32(3))};
    return new_region(polygon_rects(ellipse_points(r, r.width(), r.height())));
}

// NtGdiExtCreateRegion(XFORM*, size, RGNDATA*)
NTSYS(NtGdiExtCreateRegion) {
    u64 p = c.arg(2);
    if (!p || *gp<u32>(p) < 32) return 0;
    u32 n = *gp<u32>(p + 8);
    if (u64(n) * 16 + 32 > c.arg32(1)) return 0;
    Rects r;
    for (u32 i = 0; i < n; ++i)
        if (Rect k = gp<Rect>(p + *gp<u32>(p))[i]; !k.empty()) add(r, k);
    return new_region(banded(r));
}

// NtGdiSetRectRgn(h, l, t, r, b)
NTSYS(NtGdiSetRectRgn) {
    auto g = region(c.arg(0));
    if (!g) return 0;
    Rect r{i32(c.arg32(1)), i32(c.arg32(2)), i32(c.arg32(3)), i32(c.arg32(4))};
    if (r.left > r.right) std::swap(r.left, r.right);
    if (r.top > r.bottom) std::swap(r.top, r.bottom);
    g->rects = r.empty() ? Rects{} : Rects{r};
    region_changed(*g);
    return 1;
}

// NtGdiCombineRgn(dst, a, b, mode)
NTSYS(NtGdiCombineRgn) {
    auto d = region(c.arg(0)), a = region(c.arg(1)), b = region(c.arg(2));
    u32 mode = c.arg32(3);
    if (!d || !a || (mode != 5 && !b)) return 0;
    d->rects = combine(a->rects, b ? b->rects : Rects{}, mode);
    region_changed(*d);
    return kind(d->rects);
}

NTSYS(NtGdiOffsetRgn) {
    auto g = region(c.arg(0));
    if (!g) return 0;
    g->rects = shifted(g->rects, i32(c.arg32(1)), i32(c.arg32(2)));
    region_changed(*g);
    return kind(g->rects);
}

NTSYS(NtGdiGetRgnBox) {
    auto g = region(c.arg(0));
    if (!g || !c.arg(1)) return 0;
    *gp<Rect>(c.arg(1)) = bounds(g->rects);
    return kind(g->rects);
}

NTSYS(NtGdiEqualRgn) {
    auto a = region(c.arg(0)), b = region(c.arg(1));
    if (!a || !b) return 0;
    Rects x = banded(a->rects), y = banded(b->rects);
    return x.size() == y.size() && (x.empty() || std::memcmp(x.data(), y.data(), x.size() * sizeof(Rect)) == 0);
}

NTSYS(NtGdiPtInRegion) {
    auto g = region(c.arg(0));
    i32 x = i32(c.arg32(1)), y = i32(c.arg32(2));
    if (g)
        for (const Rect& r : g->rects)
            if (x >= r.left && x < r.right && y >= r.top && y < r.bottom) return 1;
    return 0;
}

NTSYS(NtGdiRectInRegion) {
    auto g = region(c.arg(0));
    return g && c.arg(1) && !intersect_with(g->rects, *gp<Rect>(c.arg(1))).empty();
}

// NtGdiGetRegionData(h, size, RGNDATA*) -> bytes
NTSYS(NtGdiGetRegionData) {
    auto g = region(c.arg(0));
    if (!g) return 0;
    u32 n = static_cast<u32>(g->rects.size()), need = 32 + n * 16;
    u64 p = c.arg(2);
    if (!p) return need;
    if (c.arg32(1) < need) return 0;
    u32 head[4] = {32, 1, n, n * 16};
    std::memcpy(gp<void>(p), head, 16);
    *gp<Rect>(p + 16) = bounds(g->rects);
    if (n) std::memcpy(gp<void>(p + 32), g->rects.data(), n * 16);
    return need;
}

// ---- a DC's clip region -------------------------------------------------------------------

// NtGdiExtSelectClipRgn(hdc, hrgn, mode): device coordinates, which gdi32 has turned already for a layout from the right
NTSYS(NtGdiExtSelectClipRgn) {
    auto d = dc_get(c.arg(0));
    if (!d) return 0;
    auto g = region(c.arg(1));
    u32 mode = c.arg32(2) & 0xF;
    if (!g) {
        if (c.arg(1) || mode != 5) return 0;
        d->has_region = false;
        d->region.clear();
        d->layout = ~0ull;
    } else if (mode == 5) {
        set_clip(*d, g->rects);
    } else {
        set_clip(*d, combine(current_clip(*d), g->rects, mode));
    }
    dc_get(d->handle);
    return kind(d->clips);
}

NTSYS(NtGdiIntersectClipRect) {
    auto d = dc_get(c.arg(0));
    if (!d) return 0;
    set_clip(*d, intersect_with(current_clip(*d), device(*d, c, 1)));
    dc_get(d->handle);
    return kind(d->clips);
}

NTSYS(NtGdiExcludeClipRect) {
    auto d = dc_get(c.arg(0));
    if (!d) return 0;
    Rects r = current_clip(*d);
    subtract(r, device(*d, c, 1));
    set_clip(*d, std::move(r));
    dc_get(d->handle);
    return kind(d->clips);
}

NTSYS(NtGdiOffsetClipRgn) {
    auto d = dc_get(c.arg(0));
    if (!d) return 0;
    if (d->has_region) set_clip(*d, shifted(d->region, d->mirrored() ? -i32(c.arg32(1)) : i32(c.arg32(1)), i32(c.arg32(2))));
    dc_get(d->handle);
    return kind(d->clips);
}

// NtGdiGetAppClipBox(hdc, RECT*): in the program's coordinates
NTSYS(NtGdiGetAppClipBox) {
    auto d = dc_get(c.arg(0));
    if (!d || !c.arg(1)) return 0;
    Rect b = dc_bounds(*d);
    *gp<Rect>(c.arg(1)) = b.empty() ? Rect{} : from_surface(*d, b);
    return kind(d->clips);
}

// NtGdiGetRandomRgn(hdc, hrgn, which): 1 the clip region, 3 it within the metaregion, 4 what shows (on the screen)
NTSYS(NtGdiGetRandomRgn) {
    auto d = dc_get(c.arg(0));
    auto g = region(c.arg(1));
    if (!d || !g) return ~0ull;
    switch (c.arg32(2)) {
    case 4: {
        Rects r;
        if (Window* w = d->hwnd ? window(d->hwnd) : nullptr) r = visible_region(w, d->whole, d->clip_children, d->clip_siblings);
        else if (d->surface) r.push_back(Rect{0, 0, d->surface->width, d->surface->height});
        g->rects = r;
        region_changed(*g);
        return 1;
    }
    default:
        if (!d->has_region) return 0;
        g->rects = d->region;
        region_changed(*g);
        return 1;
    }
}

NTSYS(NtGdiPtVisible) {
    auto d = dc_get(c.arg(0));
    return d && !clipped_out(*d, pixel_x(*d, i32(c.arg32(1))), d->org_y + i32(c.arg32(2)));
}

// NtGdiFillRgn(hdc, hrgn, hbrush)
NTSYS(NtGdiFillRgn) {
    auto d = dc_get(c.arg(0));
    auto g = region(c.arg(1));
    if (!d || !g) return 0;
    for (const Rect& r : g->rects) fill_brush(*d, on_surface(*d, r), c.arg(2));
    return 1;
}

NTSYS(NtGdiInvertRgn) {
    auto d = dc_get(c.arg(0));
    auto g = region(c.arg(1));
    if (!d || !g) return 0;
    for (const Rect& r : g->rects) fill(*d, on_surface(*d, r), 0, 0x550009);
    return 1;
}

// NtGdiFrameRgn(hdc, hrgn, hbrush, cx, cy)
NTSYS(NtGdiFrameRgn) {
    auto d = dc_get(c.arg(0));
    auto g = region(c.arg(1));
    if (!d || !g) return 0;
    i32 w = i32(c.arg32(3)), h = i32(c.arg32(4));
    Rects in = intersect_all(intersect_all(shifted(g->rects, w, 0), shifted(g->rects, -w, 0)),
                             intersect_all(shifted(g->rects, 0, h), shifted(g->rects, 0, -h)));
    Rects edge = g->rects;
    for (const Rect& r : in) subtract(edge, r);
    for (const Rect& r : edge) fill_brush(*d, on_surface(*d, r), c.arg(2));
    return 1;
}

NTSYS(NtGdiFlush) { return 0; }

}  // namespace pn::win32k
