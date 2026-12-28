// Regions as lists of disjoint rectangles.
#include "draw.hpp"
#include "gdi.hpp"

namespace pn::win32k {

void subtract(Rects& a, const Rect& r) {
    if (r.empty()) return;
    Rects out;
    out.reserve(a.size() + 4);
    for (const Rect& k : a) {
        Rect i = intersect(k, r);
        if (i.empty()) {
            out.push_back(k);
            continue;
        }
        if (k.top < i.top) out.push_back(Rect{k.left, k.top, k.right, i.top});
        if (k.left < i.left) out.push_back(Rect{k.left, i.top, i.left, i.bottom});
        if (i.right < k.right) out.push_back(Rect{i.right, i.top, k.right, i.bottom});
        if (i.bottom < k.bottom) out.push_back(Rect{k.left, i.bottom, k.right, k.bottom});
    }
    a = std::move(out);
}

Rects intersect_with(const Rects& a, const Rect& r) {
    Rects out;
    for (const Rect& k : a) {
        Rect i = intersect(k, r);
        if (!i.empty()) out.push_back(i);
    }
    return out;
}

Rects intersect_all(const Rects& a, const Rects& b) {
    Rects out;
    for (const Rect& r : b) {
        Rects part = intersect_with(a, r);
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

void add(Rects& a, const Rect& r) {
    if (r.empty()) return;
    subtract(a, r);
    a.push_back(r);
}

Rects shifted(const Rects& a, i32 dx, i32 dy) {
    Rects out = a;
    for (Rect& r : out) r = offset(r, dx, dy);
    return out;
}

Rect bounds(const Rects& a) {
    Rect b;
    for (const Rect& r : a) b = unite(b, r);
    return b;
}

}  // namespace pn::win32k
