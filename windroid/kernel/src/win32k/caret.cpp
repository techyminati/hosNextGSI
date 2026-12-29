// The caret: one per session here, drawn over the frame when it is composed.
#include <algorithm>

#include "../syscall.hpp"
#include "draw.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

struct Caret {
    u64 hwnd = 0;
    i32 x = 0, y = 0, width = 1, height = 16;
    i32 hidden = 1;  // a new caret starts hidden
    svector<u32> bits;  // a caret made from a bitmap: what is XORed in; otherwise all ones
};
Caret& caret() { return shared_state<Caret>(SLOT_CARET); }

Rect place(const Caret& k) {  // on the screen, whether shown or not
    Window* w = window(k.hwnd);
    if (!w || !really_visible(w) || (w->top()->style() & WS_MINIMIZE)) return Rect{};
    Rect cl = w->client();
    return intersect(cl, Rect{cl.left + k.x, cl.top + k.y, cl.left + k.x + k.width, cl.top + k.y + k.height});
}

void changed(const Rect& before) {
    damage(before);
    damage(place(caret()));
    if (caret().hwnd) window_event(EVENT_LOCATION, caret().hwnd, OBJID_CARET);
}

}  // namespace

bool caret_position(Rect& r, Rect* in) {
    r = place(caret());
    if (Window* w = window(caret().hwnd); w && in) *in = w->client();
    return !r.empty();
}

void draw_caret(u32* pixels, i32 width, i32 height, const Rect& part) {
    Caret& k = caret();
    if (!k.hwnd || k.hidden > 0) return;
    Window* w = window(k.hwnd);
    if (!w) return;
    Rect at = offset(Rect{0, 0, k.width, k.height}, w->client().left + k.x, w->client().top + k.y);
    // Only where its window shows.
    Rect r = intersect(intersect(place(k), part), Rect{0, 0, width, height});
    if (r.empty() || !in_front_view(w) || window_from_point(r.left, r.top, true) == nullptr || window_from_point(r.left, r.top, true)->top() != w->top())
        return;
    for (i32 y = r.top; y < r.bottom; ++y)
        for (i32 x = r.left; x < r.right; ++x) {
            u32 v = 0x00FFFFFF;
            if (size_t i = size_t(y - at.top) * k.width + size_t(x - at.left); !k.bits.empty()) v = i < k.bits.size() ? k.bits[i] : 0;
            pixels[size_t(y) * width + x] ^= v;
        }
}

// NtUserCreateCaret(hwnd, hbitmap, width, height)
NTSYS(NtUserCreateCaret) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    Caret& k = caret();
    Rect before = place(k);
    k = Caret{};
    k.hwnd = w->hwnd;
    i32 cw = static_cast<i32>(c.arg32(2)), ch = static_cast<i32>(c.arg32(3));
    k.width = cw > 0 ? cw : 1;
    k.height = ch > 0 ? ch : 16;
    if (u64 h = c.arg(1); h == 1) {  // a grey one
        k.bits.assign(size_t(k.width) * k.height, 0x7F7F7F);
    } else if (auto b = h ? gdi_get_as<Bitmap>(h, GDI_BITMAP) : nullptr) {
        k.width = b->width;
        k.height = b->height;
        if (b->shadow) b->load();
        for (i32 y = 0; y < b->height; ++y)
            for (i32 x = 0; x < b->width; ++x) k.bits.push_back(b->row(y)[x] & 0xFFFFFF);
    }
    changed(before);
    return 1;
}

NTSYS(NtUserDestroyCaret) {
    Caret& k = caret();
    Window* w = window(k.hwnd);
    if (w && w->tid != w32(c).tid) return 0;  // another program's
    Rect before = place(k);
    k = Caret{};
    changed(before);
    return 1;
}

// NtUserShowCaret(hwnd) / NtUserHideCaret(hwnd): hwnd 0 means the caret's window. Hiding
// counts; each show undoes one hide.
static u64 show_hide(u64 hwnd, bool show) {
    Caret& k = caret();
    if (!k.hwnd || (hwnd && hwnd != k.hwnd)) return 0;
    if (!show) ++k.hidden;
    else if (k.hidden > 0) --k.hidden;
    damage(place(k));
    window_event(show ? EVENT_SHOW : EVENT_HIDE, k.hwnd, OBJID_CARET);
    return 1;
}
NTSYS(NtUserShowCaret) { return show_hide(c.arg(0), true); }
NTSYS(NtUserHideCaret) { return show_hide(c.arg(0), false); }

// NtUserSetCaretPos(x, y): client coordinates of the caret's window
NTSYS(NtUserSetCaretPos) {
    Caret& k = caret();
    if (!k.hwnd) return 0;
    Rect before = place(k);
    k.x = static_cast<i32>(c.arg32(0));
    k.y = static_cast<i32>(c.arg32(1));
    changed(before);
    return 1;
}

NTSYS(NtUserGetCaretPos) {
    if (!c.arg(0)) return 0;
    Caret& k = caret();
    gp<i32>(c.arg(0))[0] = k.x;
    gp<i32>(c.arg(0))[1] = k.y;
    return k.hwnd != 0;
}

NTSYS(NtUserGetCaretBlinkTime) { return 530; }
NTSYS(NtUserSetCaretBlinkTime) { return 1; }

}  // namespace pn::win32k
