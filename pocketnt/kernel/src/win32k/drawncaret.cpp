// Programs that draw their caret themselves (browsers, editors, most toolkits) tell nobody where it is, and a phone's
// keyboard is to come when the user touches a text field. So after a click the picture is looked at while it is
// composed: a caret is an upright bar of one colour that appears where there was nothing, or goes and leaves nothing,
// in a window where the pointer is the one for text. Where one click selects all that is in a field there is no caret,
// but a band of the colour for that. Only the composing thread uses this.
#include <algorithm>
#include <cstdlib>
#include <vector>

#include "../log.hpp"
#include "draw.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

constexpr u32 IBEAM = 32513;
constexpr u64 kLook = 2500, kBlink = 1700;  // ms: how long after a click, and when a caret must have been seen again

bool alike(u32 a, u32 b) {
    for (int sh : {16, 8, 0})
        if (std::abs(i32(a >> sh & 0xFF) - i32(b >> sh & 0xFF)) > 24) return false;
    return true;
}

// Part of a picture as it was.
struct Copy {
    Rect at;
    std::vector<u32> px;
    void take(const u32* from, i32 stride, const Rect& r) {
        at = r;
        px.resize(size_t(r.width()) * r.height());
        for (i32 y = r.top; y < r.bottom; ++y)
            std::copy_n(from + size_t(y) * stride + r.left, r.width(), px.begin() + size_t(y - r.top) * r.width());
    }
    const u32* row(i32 y) const { return px.data() + size_t(y - at.top) * at.width() - at.left; }
};

// Whether the bar has one colour from top to bottom.
template <typename Row>
bool solid(Row row, const Rect& b) {
    const u32 first = row((b.top + b.bottom) / 2)[b.left];
    for (i32 y = b.top; y < b.bottom; ++y)
        if (!alike(row(y)[b.left], first)) return false;
    return true;
}

// Whether there is nothing but what is at its sides. Letters may touch it.
template <typename Row>
bool nothing(Row row, const Rect& b) {
    i32 same = 0;
    for (i32 y = b.top; y < b.bottom; ++y) same += alike(row(y)[b.left], row(y)[b.left - 1]) && alike(row(y)[b.right - 1], row(y)[b.right]);
    return same * 10 >= b.height() * 7;
}

// The end of what a click at height y0 has selected.
template <typename Was, typename Is>
Rect selected(Was was, Is is, const Rect& in, i32 y0) {
    auto colourful = [](u32 v) {
        const i32 r = v >> 16 & 0xFF, g = v >> 8 & 0xFF, b = v & 0xFF;
        return std::max({r, g, b}) - std::min({r, g, b}) >= 60;
    };
    for (i32 y = std::max(in.top, y0 - dp(12)); y < std::min(in.bottom, y0 + dp(13)); y += dp(4)) {
        const u32 *a = was(y), *b = is(y);
        for (i32 x = in.left; x < in.right; ++x) {
            const u32 v = b[x];
            if (!((a[x] ^ v) & 0xFFFFFF) || !colourful(v)) continue;
            auto band = [&](i32 at, i32 row) { return is(row)[at] == v && was(row)[at] != v; };
            i32 top = y, bottom = y + 1, right = x + 1;
            while (top > in.top && band(x, top - 1)) --top;
            while (bottom < in.bottom && band(x, bottom)) ++bottom;
            if (bottom - top < dp(12) || bottom - top > dp(44)) continue;  // a letter is in the way; or it is a line, or all of the field
            while (right < in.right && band(right, top)) ++right;       // above the letters
            i32 left = x;
            while (left > in.left && band(left - 1, top)) --left;
            if (right - left < dp(12)) continue;
            return Rect{right - 1, top, right, bottom};
        }
    }
    return Rect{};
}

}  // namespace

struct DrawnCaret::State {
    u64 click = 0;       // the one that was last looked at
    i32 x = 0, y = 0;    // of it
    u64 window = 0;      // the window clicked in, with a frame
    bool again = false;  // it came right after another: a double click
    bool band = false;   // that click has selected
    bool looking = false, found = false;
    Rect at;             // the caret, while found
    u32 colour = 0;
    u64 seen = 0;
    u32 blinks = 0;      // how often it came or went at this place since the first time
    Copy before;
    Copy first;          // the lines around the click, from before it had an effect
    struct Once { Rect at; bool came; u64 when; };
    std::vector<Once> once;  // what may be one, away from where the click was
};

DrawnCaret::DrawnCaret() : s_(new State) {}
DrawnCaret::~DrawnCaret() { delete s_; }

void DrawnCaret::before(const u32* px, i32 w, i32 h, u64 view, const Rect& dirty) {
    State& s = *s_;
    s.before.at = Rect{};
    if (!session_has(SLOT_INPUT) || !session_has(SLOT_WINDOWS)) return;
    const Input& in = input_state();
    const u64 now = now_ms();
    if (in.click != s.click) {
        s.again = in.click - s.click < 500;
        s.click = in.click;
        s.x = in.click_at_x;
        s.y = in.click_at_y;
        Window* over = window(in.click_in);
        over = over ? over->top() : nullptr;
        s.looking = over && over->tid && !over->server_proc && view_of(over) == view;
        if (!s.looking || over->hwnd != s.window) s.found = false;
        s.window = over ? over->hwnd : 0;
        s.once.clear();
        s.band = false;
        s.first.at = Rect{};
        if (s.looking) {
            Rect lines = intersect(intersect(over->rect(), Rect{1, 0, w - 1, h}), Rect{0, s.y - dp(56), w, s.y + dp(56)});
            if (!lines.empty()) s.first.take(px, w, lines);
        }
    }
    if (s.looking && now - s.click > kLook) {  // what was found before is no longer there
        s.looking = false;
        if (s.seen < s.click) s.found = false;
    }
    Window* top = window(s.window);
    if (!top || (!s.looking && !s.found)) return;
    if (!top->visible() || (top->style() & WS_MINIMIZE)) {
        s.looking = s.found = false;
        return;
    }
    // What changed may be the caret and nothing else: what is beside it tells that it is one.
    const Rect wide{dirty.left - dp(8), dirty.top - dp(8), dirty.right + dp(8), dirty.bottom + dp(8)};
    Rect zone = intersect(intersect(dirty.empty() ? dirty : wide, top->rect()), Rect{1, 0, w - 1, h});
    if (!s.looking) {  // it stays in its line or goes to one near by
        const i32 lines = 3 * s.at.height();
        zone = intersect(zone, Rect{zone.left, s.at.top - lines, zone.right, s.at.bottom + lines});
    }
    if (zone.width() > 2 && zone.height() >= dp(12)) s.before.take(px, w, zone);
}

bool DrawnCaret::after(const u32* px, i32 stride) {
    State& s = *s_;
    const Copy& old = s.before;
    if (old.at.empty()) return false;
    const u64 now = now_ms();
    if (s.looking && (cursor_shape(input_state().cursor) != IBEAM)) return false;
    auto was = [&](i32 y) { return old.row(y); };
    auto is = [&](i32 y) { return px + size_t(y) * stride; };

    Rect best;
    i32 best_far = 0;
    auto candidate = [&](const Rect& b) {
        if (b.height() < dp(12) || b.height() > dp(72) || b.left <= old.at.left || b.right >= old.at.right) return;
        const bool came = solid(is, b) && nothing(was, b), went = !came && solid(was, b) && nothing(is, b);
        if (!came && !went) return;
        const bool near = s.y >= b.top - dp(8) && s.y < b.bottom + dp(8);
        // A field that has lost the input loses its caret too.
        if (s.looking && went && near && now - s.click < 250) return;
        // Other things have upright edges, and there is the letter l. Away from the click, or when it is not as high as
        // before, it is to come and go, or to go and come.
        if (s.looking ? !near : std::abs(b.height() - s.at.height()) > (s.band ? dp(4) : 1)) {
            auto o = std::find_if(s.once.begin(), s.once.end(), [&](auto& e) { return e.at.left == b.left && e.at.top == b.top && e.at.bottom == b.bottom; });
            if (o == s.once.end()) {
                if (s.once.size() < 64) s.once.push_back({b, came, now});
                return;
            }
            if (o->came == came || now - o->when < 200) return;
        }
        const i32 far = s.looking ? std::abs(s.y - (b.top + b.bottom) / 2) : std::abs(s.at.top - b.top);
        if (!best.empty() && far >= best_far) return;
        best = b;
        best_far = far;
        s.colour = (came ? is(b.top) : was(b.top))[b.left];
    };

    // Bars of changed pixels, followed from row to row.
    static thread_local std::vector<Rect> open, next;
    open.clear();
    for (i32 y = old.at.top; y < old.at.bottom; ++y) {
        const u32 *a = was(y), *b = is(y);
        next.clear();
        size_t k = 0;
        for (i32 x = old.at.left; x < old.at.right;) {
            if (!((a[x] ^ b[x]) & 0xFFFFFF)) {
                ++x;
                continue;
            }
            const i32 from = x;
            while (x < old.at.right && ((a[x] ^ b[x]) & 0xFFFFFF)) ++x;
            if (x - from > dp(3)) continue;
            while (k < open.size() && open[k].left < from) candidate(open[k++]);
            if (k < open.size() && open[k].left == from && open[k].right == x) next.push_back(Rect{from, open[k++].top, x, y + 1});
            else next.push_back(Rect{from, y, x, y + 1});
        }
        while (k < open.size()) candidate(open[k++]);
        std::swap(open, next);
    }
    for (const Rect& b : open) candidate(b);
    if (best.empty()) return false;
    if (!s.found) PN_INFO("[caret] one drawn by the program at %d,%d, %dx%d", best.left, best.top, best.width(), best.height());
    const bool news = !s.found || s.at.left != best.left || s.at.top != best.top;
    s.blinks = news ? 0 : s.blinks + 1;
    s.at = best;
    s.seen = now;
    s.found = true;
    s.looking = s.band = false;
    return news;
}

bool DrawnCaret::position(const u32* px, i32 stride, i32 height, Rect& at, Rect& in) {
    State& s = *s_;
    const Input& input = input_state();
    // The caret may show for a moment before all is selected.
    if (!s.band && s.window && (s.looking || s.found) && now_ms() - s.click < kLook && !s.again && px && !s.first.at.empty() && s.first.at.right < stride && cursor_shape(input.cursor) == IBEAM &&
        std::abs(input.x - s.x) <= dp(4) && std::abs(input.y - s.y) <= dp(4)) {
        auto is = [&](i32 y) { return px + size_t(y) * stride; };
        if (Rect r = selected([&](i32 y) { return s.first.row(y); }, is, s.first.at, s.y); !r.empty()) {
            PN_INFO("[caret] none, but a selection up to %d,%d, height %d", r.left, r.top, r.height());
            s.at = r;
            s.colour = is(r.top)[r.left];
            s.seen = now_ms();
            s.found = s.band = true;
            s.looking = false;
        }
    }
    if (!s.found) return false;
    Window* top = window(s.window);
    Queue* q = find_queue(foreground_thread());
    Window* active = q ? window(q->active) : nullptr;
    const u64 now = now_ms();
    if (!top || !top->visible() || (top->style() & WS_MINIMIZE) || (active && active->top() != top)) {
        s.found = false;
    } else if (now - std::max({s.seen, s.click, input_state().typed}) > kBlink) {
        // Some stop blinking after a while; then it is still there to see.
        auto is = [&](i32 y) { return px + size_t(y) * stride; };
        const Rect& b = s.at;
        bool there = (s.band || s.blinks) && px && b.left > 0 && b.right < stride && b.bottom <= height && solid(is, b) && alike(is(b.top)[b.left], s.colour);
        i32 alone = 0;
        for (i32 y = b.top; there && y < b.bottom; ++y) alone += !alike(is(y)[b.right], s.colour) && (s.band || !alike(is(y)[b.left - 1], s.colour));
        if (!there || alone * 10 < b.height() * 7) s.found = false;
    }
    if (!s.found) PN_INFO("[caret] it is gone");
    if (!s.found) return false;
    at = s.at;
    in = top->client();
    return true;
}

}  // namespace pn::win32k
