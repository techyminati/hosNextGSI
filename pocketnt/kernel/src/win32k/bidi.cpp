// Text from the right, for what the window system writes itself: menus and titles. Programs do this in user mode, with
// Uniscribe or DirectWrite. The letters of Arabic get the form they have in their place, from the characters that Unicode has
// for each form; then the parts of the line are put in the order in which they are drawn, after the Unicode bidirectional
// algorithm without its explicit marks.
#include "draw.hpp"

#include <algorithm>

namespace pn::win32k {
namespace {

enum class Kind { left, right, number, joins_numbers, neutral };

bool vowel_sign(u32 c) { return (c >= 0x64B && c <= 0x65F) || c == 0x670; }

Kind kind_of(u32 c) {
    if (c >= '0' && c <= '9') return Kind::number;
    if ((c >= 0x660 && c <= 0x669) || (c >= 0x6F0 && c <= 0x6F9)) return Kind::number;
    if (c == '.' || c == ',' || c == ':' || c == '/' || c == '+' || c == '-') return Kind::joins_numbers;
    if (c == 0x200F || (c >= 0x590 && c <= 0x8FF) || (c >= 0xFB1D && c <= 0xFDFF) || (c >= 0xFE70 && c <= 0xFEFE)) return Kind::right;
    if (c == 0x200E || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == 0xAA || c == 0xB5 || c == 0xBA) return Kind::left;
    if (c < 0xC0 || c == 0xD7 || c == 0xF7 || (c >= 0x2000 && c <= 0x2BFF) || (c >= 0x3000 && c <= 0x3004)) return Kind::neutral;
    return Kind::left;
}

// The first of a letter's forms: alone, at the end, at the beginning, in the middle. Some join only the letter before them.
struct Letter {
    u16 c, forms;
    bool both;
};
constexpr Letter kLetters[] = {
    {0x621, 0xFE80, false}, {0x622, 0xFE81, false}, {0x623, 0xFE83, false}, {0x624, 0xFE85, false}, {0x625, 0xFE87, false},
    {0x626, 0xFE89, true},  {0x627, 0xFE8D, false}, {0x628, 0xFE8F, true},  {0x629, 0xFE93, false}, {0x62A, 0xFE95, true},
    {0x62B, 0xFE99, true},  {0x62C, 0xFE9D, true},  {0x62D, 0xFEA1, true},  {0x62E, 0xFEA5, true},  {0x62F, 0xFEA9, false},
    {0x630, 0xFEAB, false}, {0x631, 0xFEAD, false}, {0x632, 0xFEAF, false}, {0x633, 0xFEB1, true},  {0x634, 0xFEB5, true},
    {0x635, 0xFEB9, true},  {0x636, 0xFEBD, true},  {0x637, 0xFEC1, true},  {0x638, 0xFEC5, true},  {0x639, 0xFEC9, true},
    {0x63A, 0xFECD, true},  {0x641, 0xFED1, true},  {0x642, 0xFED5, true},  {0x643, 0xFED9, true},  {0x644, 0xFEDD, true},
    {0x645, 0xFEE1, true},  {0x646, 0xFEE5, true},  {0x647, 0xFEE9, true},  {0x648, 0xFEED, false}, {0x649, 0xFEEF, false},
    {0x64A, 0xFEF1, true},  {0x67E, 0xFB56, true},  {0x686, 0xFB7A, true},  {0x698, 0xFB8A, false}, {0x6A9, 0xFB8E, true},
    {0x6AF, 0xFB92, true},  {0x6CC, 0xFBFC, true},
};
constexpr u32 kStroke = 0x640;  // it only makes a word longer, and joins on both sides

const Letter* letter(u32 c) {
    for (const Letter& l : kLetters)
        if (l.c == c) return &l;
    return nullptr;
}
bool joins_next(u32 c) {
    const Letter* l = letter(c);
    return c == kStroke || (l && l->both);
}
bool joins_before(u32 c) { return c == kStroke || (c != 0x621 && letter(c)); }

struct Char {
    u32 c;
    i32 from;  // where it is in the string
};

void shape(std::vector<Char>& v) {
    std::erase_if(v, [](const Char& x) { return vowel_sign(x.c); });  // they would need the font's own placing
    std::vector<Char> out;
    for (size_t i = 0; i < v.size(); ++i) {
        const Letter* l = letter(v[i].c);
        if (!l) {
            out.push_back(v[i]);
            continue;
        }
        const bool before = i && joins_next(v[i - 1].c) && joins_before(l->c);
        const u32 next = i + 1 < v.size() ? v[i + 1].c : 0;
        if (l->c == 0x644) {  // lam and alef are one sign
            const u32 pair = next == 0x622 ? 0xFEF5 : next == 0x623 ? 0xFEF7 : next == 0x625 ? 0xFEF9 : next == 0x627 ? 0xFEFB : 0;
            if (pair) {
                out.push_back({pair + before, v[i].from});
                ++i;  // an alef does not join what follows, and says so to the next letter
                continue;
            }
        }
        const bool after = l->both && joins_before(next);
        out.push_back({l->forms + (after ? 2u : 0u) + (before ? 1u : 0u), v[i].from});
    }
    v = std::move(out);
}

u32 turned(u32 c) {
    static constexpr char16_t pairs[] = u"()[]{}<>\u00AB\u00BB\u2039\u203A";
    for (size_t i = 0; pairs[i]; ++i)
        if (pairs[i] == c) return pairs[i ^ 1];
    return c;
}

}

static bool from_right(const std::u16string& s) {
    return std::any_of(s.begin(), s.end(), [](char16_t c) { return kind_of(c) == Kind::right; });
}

std::u16string as_drawn(const std::u16string& s, bool rtl, std::vector<i32>* from) {
    std::vector<Char> v;
    for (size_t i = 0; i < s.size(); ++i) {
        u32 c = s[i];
        const i32 at = static_cast<i32>(i);
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < s.size()) c = 0x10000 + ((c - 0xD800) << 10) + (s[++i] - 0xDC00);
        v.push_back({c, at});
    }
    if (rtl || from_right(s)) {
        shape(v);
        const size_t n = v.size();
        std::vector<Kind> k(n);
        for (size_t i = 0; i < n; ++i) k[i] = kind_of(v[i].c);
        for (size_t i = 0; i < n; ++i)
            if (k[i] == Kind::joins_numbers)
                k[i] = i && i + 1 < n && k[i - 1] == Kind::number && k[i + 1] == Kind::number ? Kind::number : Kind::neutral;
        const Kind base = rtl ? Kind::right : Kind::left;
        Kind strong = base;
        for (Kind& x : k) {
            if (x == Kind::left || x == Kind::right) strong = x;
            else if (x == Kind::number && strong == Kind::left) x = Kind::left;
        }
        auto side = [](Kind x) { return x == Kind::left ? Kind::left : Kind::right; };
        for (size_t i = 0; i < n;) {
            if (k[i] != Kind::neutral) {
                ++i;
                continue;
            }
            size_t end = i;
            while (end < n && k[end] == Kind::neutral) ++end;
            const Kind a = i ? side(k[i - 1]) : base, b = end < n ? side(k[end]) : base;
            for (; i < end; ++i) k[i] = a == b ? a : base;
        }
        std::vector<int> level(n);
        for (size_t i = 0; i < n; ++i) level[i] = k[i] == Kind::right ? 1 : k[i] == Kind::number || rtl ? 2 : 0;
        for (size_t i = 0; i < n; ++i)
            if (level[i] == 1) v[i].c = turned(v[i].c);
        for (int depth = 2; depth > 0; --depth)
            for (size_t i = 0; i < n;) {
                size_t end = i;
                while (end < n && level[end] >= depth) ++end;
                std::reverse(v.begin() + static_cast<std::ptrdiff_t>(i), v.begin() + static_cast<std::ptrdiff_t>(end));
                std::reverse(level.begin() + static_cast<std::ptrdiff_t>(i), level.begin() + static_cast<std::ptrdiff_t>(end));
                i = end + 1;
            }
    }
    std::u16string out;
    if (from) from->clear();
    for (const Char& x : v) {
        if (x.c == 0x200E || x.c == 0x200F) continue;  // they say a direction and are not seen
        if (x.c >= 0x10000) {
            out += static_cast<char16_t>(0xD800 + ((x.c - 0x10000) >> 10));
            if (from) from->push_back(x.from);
        }
        out += static_cast<char16_t>(x.c >= 0x10000 ? 0xDC00 + (x.c & 0x3FF) : x.c);
        if (from) from->push_back(x.from);
    }
    return out;
}

i32 line_width(FontInstance& f, const std::u16string& s) {
    if (!from_right(s)) return text_width(f, s.data(), s.size());
    const std::u16string t = as_drawn(s, true);
    return text_width(f, t.data(), t.size());
}

Rect letter_at(FontInstance& f, const std::u16string& s, i32 mark, bool rtl) {
    std::vector<i32> from;
    const std::u16string t = as_drawn(s, rtl, &from);
    size_t i = 0;
    while (i < from.size() && from[i] != mark) ++i;
    if (i == from.size()) return {};
    const i32 a = text_width(f, t.data(), i), b = text_width(f, t.data(), i + 1);
    const i32 all = text_width(f, t.data(), t.size());
    return rtl ? Rect{all - b, 0, all - a, 0} : Rect{a, 0, b, 0};
}

}
