// Font services: enumeration, metrics, character maps, table data, glyph bitmaps.
#include <algorithm>
#include <cmath>
#include <cstring>

#include "../boot.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "font.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

std::shared_ptr<FontInstance> font_of(Call& c) {
    auto d = dc_get(c.arg(0));
    return d ? dc_font(*d) : nullptr;
}

i32 px(i32 units, float scale) { return static_cast<i32>(std::lround(units * scale)); }

void write_string(u64 at, u32 chars, const std::u16string& s) {
    size_t n = std::min<size_t>(s.size(), chars - 1);
    std::memcpy(gp<void>(at), s.data(), n * 2);
    gp<char16_t>(at)[n] = 0;
}

u8 pitch_and_family(const FontFile& f) {
    u8 fam = 0x20;                                          // FF_SWISS
    if (f.panose[0] == 2 && f.panose[1] >= 2 && f.panose[1] <= 10) fam = 0x10;  // serifs: FF_ROMAN
    if (f.fixed) fam = 0x30;                                // FF_MODERN
    return static_cast<u8>((f.fixed ? 0 : 1) | 6 | fam);
}

// Scripts as EnumFontFamiliesEx names them.
const char16_t* script_name(u8 charset) {
    switch (charset) {
    case 0: return u"Western";
    case 2: return u"Symbol";
    case 128: return u"Japanese";
    case 129: return u"Hangul";
    case 134: return u"CHINESE_GB2312";
    case 136: return u"CHINESE_BIG5";
    case 161: return u"Greek";
    case 162: return u"Turkish";
    case 163: return u"Vietnamese";
    case 177: return u"Hebrew";
    case 178: return u"Arabic";
    case 186: return u"Baltic";
    case 204: return u"Cyrillic";
    case 222: return u"Thai";
    case 238: return u"Central European";
    }
    return u"Other";
}

}  // namespace

void write_text_metrics(u64 t, const FontInstance& f) {
    std::memset(gp<void>(t), 0, 0x3C);
    *gp<i32>(t + 0x00) = f.ascent + f.descent;
    *gp<i32>(t + 0x04) = f.ascent;
    *gp<i32>(t + 0x08) = f.descent;
    *gp<i32>(t + 0x0c) = f.internal_leading;
    *gp<i32>(t + 0x10) = f.external_leading;
    *gp<i32>(t + 0x14) = f.ave_width;
    *gp<i32>(t + 0x18) = f.max_width;
    *gp<i32>(t + 0x1c) = f.weight;
    *gp<i32>(t + 0x24) = 96;
    *gp<i32>(t + 0x28) = 96;
    *gp<u16>(t + 0x2c) = f.file->symbol ? 0xF020 : 0x20;  // first, last, default, break
    *gp<u16>(t + 0x2e) = 0xFFFC;
    *gp<u16>(t + 0x30) = 0x1F;
    *gp<u16>(t + 0x32) = 0x20;
    *gp<u8>(t + 0x34) = f.italic ? 0xFF : 0;
    *gp<u8>(t + 0x35) = f.underline ? 0xFF : 0;
    *gp<u8>(t + 0x36) = f.strikeout ? 0xFF : 0;
    *gp<u8>(t + 0x37) = pitch_and_family(*f.file);
    *gp<u8>(t + 0x38) = f.charset == 1 ? font_charsets(*f.file)[0] : f.charset;
}

// NtGdiGetCharWidthW(hdc, first, count, chars, flags, buffer): flags 2 = integers, else floats;
// 1 = the old GetCharWidth, 8 = glyph numbers
NTSYS(NtGdiGetCharWidthW) {
    auto f = font_of(c);
    if (!f) return 0;
    u32 first = c.arg32(1), n = c.arg32(2), flags = c.arg32(4);
    u64 chars = c.arg(3), out = c.arg(5);
    for (u32 i = 0; i < n; ++i) {
        u32 ch = chars ? gp<u16>(chars)[i] : first + i;
        i32 w = flags & 8 ? f->glyph_by_id(static_cast<u16>(ch)).advance : f->advance(ch);
        if (flags & 2) gp<i32>(out)[i] = w;
        else gp<float>(out)[i] = static_cast<float>(w);
    }
    return 1;
}

// NtGdiGetCharABCWidthsW(hdc, first, count, chars, flags, ABC*): flags 1 = integers, 2 = glyph numbers
NTSYS(NtGdiGetCharABCWidthsW) {
    auto f = font_of(c);
    if (!f) return 0;
    u32 first = c.arg32(1), n = c.arg32(2), flags = c.arg32(4);
    u64 chars = c.arg(3), out = c.arg(5);
    for (u32 i = 0; i < n; ++i) {
        u32 ch = chars ? gp<u16>(chars)[i] : first + i;
        const Glyph& g = flags & 2 ? f->glyph_by_id(static_cast<u16>(ch)) : f->glyph(ch);
        // The bitmap has a pixel of margin on each side.
        i32 a = g.width ? g.left + 1 : 0, b = g.width ? std::max(1, g.width - 2) : g.advance;
        i32 v[3] = {a, b, g.advance - a - b};
        for (int k = 0; k < 3; ++k) {
            if (flags & 1) gp<i32>(out)[3 * i + k] = v[k];
            else gp<float>(out)[3 * i + k] = static_cast<float>(v[k]);
        }
    }
    return 1;
}

// NtGdiGetGlyphIndicesW(hdc, str, count, WORD* out, mode) -> count
NTSYS(NtGdiGetGlyphIndicesW) {
    auto f = font_of(c);
    if (!f) return 0xFFFFFFFF;
    u64 str = c.arg(1), out = c.arg(3);
    u32 n = c.arg32(2);
    if (!str || !out) return f->file->num_glyphs;
    for (u32 i = 0; i < n; ++i) {
        u16 g = f->glyph_id(gp<char16_t>(str)[i]);
        gp<u16>(out)[i] = !g && (c.arg32(4) & 1) ? 0xFFFF : g;  // GGI_MARK_NONEXISTING_GLYPHS
    }
    return n;
}

// NtGdiGetFontData(hdc, table, offset, buffer, size) -> bytes, or GDI_ERROR
NTSYS(NtGdiGetFontData) {
    auto f = font_of(c);
    u32 off = 0, len = 0, at = c.arg32(2), size = c.arg32(4);
    if (!f || !f->file->table(__builtin_bswap32(c.arg32(1)), off, len) || at > len) return 0xFFFFFFFF;
    u32 n = len - at;
    if (!c.arg(3) || !size) return n;
    n = std::min(n, size);
    std::memcpy(gp<void>(c.arg(3)), f->file->bytes() + off + at, n);
    return n;
}

// NtGdiFontIsLinked(hdc): glyphs of the linked font already come with the numbers we give out.
NTSYS(NtGdiFontIsLinked) { return 0; }

// NtGdiGetFontUnicodeRanges(hdc, GLYPHSET*) -> bytes
NTSYS(NtGdiGetFontUnicodeRanges) {
    auto f = font_of(c);
    if (!f) return 0;
    auto runs = f->file->coverage();
    std::erase_if(runs, [](auto& r) { return r.first > 0xFFFF; });
    u32 bytes = 16 + 4 * static_cast<u32>(runs.size());
    if (u64 p = c.arg(1)) {
        u32 glyphs = 0;
        for (size_t i = 0; i < runs.size(); ++i) {
            gp<u16>(p + 16)[2 * i] = static_cast<u16>(runs[i].first);
            gp<u16>(p + 16)[2 * i + 1] = static_cast<u16>(runs[i].second);
            glyphs += runs[i].second;
        }
        gp<u32>(p)[0] = bytes;
        gp<u32>(p)[1] = 0;
        gp<u32>(p)[2] = glyphs;
        gp<u32>(p)[3] = static_cast<u32>(runs.size());
    }
    return bytes;
}

// NtGdiGetTextCharsetInfo(hdc, FONTSIGNATURE*, flags) -> charset
NTSYS(NtGdiGetTextCharsetInfo) {
    auto f = font_of(c);
    if (!f) return 1;
    if (u64 sig = c.arg(1)) std::memcpy(gp<void>(sig), &f->file->sig, sizeof(FontSignature));
    auto sets = font_charsets(*f->file);
    if (std::find(sets.begin(), sets.end(), f->charset) != sets.end()) return f->charset;
    return sets[0];
}

// NtGdiGetCharSet(hdc, *codepage) -> charset
NTSYS(NtGdiGetCharSet) {
    auto f = font_of(c);
    u8 cs = f ? font_charsets(*f->file)[0] : 0;
    if (c.arg(1)) *gp<u32>(c.arg(1)) = cs == 134 ? 936 : 1252;
    return cs;
}

// NtGdiGetRealizationInfo(hdc, FONT_REALIZATION_INFO*): {size, flags, cache number, instance, files,
// u16 face, u16 simulations}; callers with the old, shorter structure pass its size.
NTSYS(NtGdiGetRealizationInfo) {
    auto f = font_of(c);
    u64 p = c.arg(1);
    if (!f || !p) return 0;
    auto& all = all_fonts();
    u32 id = static_cast<u32>(std::find(all.begin(), all.end(), f->file) - all.begin()) + 1;
    *gp<u32>(p + 4) = 3;  // TrueType, scalable
    *gp<u32>(p + 8) = f->id;
    *gp<u32>(p + 0xC) = id;
    if (*gp<u32>(p) >= 0x18) {
        *gp<u32>(p + 0x10) = 1;
        *gp<u16>(p + 0x14) = static_cast<u16>(f->file->index);
        *gp<u16>(p + 0x16) = static_cast<u16>((f->bold_synth ? 1 : 0) | (f->italic && !f->file->italic ? 2 : 0));
    }
    return 1;
}

// NtGdiGetFontFileInfo(instance, file index, FONT_FILE_INFO* {FILETIME, u64 size, WCHAR path[]}, size, *needed)
NTSYS(NtGdiGetFontFileInfo) {
    auto& all = all_fonts();
    u32 id = c.arg32(0) - 1;
    if (id >= all.size() || c.arg32(1)) return 0;
    std::string base = all[id]->path.substr(all[id]->path.rfind('/') + 1);
    std::u16string path = u"C:\\Windows\\Fonts\\" + widen(base);
    u64 need = 16 + path.size() * 2 + 2;
    if (c.arg(4)) *gp<u64>(c.arg(4)) = need;
    if (!c.arg(2) || c.arg(3) < need) {
        set_last_error(c, 122);
        return 0;
    }
    *gp<u64>(c.arg(2)) = 0x01D8000000000000ull;
    *gp<u64>(c.arg(2) + 8) = all[id]->size();
    write_string(c.arg(2) + 16, static_cast<u32>(path.size() + 1), path);
    return 1;
}

// NtGdiGetFontFileData(instance, file index, u64* offset, buffer, size)
NTSYS(NtGdiGetFontFileData) {
    auto& all = all_fonts();
    u32 id = c.arg32(0) - 1;
    if (id >= all.size() || c.arg32(1)) return 0;
    u64 off = *gp<u64>(c.arg(2)), n = c.arg(4);
    if (off > all[id]->size() || n > all[id]->size() - off) return 0;
    std::memcpy(gp<void>(c.arg(3)), all[id]->bytes() + off, n);
    return 1;
}

// NtGdiGetOutlineTextMetricsInternalW(hdc, size, OUTLINETEXTMETRICW*, TMDIFF*) -> bytes
NTSYS(NtGdiGetOutlineTextMetricsInternalW) {
    auto f = font_of(c);
    if (!f) return 0;
    const FontFile& ff = *f->file;
    u32 family = 0xE8;  // the fixed part, before its strings
    std::u16string names[4] = {ff.family, ff.family, ff.style, ff.full};
    u32 total = family;
    for (auto& s : names) total += static_cast<u32>(s.size() * 2 + 2);
    u32 size = c.arg32(1);
    if (u64 diff = c.arg(3)) *gp<u32>(diff) = 0x201F1F20;
    if (!c.arg(2) || !size) return total;
    std::vector<u8> buf(std::max(total, size), 0);
    u64 o = reinterpret_cast<u64>(buf.data());
    float k = f->scale;
    auto i16u = [&](u32 off) { return px(ff.i16_(off), k); };
    *gp<u32>(o) = total;
    write_text_metrics(o + 4, *f);
    std::memcpy(gp<void>(o + 0x41), ff.panose, 10);
    *gp<u32>(o + 0x4C) = ff.os2 ? ff.u16_(ff.os2 + 62) : 0;      // otmfsSelection
    *gp<u32>(o + 0x50) = ff.os2 ? ff.u16_(ff.os2 + 8) : 0;       // otmfsType
    *gp<i32>(o + 0x54) = ff.i16_(ff.hhea + 18);                  // caret slope rise, run
    *gp<i32>(o + 0x58) = ff.i16_(ff.hhea + 20);
    *gp<i32>(o + 0x5C) = f->italic ? -112 : 0;
    *gp<u32>(o + 0x60) = ff.units_per_em;
    if (ff.os2) {
        *gp<i32>(o + 0x64) = i16u(ff.os2 + 68);                  // typographic ascent, descent, gap
        *gp<i32>(o + 0x68) = i16u(ff.os2 + 70);
        *gp<u32>(o + 0x6C) = static_cast<u32>(i16u(ff.os2 + 72));
        u16 v = ff.u16_(ff.os2);
        *gp<i32>(o + 0x70) = v >= 2 ? i16u(ff.os2 + 88) : f->ascent * 7 / 10;   // cap height, x height
        *gp<i32>(o + 0x74) = v >= 2 ? i16u(ff.os2 + 86) : f->ascent / 2;
    }
    *gp<i32>(o + 0x78) = i16u(ff.head + 36);                     // the font's box: left, top, right, bottom
    *gp<i32>(o + 0x7C) = i16u(ff.head + 42);
    *gp<i32>(o + 0x80) = i16u(ff.head + 40);
    *gp<i32>(o + 0x84) = i16u(ff.head + 38);
    *gp<i32>(o + 0x88) = i16u(ff.hhea + 4);                      // Mac ascent, descent, gap
    *gp<i32>(o + 0x8C) = i16u(ff.hhea + 6);
    *gp<u32>(o + 0x90) = static_cast<u32>(i16u(ff.hhea + 8));
    *gp<u32>(o + 0x94) = ff.u16_(ff.head + 46);                  // smallest readable size
    if (ff.os2) {
        for (u32 i = 0; i < 8; ++i) *gp<i32>(o + 0x98 + 4 * i) = i16u(ff.os2 + 10 + 2 * i);  // sub, superscript
        *gp<u32>(o + 0xB8) = static_cast<u32>(std::max(1, i16u(ff.os2 + 26)));  // strikeout
        *gp<i32>(o + 0xBC) = i16u(ff.os2 + 28);
    }
    *gp<i32>(o + 0xC0) = std::max(1, i16u(ff.post + 10));        // underline
    *gp<i32>(o + 0xC4) = i16u(ff.post + 8);
    u32 at = family;
    for (u32 i = 0; i < 4; ++i) {
        *gp<u64>(o + 0xC8 + 8 * i - 0) = at;                     // offsets from the start
        std::memcpy(buf.data() + at, names[i].data(), names[i].size() * 2);
        at += static_cast<u32>(names[i].size() * 2 + 2);
    }
    std::memcpy(gp<void>(c.arg(2)), buf.data(), std::min(size, total));
    return std::min(size, total);
}

// NtGdiGetGlyphOutline(hdc, char, format, GLYPHMETRICS*, size, buffer, MAT2*, ignoreRotation)
NTSYS(NtGdiGetGlyphOutline) {
    auto f = font_of(c);
    if (!f) return 0xFFFFFFFF;
    u32 ch = c.arg32(1), fmt = c.arg32(2);
    const Glyph& g = fmt & 0x80 ? f->glyph_by_id(static_cast<u16>(ch)) : f->glyph(ch);
    fmt &= 0x7F;
    u32 w = static_cast<u32>(std::max(1, g.width)), h = static_cast<u32>(std::max(1, g.height));
    if (u64 gm = c.arg(3)) {
        *gp<u32>(gm) = w;
        *gp<u32>(gm + 4) = h;
        *gp<i32>(gm + 8) = g.left;
        *gp<i32>(gm + 0xC) = g.top;
        *gp<u16>(gm + 0x10) = static_cast<u16>(g.advance);
        *gp<u16>(gm + 0x12) = 0;
    }
    if (fmt == 0) return 1;  // GGO_METRICS
    u32 levels = fmt == 4 ? 4 : fmt == 5 ? 16 : fmt == 6 ? 64 : 0;
    if (fmt != 1 && !levels) {
        PN_INFO("[win32k] glyph outline format %u is not implemented", fmt);
        return 0xFFFFFFFF;
    }
    if (g.alpha.empty()) return 0;
    u32 stride = fmt == 1 ? (w + 31) / 32 * 4 : (w + 3) & ~3u, bytes = stride * h;
    if (!c.arg(5) || !c.arg32(4)) return bytes;
    if (c.arg32(4) < bytes) return 0xFFFFFFFF;
    u8* out = gp<u8>(c.arg(5));
    std::memset(out, 0, bytes);
    for (u32 y = 0; y < h; ++y)
        for (u32 x = 0; x < w; ++x) {
            u32 a = g.alpha[size_t(y) * w + x];
            if (levels) out[y * stride + x] = static_cast<u8>((a * levels + 127) / 255);
            else if (a >= 128) out[y * stride + x / 8] |= static_cast<u8>(0x80 >> (x & 7));
        }
    return bytes;
}

// NtGdiEnumFonts(hdc, type, compat, cch, name, charset, *bytes, buffer): records of {u32 size, u32 offset
// of the metrics, u32 type, ENUMLOGFONTEXDVW}, then 8 bytes and a NEWTEXTMETRICEXW.
NTSYS(NtGdiEnumFonts) {
    u32 cch = c.arg32(3);
    u8 charset = static_cast<u8>(c.arg32(5));
    std::u16string want;
    if (c.arg(4) && cch) {
        want.assign(gp<char16_t>(c.arg(4)), cch);
        want = upcase(want.substr(0, want.find(u'\0')));
    }
    constexpr u32 kLogfont = 0xC, kMetrics = 0xC + 0x5C + 0x80 + 0x40 + 0x40 + 0x48, kAxes = kMetrics + 8 + 0x64;
    constexpr u32 kSize = (kAxes + 8 + 7) & ~7u;  // the axes of a font: {reserved, 0}
    struct Entry {
        const FontFile* f;
        u8 charset;
    };
    std::vector<Entry> list;
    std::vector<std::u16string> seen;
    bool ex = c.arg32(1) == 3;  // EnumFontFamiliesEx tells of every character set
    for (auto& f : all_fonts()) {
        std::u16string fam = upcase(f->family);
        if (want.empty()) {
            if (std::find(seen.begin(), seen.end(), fam) != seen.end()) continue;
            seen.push_back(fam);
        } else {
            bool match = upcase(f->full) == want;
            for (auto& n : f->families) match = match || upcase(n) == want;
            if (!match) continue;
        }
        auto sets = font_charsets(*f);
        if (charset != 1) {
            if (std::find(sets.begin(), sets.end(), charset) != sets.end()) list.push_back({f.get(), charset});
        } else if (ex) {
            for (u8 cs : sets) list.push_back({f.get(), cs});
        } else {
            list.push_back({f.get(), sets[0]});
        }
    }
    u32 bytes = static_cast<u32>(list.size()) * kSize;
    u64 pn = c.arg(6), buf = c.arg(7);
    if (!buf) {
        *gp<u32>(pn) = bytes;
        return 1;
    }
    if (*gp<u32>(pn) < bytes) {
        *gp<u32>(pn) = bytes;
        set_last_error(c, 111);  // ERROR_BUFFER_OVERFLOW
        return 0;
    }
    *gp<u32>(pn) = bytes;
    std::memset(gp<void>(buf), 0, bytes);
    u64 p = buf;
    for (auto& e : list) {
        const FontFile& f = *e.f;
        float k = 32.0f / static_cast<float>(f.win_ascent + f.win_descent);
        FontInstance in;  // the metrics at a 32-pixel cell
        in.ascent = px(f.win_ascent, k);
        in.descent = 32 - in.ascent;
        in.em = px(f.units_per_em, k);
        in.internal_leading = 32 - in.em;
        in.external_leading = std::max(0, px(f.line_gap, k));
        in.ave_width = px(f.avg_width, k);
        in.max_width = px(f.max_advance, k);
        in.weight = f.weight_class;
        in.italic = f.italic;
        in.charset = e.charset;
        in.file = std::shared_ptr<FontFile>(std::shared_ptr<FontFile>(), const_cast<FontFile*>(e.f));
        gp<u32>(p)[0] = kSize;
        gp<u32>(p)[1] = kMetrics;
        gp<u32>(p)[2] = 4;  // TRUETYPE_FONTTYPE
        u64 lf = p + kLogfont;
        *gp<i32>(lf) = 32;
        *gp<i32>(lf + 4) = in.ave_width;
        *gp<i32>(lf + 0x10) = f.weight_class;
        *gp<u8>(lf + 0x14) = f.italic ? 0xFF : 0;
        *gp<u8>(lf + 0x17) = e.charset;
        *gp<u8>(lf + 0x18) = 3;  // OUT_STROKE_PRECIS
        *gp<u8>(lf + 0x19) = 2;  // CLIP_STROKE_PRECIS
        *gp<u8>(lf + 0x1A) = 1;  // PROOF_QUALITY
        *gp<u8>(lf + 0x1B) = static_cast<u8>((pitch_and_family(f) & 0xF0) | (f.fixed ? 1 : 2));
        write_string(lf + 0x1C, 32, f.family);
        write_string(lf + 0x5C, 64, f.full);
        write_string(lf + 0xDC, 32, f.style);
        write_string(lf + 0x11C, 32, script_name(e.charset));
        *gp<u32>(lf + 0x15C) = 0x08007664;  // STAMP_DESIGNVECTOR
        u64 tm = p + kMetrics + 8;
        write_text_metrics(tm, in);
        bool bold = f.weight_class >= 600;
        *gp<u32>(tm + 0x3C) = (f.italic ? 1 : 0) | (bold ? 0x20 : 0) | (!bold && !f.italic ? 0x40 : 0);
        *gp<u32>(tm + 0x40) = f.units_per_em;
        *gp<u32>(tm + 0x44) = static_cast<u32>(f.win_ascent + f.win_descent);
        *gp<u32>(tm + 0x48) = static_cast<u32>(f.avg_width);
        std::memcpy(gp<void>(tm + 0x4C), &f.sig, sizeof(FontSignature));
        p += kSize;
    }
    return 1;
}

NTSYS(NtGdiAnyLinkedFonts) { return 0; }
NTSYS(NtGdiGetKerningPairs) { return 0; }
NTSYS(NtGdiAddFontResourceW) { return 0; }
NTSYS(NtGdiGetRasterizerCaps) {  // {size, flags: available and enabled, language}
    if (c.arg(0)) {
        *gp<u16>(c.arg(0)) = 6;
        *gp<u16>(c.arg(0) + 2) = 3;
        *gp<u16>(c.arg(0) + 4) = static_cast<u16>(g_config.lcid);
    }
    return 1;
}

}  // namespace pn::win32k
