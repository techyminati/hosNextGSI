// TrueType fonts from C:\Windows\Fonts: outlines (glyf), character maps, metrics, and an
// anti-aliased scanline rasterizer.
#pragma once
#include <atomic>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "../nt.hpp"

namespace pn::win32k {

struct Glyph {
    i32 width = 0, height = 0;  // bitmap
    i32 left = 0, top = 0;      // bitmap origin relative to the pen position on the baseline (top: up)
    i32 advance = 0;            // pixels
    std::vector<u8> alpha;      // width * height coverage, 0..255
};

// The coverage bits of OS/2: Unicode subranges and code pages (FONTSIGNATURE).
struct FontSignature {
    u32 usb[4];
    u32 csb[2];
};

class FontFile {
public:
    static std::shared_ptr<FontFile> open(const std::string& host_path, u32 face_index);
    ~FontFile();

    u16 glyph_index(u32 cp) const;
    u16 units_per_em = 2048;
    i32 win_ascent = 0, win_descent = 0, line_gap = 0, avg_width = 0, max_advance = 0;
    u16 weight_class = 400;
    bool fixed = false, italic = false, symbol = false;
    u16 num_glyphs = 0;
    u8 panose[10] = {};
    FontSignature sig{};
    u32 os2 = 0, head = 0, hhea = 0, post = 0, directory = 0;  // table offsets
    std::string path;                             // on the host
    u32 index = 0;                                // face in a collection
    std::atomic<bool> removed{false};             // a program's own font that it took back
    std::u16string family, style, full;           // in the system's language, else English
    std::vector<std::u16string> families;         // the family name in every language

    struct Point {
        float x, y;
        bool on;
    };
    // The glyph's contours in font units (y up).
    bool outline(u16 g, std::vector<std::vector<Point>>& contours, int depth = 0) const;
    i32 advance_units(u16 g) const;
    // A table by its tag ('cmap' = 0x636d6170), or the whole file for 0.
    bool table(u32 tag, u32& offset, u32& length) const;
    // Runs of characters the font has: {first, count}.
    std::vector<std::pair<u32, u32>> coverage() const;

    const u8* bytes() const { return base_; }
    size_t size() const { return size_; }
    u8 b(u32 o) const { return o < size_ ? base_[o] : 0; }
    u16 u16_(u32 o) const { return static_cast<u16>((b(o) << 8) | b(o + 1)); }
    i16 i16_(u32 o) const { return static_cast<i16>(u16_(o)); }
    u32 u32_(u32 o) const { return (u32(u16_(o)) << 16) | u16_(o + 2); }

private:
    const u8* base_ = nullptr;
    size_t size_ = 0;
    u32 cmap_ = 0, cmap_format_ = 0, glyf_ = 0, loca_ = 0, hmtx_ = 0;
    u16 num_hmetrics_ = 0;
    bool long_loca_ = false;

    u32 glyph_offset(u16 g, u32& len) const;
    void read_names(u32 name);
};

// Glyph numbers from kLinkedGlyph up are of other fonts, for characters that the face lacks; they get them as they are met, and
// mean the same in every font of the process.
constexpr u16 kLinkedGlyph = 0x8000;
struct LinkedGlyph {
    const FontFile* file;
    u16 glyph;
};
LinkedGlyph linked_glyph(u16 id);

// One face at one pixel size.
struct FontInstance {
    u32 id = 0;  // differs for every face, size and style; programs cache metrics under it
    std::shared_ptr<FontFile> file;
    std::shared_ptr<FontFile> fallback;  // the font of the installed language, where the face is not for it
    float scale = 0;   // pixels per font unit
    i32 em = 0;        // pixels
    i32 ascent = 0, descent = 0, internal_leading = 0, external_leading = 0;
    i32 ave_width = 0, max_width = 0;
    i32 weight = 400;
    bool italic = false, underline = false, strikeout = false, bold_synth = false;
    bool fixed_pitch = false;
    u8 charset = 1;
    std::u16string face;
    std::map<u32, Glyph> cache;

    // 0 when no font has it. Without `any`, only the face and the language's font count: programs that ask which characters a font
    // has look for another one themselves.
    u16 glyph_id(u32 codepoint, bool any = true) const;
    bool is_linked(u16 id) const { return id >= kLinkedGlyph && id >= file->num_glyphs && linked_glyph(id).file; }
    const Glyph& glyph_by_id(u16 id);
    const Glyph& glyph(u32 codepoint) { return glyph_by_id(glyph_id(codepoint)); }
    i32 advance(u32 codepoint) { return glyph(codepoint).advance; }
};

// The instance for a LOGFONT (height as LOGFONT.lfHeight: negative = em height, positive =
// cell height, 0 = default).
std::shared_ptr<FontInstance> font_instance(const std::u16string& face, i32 height, i32 weight, bool italic,
                                            bool underline, bool strikeout, u8 charset);

// Every face in C:\\Windows\\Fonts, and after them those the program added for itself. Its order stays, as programs know a face
// by its place.
const std::vector<std::shared_ptr<FontFile>>& all_fonts();
int add_fonts(const std::string& host_path);  // how many faces the file has
bool remove_fonts(const std::string& host_path);
// The character sets (LOGFONT.lfCharSet) a font covers.
std::vector<u8> font_charsets(const FontFile& f);

}  // namespace pn::win32k
