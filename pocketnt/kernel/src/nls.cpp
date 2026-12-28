#include "nls.hpp"

#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <vector>

#include "fs.hpp"
#include "log.hpp"

namespace pn {

namespace {

// A .NLS code page file is a sequence of 16-bit words:
//   [0] header size (13)  [1] code page  [2] max char size  [3..6] default characters
//   [7..12] lead byte ranges   [13] offset to the Unicode table (relative to word 13, minus one)
//   [14..269] the single-byte table, then a glyph table flag (+256 words when set),
//   a DBCS range count, 256 offsets (from the offsets array) to 256-entry lead byte tables,
//   and finally the Unicode table: 65536 entries, bytes for single-byte pages, words otherwise.
struct Table {
    u32 cp = 0;
    bool dbcs = false;
    u16 default_char = '?';
    std::vector<u16> words;
    size_t mb = 0, dbcs_offsets = 0, wc = 0;
    bool lead[256] = {};

    u16 w(size_t i) const { return i < words.size() ? words[i] : 0; }
};

std::mutex g_mu;
std::map<u32, std::unique_ptr<Table>> g_tables;

const Table* table(u32 cp) {
    std::lock_guard lk(g_mu);
    auto it = g_tables.find(cp);
    if (it != g_tables.end()) return it->second.get();
    auto t = std::make_unique<Table>();
    t->cp = cp;
    ResolvedPath rp;
    std::u16string name = u"C:\\Windows\\System32\\C_" + widen(std::to_string(cp)) + u".NLS";
    FILE* f = nullptr;
    if (nt_success(resolve_nt_path(name, rp)) && rp.exists) f = std::fopen(rp.host.c_str(), "rb");
    if (f) {
        std::fseek(f, 0, SEEK_END);
        long n = std::ftell(f);
        std::fseek(f, 0, SEEK_SET);
        t->words.resize(static_cast<size_t>(n) / 2);
        if (std::fread(t->words.data(), 2, t->words.size(), f) != t->words.size()) t->words.clear();
        std::fclose(f);
    }
    if (t->words.size() > 300) {
        t->dbcs = t->w(2) == 2;
        t->default_char = t->w(3);
        t->mb = 14;
        size_t p = 14 + 256;
        if (t->w(p)) p += 256;
        ++p;
        if (t->w(p)) {  // DBCS ranges
            t->dbcs_offsets = p + 1;
        }
        t->wc = 13 + t->w(13) + 1;
        for (int r = 0; r < 6; ++r) {
            u16 range = t->w(7 + r);
            u8 lo = range & 0xFF, hi = range >> 8;
            if (!lo) break;
            for (int b = lo; b <= hi; ++b) t->lead[b] = true;
        }
    } else {
        PN_INFO("[nls] no table for code page %u", cp);
        t->words.clear();
    }
    const Table* r = t.get();
    g_tables[cp] = std::move(t);
    return r;
}

void put_utf8(std::string& out, u32 c) {
    if (c < 0x80) out += static_cast<char>(c);
    else if (c < 0x800) { out += static_cast<char>(0xC0 | (c >> 6)); out += static_cast<char>(0x80 | (c & 0x3F)); }
    else if (c < 0x10000) {
        out += static_cast<char>(0xE0 | (c >> 12));
        out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (c & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (c >> 18));
        out += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (c & 0x3F));
    }
}

}  // namespace

size_t cp_char_len(u32 cp, const unsigned char* s, size_t avail) {
    if (!avail) return 0;
    if (cp == 65001) {
        size_t n = s[0] < 0x80 ? 1 : (s[0] >> 5) == 6 ? 2 : (s[0] >> 4) == 14 ? 3 : (s[0] >> 3) == 30 ? 4 : 1;
        return std::min(n, avail);
    }
    const Table* t = table(cp);
    if (t->dbcs && t->lead[s[0]]) return std::min<size_t>(2, avail);
    return 1;
}

std::u16string cp_to_utf16(u32 cp, const std::string& bytes) {
    std::u16string out;
    if (cp == 65001) {
        // Shared with the general converter, which handles UTF-8.
        return widen(bytes);
    }
    const Table* t = table(cp);
    const unsigned char* s = reinterpret_cast<const unsigned char*>(bytes.data());
    size_t n = bytes.size();
    for (size_t i = 0; i < n; ++i) {
        u8 b = s[i];
        if (t->words.empty()) {
            out += static_cast<char16_t>(b);
            continue;
        }
        if (t->dbcs && t->lead[b] && t->dbcs_offsets) {
            if (i + 1 >= n) {
                out += static_cast<char16_t>(t->w(4));
                break;
            }
            size_t tab = t->dbcs_offsets + t->w(t->dbcs_offsets + b);
            out += static_cast<char16_t>(t->w(tab + s[++i]));
            continue;
        }
        out += static_cast<char16_t>(t->w(t->mb + b));
    }
    return out;
}

std::string cp_from_utf16(u32 cp, const std::u16string& text) {
    std::string out;
    if (cp == 65001) {
        for (size_t i = 0; i < text.size(); ++i) {
            u32 c = text[i];
            if (c >= 0xD800 && c < 0xDC00 && i + 1 < text.size() && text[i + 1] >= 0xDC00 && text[i + 1] < 0xE000)
                c = 0x10000 + ((c - 0xD800) << 10) + (text[++i] - 0xDC00);
            put_utf8(out, c);
        }
        return out;
    }
    const Table* t = table(cp);
    for (char16_t ch : text) {
        if (t->words.empty()) {
            out += ch < 0x100 ? static_cast<char>(ch) : '?';
            continue;
        }
        if (t->dbcs) {
            u16 v = t->w(t->wc + ch);
            if (v > 0xFF) out += static_cast<char>(v >> 8);
            out += static_cast<char>(v & 0xFF);
        } else {
            const u8* bytes = reinterpret_cast<const u8*>(t->words.data());
            size_t at = t->wc * 2 + ch;
            out += static_cast<char>(at < t->words.size() * 2 ? bytes[at] : '?');
        }
    }
    return out;
}

const Language& installed_language() {
    static const Language kLanguages[] = {
        {u"ar-SA", 0x401, 1256, 720}, {u"bg-BG", 0x402, 1251, 866}, {u"cs-CZ", 0x405, 1250, 852},
        {u"da-DK", 0x406, 1252, 850}, {u"de-DE", 0x407, 1252, 850}, {u"el-GR", 0x408, 1253, 737},
        {u"en-GB", 0x809, 1252, 850}, {u"es-ES", 0xC0A, 1252, 850}, {u"es-MX", 0x80A, 1252, 850},
        {u"et-EE", 0x425, 1257, 775}, {u"fi-FI", 0x40B, 1252, 850}, {u"fr-CA", 0xC0C, 1252, 850},
        {u"fr-FR", 0x40C, 1252, 850}, {u"he-IL", 0x40D, 1255, 862}, {u"hr-HR", 0x41A, 1250, 852},
        {u"hu-HU", 0x40E, 1250, 852}, {u"it-IT", 0x410, 1252, 850},
        {u"ja-JP", 0x411, 932, 932, u"Yu Gothic UI", "yugothm.ttc"},
        {u"ko-KR", 0x412, 949, 949, u"Malgun Gothic", "malgun.ttf"}, {u"lt-LT", 0x427, 1257, 775},
        {u"lv-LV", 0x426, 1257, 775}, {u"nb-NO", 0x414, 1252, 850}, {u"nl-NL", 0x413, 1252, 850},
        {u"pl-PL", 0x415, 1250, 852}, {u"pt-BR", 0x416, 1252, 850}, {u"pt-PT", 0x816, 1252, 850},
        {u"ro-RO", 0x418, 1250, 852}, {u"ru-RU", 0x419, 1251, 866}, {u"sk-SK", 0x41B, 1250, 852},
        {u"sl-SI", 0x424, 1250, 852}, {u"sr-Latn-RS", 0x241A, 1250, 852}, {u"sv-SE", 0x41D, 1252, 850},
        {u"th-TH", 0x41E, 874, 874, u"Leelawadee UI", "leelawui.ttf"}, {u"tr-TR", 0x41F, 1254, 857}, {u"uk-UA", 0x422, 1251, 866},
        {u"zh-CN", 0x804, 936, 936, u"Microsoft YaHei UI"},
        {u"zh-TW", 0x404, 950, 950, u"Microsoft JhengHei UI", "msjh.ttc"}, {u"en-US", 0x409, 1252, 437}};
    static const Language* const found = [] {
        for (auto& l : kLanguages) {
            ResolvedPath rp;
            const std::u16string file = std::u16string(u"C:\\Windows\\System32\\") + l.name + u"\\user32.dll.mui";
            if (nt_success(resolve_nt_path(file, rp)) && rp.exists) return &l;
        }
        return &std::end(kLanguages)[-1];
    }();
    return *found;
}

}  // namespace pn
