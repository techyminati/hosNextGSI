// The keyboard's layout: which key a scan code is, and which characters a key types with Shift, Ctrl and AltGr. Windows has
// a small DLL for each layout with nothing but tables, which the public kbd.h describes (KBDTABLES); we read them from the file.
#include "keyboard.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>

#include "../fs.hpp"
#include "../log.hpp"
#include "../nls.hpp"

namespace pn::win32k {

namespace {

// Where the keys are, as the keyboard numbers them: the key for each scan code. The keypad's digits have the scan codes of
// the keys that they are without Num Lock. A layout says otherwise for the keys that type something.
constexpr u8 kKeys[0x80] = {
    0,    0x1B, '1',  '2',  '3',  '4',  '5',  '6',  '7',  '8',  '9',  '0',  0xBD, 0xBB, 0x08, 0x09,  // 00
    'Q',  'W',  'E',  'R',  'T',  'Y',  'U',  'I',  'O',  'P',  0xDB, 0xDD, 0x0D, 0xA2, 'A',  'S',   // 10
    'D',  'F',  'G',  'H',  'J',  'K',  'L',  0xBA, 0xDE, 0xC0, 0xA0, 0xDC, 'Z',  'X',  'C',  'V',   // 20
    'B',  'N',  'M',  0xBC, 0xBE, 0xBF, 0xA1, 0x6A, 0xA4, 0x20, 0x14, 0x70, 0x71, 0x72, 0x73, 0x74,  // 30
    0x75, 0x76, 0x77, 0x78, 0x79, 0x90, 0x91, 0x24, 0x26, 0x21, 0x6D, 0x25, 0x0C, 0x27, 0x6B, 0x23,  // 40
    0x28, 0x22, 0x2D, 0x2E, 0x2C, 0,    0xE2, 0x7A, 0x7B, 0,    0,    0,    0,    0,    0,    0,     // 50
    0,    0,    0,    0,    0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0,     // 60
    0,    0,    0,    0,    0,    0,    0x87};

bool types(u32 vk) { return (vk >= '0' && vk <= '9') || (vk >= 'A' && vk <= 'Z') || (vk >= 0xBA && vk <= 0xE2); }

// The layout that Windows has for a language: its number, its file, and the number in its handle, where that is another one
// than the language ("Layout Id" in the registry). Languages with an input method type Latin letters with a US keyboard.
struct Known {
    u16 lang;
    u32 klid;
    const char16_t* file;
    u16 id = 0;
};
constexpr Known kKnown[] = {
    {0x409, 0x409, u"KBDUS"},          {0x401, 0x401, u"KBDA1"},   {0x405, 0x405, u"KBDCZ"},   {0x407, 0x407, u"KBDGR"},
    {0x40A, 0x40A, u"KBDSP"},          {0xC0A, 0x40A, u"KBDSP"},   {0x40C, 0x40C, u"KBDFR"},   {0x410, 0x410, u"KBDIT"},
    {0x413, 0x20409, u"KBDUSX", 0xF001}, {0x415, 0x415, u"KBDPL1"},  {0x416, 0x416, u"KBDBR"},   {0x418, 0x10418, u"KBDROST", 0xF01C},
    {0x419, 0x419, u"KBDRU"},          {0x41E, 0x41E, u"KBDTH0"},  {0x41F, 0x41F, u"KBDTUQ"},  {0x422, 0x20422, u"KBDUR1", 0xF0A8},
};

constexpr u16 kNone = 0xF000, kDead = 0xF001, kLigature = 0xF002;

struct Keys {
    const Known* known = &kKnown[0];
    u8 vk[0x80];
    struct Row {
        u8 flags = 0;
        std::vector<u16> ch, dead;    // for each combination of Shift, Ctrl and Alt that the layout knows
        std::vector<u16> caps, caps_dead;  // the same with Caps Lock, where that is more than Shift
    };
    std::map<u8, Row> rows;
    std::vector<u8> column;  // of the bits Shift 1, Ctrl 2, Alt 4
    std::vector<std::pair<u32, u16>> accents;  // letter | accent << 16, and what they are together
    std::map<u32, std::u16string> ligatures;   // vk | column << 8
    bool altgr = false;

    Keys() {
        std::memcpy(vk, kKeys, sizeof vk);
        const char* v = std::getenv("POCKETNT_KEYBOARD");  // a layout's number, for tests
        const u32 want = v ? static_cast<u32>(std::strtoul(v, nullptr, 16)) : 0;
        for (const Known& k : kKnown)
            if (want ? k.klid == want : k.lang == installed_language().lcid) known = &k;
        if (!read(known->file)) {
            PN_INFO("[input] no keyboard layout in %s.DLL", narrow(known->file).c_str());
            known = &kKnown[0];
            if (!read(known->file)) rows.clear();
        }
    }

    bool read(const std::u16string& name) {
        ResolvedPath rp;
        if (!nt_success(resolve_nt_path(u"\\??\\C:\\Windows\\System32\\" + name + u".DLL", rp)) || !rp.exists) return false;
        FILE* f = std::fopen(rp.host.c_str(), "rb");
        if (!f) return false;
        std::vector<u8> file(1 << 20);
        file.resize(std::fread(file.data(), 1, file.size(), f));
        std::fclose(f);
        auto raw = [&]<class T>(size_t at, T) {
            T t{};
            if (at + sizeof t <= file.size()) std::memcpy(&t, &file[at], sizeof t);
            return t;
        };
        const u32 pe = raw(60, u32{});
        if (raw(pe, u32{}) != 0x4550 || raw(pe + 24, u16{}) != 0x20B) return false;
        const u64 base = raw(pe + 48, u64{});
        const u32 size = raw(pe + 80, u32{});
        if (size > 1 << 20) return false;
        std::vector<u8> m(size + 16);
        for (u32 i = 0, at = pe + 24 + raw(pe + 20, u16{}); i < raw(pe + 6, u16{}); ++i, at += 40) {
            const u32 va = raw(at + 12, u32{}), n = std::min(raw(at + 8, u32{}), raw(at + 16, u32{})), from = raw(at + 20, u32{});
            if (va < size && n <= size - va && from <= file.size() && n <= file.size() - from) std::memcpy(&m[va], &file[from], n);
        }
        auto get = [&]<class T>(u64 at, T) {
            T t{};
            if (at + sizeof t <= m.size()) std::memcpy(&t, &m[at], sizeof t);
            return t;
        };
        auto to = [&](u64 at) -> u64 {  // follows a pointer; 0 where there is none into the file
            const u64 p = get(at, u64{});
            return p >= base + 0x1000 && p < base + size ? p - base : 0;
        };
        // The DLL's one function gives the address of the table; it can be told by its form, too.
        u64 t = 0;
        for (u64 o = 0x1000; !t && o + 0x68 <= size; o += 8) {
            const u8 last = get(o + 0x38, u8{});
            if (last < 0x50 || last > 0x90 || !to(o) || !to(o + 8) || !to(o + 0x30) || !to(o + 0x40) || !to(o + 0x48)) continue;
            if (get(to(o + 0x30) + 2, u8{}) == 0x1B) t = o;  // the first key is Esc
        }
        if (!t) return false;

        for (u32 s = 1; s < std::min<u32>(get(t + 0x38, u8{}), 0x80); ++s) {
            const u8 v = get(to(t + 0x30) + 2 * s, u8{});
            if (types(v) && (types(vk[s]) || !vk[s])) vk[s] = v;
        }
        const u64 mods = to(t);
        const u32 n = std::min<u32>(get(mods + 8, u16{}), 63);
        for (u32 i = 0; i <= n; ++i) column.push_back(get(mods + 10 + i, u8{}));
        altgr = get(t + 0x50, u32{}) & 1;
        for (u64 a = to(t + 8); a && to(a); a += 16) {
            const u32 columns = get(a + 8, u8{}), step = get(a + 9, u8{});
            if (!step) break;
            Row* row = nullptr;
            u8 before = 0;
            bool caps = false;  // the second row of a key is for Caps Lock
            for (u64 r = to(a); get(r, u8{}); r += step) {
                const u8 v = get(r, u8{}), flags = get(r + 1, u8{});
                std::vector<u16> ch;
                for (u32 i = 0; i < columns; ++i) ch.push_back(get(r + 2 + 2 * i, u16{}));
                if (v == 0xFF) {  // the accents of the row before
                    if (row) (caps ? row->caps_dead : row->dead) = ch;
                    continue;
                }
                caps = row && v == before && (row->flags & 2) && row->caps.empty();
                if (caps) {
                    row->caps = ch;
                    continue;
                }
                before = v;
                row = &rows[v];
                *row = {flags, ch, {}, {}, {}};
            }
        }
        for (u64 d = to(t + 0x10); d && get(d, u32{}); d += 8) accents.emplace_back(get(d, u32{}), get(d + 4, u16{}));
        const u32 most = get(t + 0x54, u8{}), step = get(t + 0x55, u8{});
        for (u64 l = to(t + 0x58); l && step && get(l, u8{}); l += step) {
            std::u16string s;
            for (u32 i = 0; i < most; ++i)
                if (const u16 ch = get(l + 4 + 2 * i, u16{}); ch && ch != kNone) s += static_cast<char16_t>(ch);
            ligatures[get(l, u8{}) | get(l + 2, u16{}) << 8] = s;
        }
        return true;
    }
};

const Keys& keys() {
    static const Keys k;
    return k;
}

}  // namespace

u32 layout_vk(u32 scan) { return scan < 0x80 ? keys().vk[scan] : 0; }

u32 layout_scan(u32 vk) {
    for (u32 i = 1; vk && i < 0x80; ++i)
        if (keys().vk[i] == vk) return i;
    return 0;
}

Typed typed_by(u32 vk, u32 mods, bool caps) {
    const Keys& k = keys();
    if ((mods & 6) == 4) mods &= 1;  // Alt alone
    mods &= 7;
    auto it = k.rows.find(static_cast<u8>(vk));
    if (it != k.rows.end()) {
        const Keys::Row& r = it->second;
        const bool more = caps && !r.caps.empty();
        if (caps && (((r.flags & 1) && !(mods & 6)) || ((r.flags & 4) && (mods & 6) == 6))) mods ^= 1;
        const u32 col = mods < k.column.size() ? k.column[mods] : 15;
        const auto &ch = more ? r.caps : r.ch, &dead = more ? r.caps_dead : r.dead;
        if (col < ch.size() && ch[col] != kNone) {
            if (ch[col] == kDead) return {col < dead.size() ? std::u16string(1, static_cast<char16_t>(dead[col])) : u"", true};
            if (ch[col] == kLigature) {
                auto l = k.ligatures.find(vk | col << 8);
                return {l == k.ligatures.end() ? u"" : l->second, false};
            }
            return {std::u16string(1, static_cast<char16_t>(ch[col])), false};
        }
    }
    if ((mods & 6) == 2 && vk >= 'A' && vk <= 'Z') return {std::u16string(1, static_cast<char16_t>(vk - 'A' + 1)), false};
    return {};
}

std::u16string with_accent(char16_t accent, char16_t ch) {
    for (auto& [both, made] : keys().accents)
        if (both == (u32{ch} | u32{accent} << 16)) return std::u16string(1, static_cast<char16_t>(made));
    return {accent, ch};
}

u32 key_for(char16_t ch) {
    const Keys& k = keys();
    if (ch >= 1 && ch < 0x20 && ch != '\r' && ch != '\b' && ch != '\t' && ch != 0x1B) {
        if (ch <= 26) return 0x200u | ('A' + ch - 1);
    }
    for (u32 mods : {0u, 1u, 6u, 7u, 2u, 3u})
        for (auto& [vk, r] : k.rows) {
            if (vk >= 0x60 && vk <= 0x6F) continue;  // the keypad comes last
            const Typed t = typed_by(vk, mods, false);
            if (!t.dead && t.text.size() == 1 && t.text[0] == ch) return mods << 8 | vk;
        }
    for (auto& [vk, r] : k.rows)
        if (const Typed t = typed_by(vk, 0, false); t.text.size() == 1 && t.text[0] == ch) return vk;
    return ~0u;
}

u64 layout_handle() {
    const Known& k = *keys().known;
    const u32 lang = k.klid == 0x409 ? 0x409 : k.lang;
    return static_cast<u64>(static_cast<i64>(static_cast<i32>((k.id ? k.id : k.klid & 0xFFFF) << 16 | lang)));
}

u32 layout_number() { return keys().known->klid; }

}  // namespace pn::win32k
