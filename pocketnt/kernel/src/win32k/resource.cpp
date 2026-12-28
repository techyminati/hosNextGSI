// Text user32 keeps in its own resources and the server side of USER needs: the captions of
// message box buttons and the system menu, in the language of the installed Windows.
#include <cstdio>
#include <mutex>

#include "../fs.hpp"
#include "../boot.hpp"
#include "../log.hpp"
#include "../nls.hpp"
#include "internal.hpp"

namespace pn::win32k {

namespace {

// A read-only view of the resources of a PE file.
struct Resources {
    std::vector<u8> b;
    u32 root = 0;

    template <typename T>
    T rd(u64 at) const {
        T v{};
        if (at + sizeof(T) <= b.size()) std::memcpy(&v, b.data() + at, sizeof(T));
        return v;
    }
    u32 offset(u32 rva) const {
        u32 pe = rd<u32>(0x3c);
        u32 sections = rd<u16>(pe + 6), at = pe + 24 + rd<u16>(pe + 20);
        for (u32 i = 0; i < sections; ++i, at += 40) {
            u32 va = rd<u32>(at + 12), raw = rd<u32>(at + 16);
            if (rva >= va && rva < va + raw) return rva - va + rd<u32>(at + 20);
        }
        return 0;
    }
    bool load(const char16_t* path) {
        ResolvedPath rp;
        if (!nt_success(resolve_nt_path(dos_to_nt(path), rp)) || !rp.exists) return false;
        FILE* f = std::fopen(rp.host.c_str(), "rb");
        if (!f) return false;
        std::fseek(f, 0, SEEK_END);
        long n = std::ftell(f);
        std::rewind(f);
        b.resize(n > 0 ? static_cast<size_t>(n) : 0);
        if (std::fread(b.data(), 1, b.size(), f) != b.size()) b.clear();
        std::fclose(f);
        u32 pe = rd<u32>(0x3c);
        if (rd<u16>(0) != 0x5a4d || rd<u32>(pe) != 0x4550) return false;
        u32 dirs = pe + 24 + (rd<u16>(pe + 24) == 0x20b ? 112 : 96);
        root = offset(rd<u32>(dirs + 2 * 8));
        return root != 0;
    }
    // The entry with this id (any entry for id 0) of a directory; 0 if there is none.
    u32 entry(u32 dir, u32 id) const {
        u32 n = rd<u16>(dir + 12) + rd<u16>(dir + 14);
        for (u32 i = 0; i < n; ++i)
            if (!id || rd<u32>(dir + 16 + 8 * i) == id) return root + (rd<u32>(dir + 20 + 8 * i) & 0x7fffffff);
        return 0;
    }
    u32 find(u32 type, u32 id) const {
        u32 at = root ? entry(root, type) : 0;
        if (at) at = entry(at, id);
        if (at) at = entry(at, 0);  // whatever language the file has
        return at ? offset(rd<u32>(at)) : 0;
    }
};

const Resources& user32() {
    static Resources r;
    static std::once_flag once;
    std::call_once(once, [] {
        const std::u16string mui = std::u16string(u"C:\\Windows\\System32\\") + installed_language().name + u"\\user32.dll.mui";
        if (!r.load(mui.c_str())) {
            PN_INFO("[win32k] no localized user32 resources");
            r = {};
        }
    });
    return r;
}

}  // namespace

std::u16string user32_string(u32 id) {
    const Resources& r = user32();
    u32 at = r.find(6, id / 16 + 1);  // RT_STRING: blocks of 16 counted strings
    if (!at) return {};
    for (u32 i = 0; i < id % 16; ++i) at += 2 + 2u * r.rd<u16>(at);
    std::u16string s(r.rd<u16>(at), 0);
    for (size_t i = 0; i < s.size(); ++i) s[i] = r.rd<char16_t>(at + 2 + 2 * i);
    return s;
}

std::vector<u32> user32_icon(u32 id, i32& size) {
    Resources r;
    if (!r.load(u"C:\\Windows\\System32\\user32.dll")) return {};
    // GRPICONDIR: a count, then {width, height, colours, 0, planes, bits, bytes, id} of each picture.
    const u32 group = r.find(14, id);
    if (!group) return {};
    u32 best = 0;
    i32 found = 0;
    for (u32 i = 0; i < r.rd<u16>(group + 4); ++i) {
        const u32 e = group + 6 + 14 * i;
        const i32 w = r.rd<u8>(e);
        if (r.rd<u16>(e + 6) != 32 || !w) continue;
        if (!best || std::abs(w - size) < std::abs(found - size)) best = r.rd<u16>(e + 12), found = w;
    }
    const u32 at = best ? r.find(3, best) : 0;  // a BITMAPINFOHEADER and rows from the bottom up
    if (!at) return {};
    size = found;
    std::vector<u32> out(size_t(size) * size);
    for (i32 y = 0; y < size; ++y)
        for (i32 x = 0; x < size; ++x)
            out[size_t(y) * size + x] = r.rd<u32>(at + 40 + 4 * static_cast<u32>((size - 1 - y) * size + x));
    return out;
}

std::vector<std::pair<u32, std::u16string>> user32_menu(u32 id) {
    const Resources& r = user32();
    std::vector<std::pair<u32, std::u16string>> out;
    u32 at = r.find(4, id);
    if (!at) return out;
    if (r.rd<u16>(at) == 1) {
        // MENUEX_TEMPLATE_HEADER {version 1, offset, help}, as in Arabic; then, each at a multiple of four bytes,
        // {type, state, id, u16 flags (1 a popup, 0x80 the last), text}, and a popup's help.
        const u32 base = at;
        const auto aligned = [&](u32 x) { return base + ((x - base + 3) & ~3u); };
        at += 4 + r.rd<u16>(at + 2);
        for (int guard = 0; guard < 64; ++guard) {
            at = aligned(at);
            const u32 item = r.rd<u32>(at + 8);
            const u16 flags = r.rd<u16>(at + 12);
            std::u16string text;
            for (at += 14; const char16_t ch = r.rd<char16_t>(at); at += 2) text.push_back(ch);
            at += 2;
            if (flags & 1) {
                at = aligned(at) + 4;
                continue;
            }
            out.emplace_back(item, text);
            if (flags & 0x80) break;
        }
        return out;
    }
    at += 4 + r.rd<u16>(at + 2);  // MENUITEMTEMPLATEHEADER, then {flags, id unless a popup, text}
    for (int guard = 0; guard < 64; ++guard) {
        u16 flags = r.rd<u16>(at);
        at += 2;
        bool popup = flags & 0x10;
        u32 item = 0;
        if (!popup) {
            item = r.rd<u16>(at);
            at += 2;
        }
        std::u16string text;
        while (char16_t ch = r.rd<char16_t>(at)) {
            text.push_back(ch);
            at += 2;
        }
        at += 2;
        if (popup) continue;  // only the popup's own items are wanted
        out.emplace_back(item, text);
        if (flags & 0x80) break;
    }
    return out;
}

// SERVERINFO.MBStrings: {WCHAR szName[16]; UINT uID; UINT uStr} for each message box button.
void fill_message_box_strings(u64 psi) {
    static const char16_t* const plain[11] = {u"OK", u"Cancel", u"&Abort", u"&Retry", u"&Ignore", u"&Yes",
                                              u"&No", u"&Close", u"Help", u"&Try Again", u"&Continue"};
    for (u32 i = 0; i < 11; ++i) {
        u64 e = psi + srv::MBStrings + 0x28ull * i;
        std::u16string s = user32_string(800 + i);
        if (s.empty()) s = plain[i];
        s.resize(std::min<size_t>(s.size(), 15));
        std::memcpy(gp<void>(e), s.c_str(), (s.size() + 1) * 2);
        *gp<u32>(e + 0x20) = i + 1;  // IDOK..IDCONTINUE
        *gp<u32>(e + 0x24) = 800 + i;
    }
}

}  // namespace pn::win32k
