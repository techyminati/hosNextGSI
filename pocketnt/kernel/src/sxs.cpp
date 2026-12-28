// The activation context every process starts with.
//
// Windows builds it in csrss from the program's manifest and the assemblies in WinSxS. The one
// assembly programs ask for in practice is version 6 of the common controls, and the comctl32.dll
// in our System32 is that version, so one fixed context serves every program: it maps the class
// names of the controls to versioned names owned by comctl32.dll. user32 does the rest: when a
// versioned class is not registered yet it loads the DLL and has it register the class.
//
// The others are private: a directory next to the program, with a manifest that lists its DLLs. The
// context then says where these are.
//
// The layouts are the documented ACTIVATION_CONTEXT_* structures; offsets are from the start of the
// data, or of the section inside a section.
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>

#include "boot.hpp"
#include "fs.hpp"
#include "log.hpp"
#include "vm.hpp"

namespace pn {

namespace {

constexpr const char16_t* kClasses[] = {
    u"Button", u"ComboBox", u"ComboBoxEx32", u"ComboLBox", u"Edit", u"ListBox", u"NativeFontCtl",
    u"ReBarWindow32", u"ScrollBar", u"Static", u"SysAnimate32", u"SysDateTimePick32", u"SysHeader32",
    u"SysIPAddress32", u"SysLink", u"SysListView32", u"SysMonthCal32", u"SysPager", u"SysTabControl32",
    u"SysTreeView32", u"ToolbarWindow32", u"msctls_hotkey32", u"msctls_progress32", u"msctls_statusbar32",
    u"msctls_trackbar32", u"msctls_updown32", u"tooltips_class32",
};
constexpr char16_t kVersion[] = u"6.0.26100.4202!";
constexpr char16_t kDll[] = u"comctl32.dll";
constexpr char16_t kIdentity[] =
    u"Microsoft.Windows.Common-Controls,language=\"*\",processorArchitecture=\"arm64\","
    u"publicKeyToken=\"6595b64144ccf1df\",type=\"win32\",version=\"6.0.26100.4202\"";

struct Blob {
    std::vector<u8> b;
    u32 reserve(u32 n) {
        b.resize((b.size() + 7) & ~size_t(7));
        u32 at = static_cast<u32>(b.size());
        b.resize(at + n);
        return at;
    }
    void put(u32 at, std::initializer_list<u32> v) { std::memcpy(&b[at], v.begin(), v.size() * 4); }
    u32 str(const std::u16string& s) {
        u32 at = reserve(static_cast<u32>(s.size() * 2 + 2));
        std::memcpy(&b[at], s.data(), s.size() * 2);
        return at;
    }
};

u32 hash_x65599(const std::u16string& s) {
    u32 h = 0;
    for (char16_t ch : s) h = h * 65599 + (ch >= u'a' && ch <= u'z' ? ch - 32 : ch);
    return h;
}

// The program's manifest: its resource of the type 24 and the name 1.
std::string manifest_of(u64 base) {
    const u8* image = gp<u8>(base);
    auto rd = [](const u8* p) {
        u32 v;
        std::memcpy(&v, p, 4);
        return v;
    };
    const u8* nt = image + rd(image + 0x3C);
    const bool wide = nt[0x19] == 2;  // PE32+, whose directories come later
    u32 rva = rd(nt + 0x18 + (wide ? 0x70 : 0x60) + 2 * 8);
    if (nt[0x18] != 0x0B || !rva) return {};
    const u8* root = image + rva;
    // A directory: 16 bytes, of which two counts at 12, then {id, offset}.
    auto find = [&](const u8* dir, u32 id) -> u32 {
        u32 counts = rd(dir + 12), n = (counts & 0xFFFF) + (counts >> 16);
        for (u32 i = 0; i < n; ++i)
            if (id == ~0u || rd(dir + 16 + i * 8) == id) return rd(dir + 20 + i * 8);
        return 0;
    };
    u32 at = find(root, 24);
    if (at & 0x80000000) at = find(root + (at & 0x7FFFFFFF), 1);
    if (at & 0x80000000) at = find(root + (at & 0x7FFFFFFF), ~0u);
    if (!at || at & 0x80000000) return {};
    return std::string(reinterpret_cast<const char*>(image + rd(root + at)), rd(root + at + 4));
}

// The values of `attribute` in every element <name ...> of a manifest. The element may have a namespace's prefix, as
// in manifests that mt.exe merged: <ms_compatibility:supportedOS ...> is the same to Windows.
std::vector<std::string> attributes(const std::string& xml, const std::string& name, const std::string& attribute) {
    std::vector<std::string> out;
    for (size_t at = 0; (at = xml.find(name, at)) != std::string::npos;) {
        const char before = at ? xml[at - 1] : 0;
        size_t end = xml.find('>', at += name.size());
        if (end == std::string::npos) break;
        std::string tag = xml.substr(at, end - at);
        if ((before != '<' && before != ':') || tag.empty() || !std::isspace(static_cast<u8>(tag[0]))) continue;
        for (size_t p = 0; (p = tag.find(attribute, p + 1)) != std::string::npos;) {
            size_t q = tag.find_first_not_of(" \t\r\n", p + attribute.size());
            if (!std::isspace(static_cast<u8>(tag[p - 1])) || q == std::string::npos || tag[q] != '=') continue;
            q = tag.find_first_of("\"'", q);
            size_t close = q == std::string::npos ? q : tag.find(tag[q], q + 1);
            if (close != std::string::npos) out.push_back(tag.substr(q + 1, close - q - 1));
            break;
        }
    }
    return out;
}

struct Private {
    std::u16string dll, directory;  // the latter ends with a backslash
};

// The DLLs of the private assemblies the program's manifest names.
std::vector<Private> private_dlls(const std::u16string& program, u64 base) {
    std::vector<Private> out;
    std::u16string dir = program.substr(0, program.rfind(u'\\') + 1);
    std::string xml = manifest_of(base);
    size_t dep = xml.find("<dependency");
    if (dep == std::string::npos) return out;
    for (const std::string& name : attributes(xml.substr(dep), "assemblyIdentity", "name")) {
        if (name.starts_with("Microsoft.Windows.")) continue;
        for (const std::u16string& in : {dir, dir + widen(name) + u"\\"}) {
            ResolvedPath rp;
            if (!nt_success(resolve_nt_path(in + widen(name) + u".manifest", rp))) continue;
            FILE* f = std::fopen(rp.host.c_str(), "re");
            if (!f) continue;
            std::string text(1 << 16, 0);
            text.resize(std::fread(text.data(), 1, text.size(), f));
            std::fclose(f);
            std::u16string dos = in.compare(0, 4, u"\\??\\") == 0 ? in.substr(4) : in;
            for (const std::string& dll : attributes(text, "file", "name")) out.push_back({widen(dll), dos});
            PN_INFO("[sxs] assembly %s in %s", name.c_str(), narrow(dos).c_str());
            break;
        }
    }
    std::sort(out.begin(), out.end(), [](auto& a, auto& b) { return hash_x65599(a.dll) < hash_x65599(b.dll); });
    return out;
}

// What the program's manifest says of DPI, by namespace and name. For a program that says nothing see
// win32k::thread_dpi_context.
struct Setting {
    std::u16string space, name, value;
};
std::vector<Setting> settings(u64 base) {
    std::vector<Setting> out;
    const std::string xml = manifest_of(base);
    auto text = [&](const std::string& name) {
        for (size_t at = 0; (at = xml.find(name, at)) != std::string::npos; at += name.size()) {
            const char before = at ? xml[at - 1] : 0, after = at + name.size() < xml.size() ? xml[at + name.size()] : 0;
            if ((before != '<' && before != ':') || (after != '>' && !std::isspace(static_cast<u8>(after)))) continue;
            size_t from = xml.find('>', at), to = xml.find('<', at);
            if (from == std::string::npos || to == std::string::npos || to < from) break;
            std::string v = xml.substr(from + 1, to - from - 1);
            v.erase(0, v.find_first_not_of(" \t\r\n"));
            v.erase(v.find_last_not_of(" \t\r\n") + 1);
            return v;
        }
        return std::string();
    };
    const std::string aware = text("dpiAware"), awareness = text("dpiAwareness");
    if (!aware.empty()) out.push_back({u"http://schemas.microsoft.com/SMI/2005/WindowsSettings", u"dpiAware", widen(aware)});
    if (!awareness.empty()) out.push_back({u"http://schemas.microsoft.com/SMI/2016/WindowsSettings", u"dpiAwareness", widen(awareness)});
    std::sort(out.begin(), out.end(), [](auto& a, auto& b) { return hash_x65599(a.name) < hash_x65599(b.name); });
    return out;
}

// The versions of Windows a program's manifest says it knows, as GUIDs, and the build it was tested up to. A program
// may ask for them (QueryActCtxW).
struct Known {
    std::vector<std::array<u32, 4>> systems;
    u64 tested = 0;
};
Known known_systems(u64 base) {
    Known out;
    const std::string xml = manifest_of(base);
    auto fits = [](u32 v, int bits) { return v < (1u << bits); };
    for (const std::string& id : attributes(xml, "supportedOS", "Id")) {
        unsigned a, b, c, d[8];
        if (std::sscanf(id.c_str(), "{%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}", &a, &b, &c, d, d + 1, d + 2, d + 3, d + 4, d + 5, d + 6, d + 7) != 11 ||
            !fits(b, 16) || !fits(c, 16))
            continue;
        out.systems.push_back({a, b | c << 16, d[0] | d[1] << 8 | d[2] << 16 | d[3] << 24, d[4] | d[5] << 8 | d[6] << 16 | d[7] << 24});
    }
    for (const std::string& v : attributes(xml, "maxversiontested", "Id")) {
        unsigned n[4] = {};
        if (std::sscanf(v.c_str(), "%u.%u.%u.%u", n, n + 1, n + 2, n + 3) >= 3)
            out.tested = std::max<u64>(out.tested, u64(n[0] & 0xFFFF) << 48 | u64(n[1] & 0xFFFF) << 32 | u64(n[2] & 0xFFFF) << 16 | (n[3] & 0xFFFF));
    }
    return out;
}

}  // namespace

std::vector<u8> default_activation_context(const std::u16string& program, u64 base) {
    Blob o;
    std::vector<Private> dlls = private_dlls(program, base);
    u32 head = o.reserve(0x20), toc = o.reserve(0x10), entries = o.reserve(5 * 0x10);
    // The assembly roster: entry 0 is unused, 1 is the program, 2 the common controls.
    u32 roster = o.reserve(0x14), assemblies = o.reserve(3 * 0x18);

    // Section 1: what is known of each assembly.
    u32 info = o.reserve(0x2C), info_list = o.reserve(2 * 0x18);
    for (u32 i = 0; i < 2; ++i) {
        std::u16string id = i ? kIdentity : u"PocketNT.Program,type=\"win32\",version=\"1.0.0.0\"";
        u32 name = o.str(id), bytes = static_cast<u32>(id.size() * 2);
        u32 d = o.reserve(0x78);
        o.put(d, {0x78, i ? 0u : 1u, bytes, name - info});
        o.put(info_list + i * 0x18, {hash_x65599(id), name - info, bytes, d - info, 0x78, i + 1});
        o.put(assemblies + (i + 1) * 0x18, {i ? 0u : 2u, hash_x65599(id), name, bytes, d, 0x78});
    }
    o.put(info, {0x64487353, 0x2C, 1, 1, 1, 2, info_list - info, 1, 0, 0, 0});
    u32 info_end = static_cast<u32>(o.b.size());

    // Section 3: window classes, sorted by hash.
    std::vector<std::u16string> names(std::begin(kClasses), std::end(kClasses));
    std::sort(names.begin(), names.end(), [](auto& a, auto& b) { return hash_x65599(a) < hash_x65599(b); });
    u32 n = static_cast<u32>(names.size());
    u32 sec = o.reserve(0x2C), list = o.reserve(n * 0x18);
    u32 dll = o.str(kDll);
    for (u32 i = 0; i < n; ++i) {
        u32 key = o.str(names[i]);
        u32 d = o.reserve(0x18);
        std::u16string v = kVersion + names[i];
        u32 vn = o.str(v);
        o.put(d, {0x18, 0, static_cast<u32>(v.size() * 2), vn - d, sizeof(kDll) - 2, dll - sec});
        o.put(list + i * 0x18, {hash_x65599(names[i]), key - sec, static_cast<u32>(names[i].size() * 2), d - sec, 0x18, 2});
    }
    // Case-insensitive, entries in hash order, x65599 hashes.
    o.put(sec, {0x64487353, 0x2C, 1, 1, 3, n, list - sec, 1, 0, 0, 0});

    u32 classes_end = static_cast<u32>(o.b.size());

    // Section 2: where DLLs are.
    u32 count = static_cast<u32>(dlls.size());
    u32 redirect = o.reserve(0x2C), where = o.reserve(count * 0x18);
    for (u32 i = 0; i < count; ++i) {
        u32 key = o.str(dlls[i].dll), path = o.str(dlls[i].directory);
        u32 bytes = static_cast<u32>(dlls[i].directory.size() * 2);
        u32 d = o.reserve(0x14), segment = o.reserve(8);
        o.put(segment, {bytes, path - redirect});
        o.put(d, {0x14, 0 /*the whole path but the name*/, bytes, 1, segment - redirect});
        o.put(where + i * 0x18, {hash_x65599(dlls[i].dll), key - redirect, static_cast<u32>(dlls[i].dll.size() * 2), d - redirect, 0x14, 1});
    }
    o.put(redirect, {0x64487353, 0x2C, 1, 1, 3, count, where - redirect, 1, 0, 0, 0});

    u32 redirect_end = static_cast<u32>(o.b.size());

    // Section 10: settings.
    const std::vector<Setting> said = settings(base);
    count = static_cast<u32>(said.size());
    u32 set = o.reserve(0x2C), set_list = o.reserve(count * 0x18);
    for (u32 i = 0; i < count; ++i) {
        const Setting& s = said[i];
        auto bytes = [](const std::u16string& v) { return static_cast<u32>(v.size() * 2); };
        u32 d = o.reserve(0x20), space = o.str(s.space), name = o.str(s.name), value = o.str(s.value);  // from d, forwards
        o.put(d, {0x20, 0, bytes(s.space), space - d, bytes(s.name), name - d, bytes(s.value), value - d});
        o.put(set_list + i * 0x18, {hash_x65599(s.name), name - set, bytes(s.name), d - set, 0x20, 1});
    }
    o.put(set, {0x64487353, 0x2C, 1, 1, 3, count, set_list - set, 1, 0, 0, 0});

    u32 set_end = static_cast<u32>(o.b.size());

    // Section 11: {count; {GUID, type, the version tested} each}.
    const Known known = known_systems(base);
    count = static_cast<u32>(known.systems.size()) + (known.tested != 0);
    u32 compat = o.reserve(8 + count * 0x20);
    o.put(compat, {count, 0});
    for (u32 i = 0; i < known.systems.size(); ++i) {
        auto& g = known.systems[i];
        o.put(compat + 8 + i * 0x20, {g[0], g[1], g[2], g[3], 1 /*a system*/, 0, 0, 0});
    }
    if (known.tested)
        o.put(compat + 8 + (count - 1) * 0x20, {0, 0, 0, 0, 3 /*tested up to*/, 0, static_cast<u32>(known.tested), static_cast<u32>(known.tested >> 32)});

    u32 total = static_cast<u32>(o.b.size());
    o.put(assemblies, {1, 0, 0, 0, 0, 0});  // invalid
    o.put(roster, {0x14, 1, 3, assemblies, info});
    o.put(entries, {1, info, info_end - info, 1, 2, redirect, redirect_end - redirect, 1, 3, sec, classes_end - sec, 1, 10, set, set_end - set, 1, 11, compat, total - compat, 0});
    o.put(toc, {0x10, 5, entries, 2});
    o.put(head, {0x78746341, 0x20, 1, total, toc, 0, roster, 0});
    return std::move(o.b);
}

}  // namespace pn
