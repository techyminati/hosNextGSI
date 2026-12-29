// NtApphelpCacheControl: what NT's driver ahcache.sys answers from the compatibility database (AppPatch\sysmain.sdb).
//
// A quirk is something that Windows still does the old way for a package that was made for an earlier version. User mode
// asks two things: the table of all quirks (class 8), which says from which version on each is off, and what the database
// has for one package (class 0). The rules are those of ahcache.sys of 15254: QuirksLoadFromDb and QuirksReadData for the
// table, SdbpSearchDbForPackage, SdbpCheckPackageAttributes and SdbpAddMatch for a package.
//
// Only packages are looked up. A program (type 0) gets "not found", as before: kernelbase then starts it without shims.

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "../fs.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"

namespace pn {

namespace {

constexpr NTSTATUS kNotFound = 0xC0000225, kInvalidParameter = 0xC000000D;

// The tags used here. The upper four bits are the kind of data: 1 none, 2 to 5 a number of 1, 2, 4 and 8 bytes, 6 the
// place of a string, 7 a list of tags, 8 and 9 a string and bytes with their length before them.
enum Tag : u32 {
    kDatabase = 0x7001, kLibrary = 0x7002, kMatchingFile = 0x7008, kQuirk = 0x702B, kPackage = 0x7036, kStrings = 0x7801,
    kName = 0x6001, kDescription = 0x6008, kWildcardName = 0x600B, kPackageName = 0x6029, kPublisherId = 0x602A,
    kPackageFullName = 0x602B, kDatabaseId = 0x9007, kId = 0x9010, kReported = 0x100A, kComponent = 0x3002, kCode = 0x3003,
    kArchitecture = 0x4045, kPlatforms = 0x4055, kPackageVersion = 0x5014, kFromPackageVersion = 0x5015,
    kUptoPackageVersion = 0x5016, kMaxTested = 0x5017, kFromMaxTested = 0x5018, kUptoMaxTested = 0x5019, kVersionBelow = 0x501C,
};

struct Item {
    u32 at = 0, tag = 0, data = 0, end = 0;  // `at` is what the database calls the tag's number
};

class Database {
public:
    explicit Database(const char16_t* path) {
        ResolvedPath rp;
        if (!nt_success(resolve_nt_path(path, rp)) || !rp.exists) return;
        const int fd = ::open(rp.host.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return;
        struct stat sb;
        if (fstat(fd, &sb) == 0 && sb.st_size > 12 && sb.st_size < 64 << 20) bytes_.resize(static_cast<size_t>(sb.st_size));
        size_t have = 0;
        for (ssize_t n; have < bytes_.size() && (n = read(fd, bytes_.data() + have, bytes_.size() - have)) > 0;) have += static_cast<size_t>(n);
        ::close(fd);
        if (have != bytes_.size() || have < 12 || std::memcmp(&bytes_[8], "sdbf", 4)) {
            bytes_.clear();
            return;
        }
        const Item file{0, 0, 12, static_cast<u32>(bytes_.size())};
        for (const Item& i : children(file)) {
            if (i.tag == kDatabase) database_ = i;
            if (i.tag == kStrings) strings_ = i.at;
        }
    }

    const Item& database() const { return database_; }

    u64 number(const Item& i) const { return raw(i.data, std::min(8u, i.end - i.data)); }

    std::u16string text(const Item& i) const {
        const u64 at = strings_ + raw(i.data, 4), size = raw(at + 2, 4);
        std::u16string s;
        for (u64 c = at + 6; c + 2 <= at + 6 + size && c + 2 <= bytes_.size() && raw(c, 2); c += 2) s += static_cast<char16_t>(raw(c, 2));
        return s;
    }

    // The bytes of a tag of kind 9.
    void bytes(const Item& i, u8* out, u32 size) const { std::memcpy(out, bytes_.data() + i.data, std::min(size, i.end - i.data)); }

    std::vector<Item> children(const Item& of) const {
        static constexpr u32 kSize[] = {0, 0, 1, 2, 4, 8, 4};
        std::vector<Item> all;
        for (u32 at = of.data; at + 2 <= of.end;) {
            Item i{at, static_cast<u32>(raw(at, 2)), at + 2, 0};
            const u32 kind = i.tag >> 12;
            u64 size = kind < 7 ? kSize[kind] : raw(at + 2, 4);
            if (kind >= 7) i.data += 4;
            if (!kind || i.data + size > of.end) break;  // not a database that Windows would read either
            i.end = static_cast<u32>(i.data + size);
            all.push_back(i);
            at = i.end + (i.end & 1);
        }
        return all;
    }

private:
    u64 raw(u64 at, u64 size) const {
        u64 v = 0;
        if (at + size <= bytes_.size()) std::memcpy(&v, &bytes_[at], size);
        return v;
    }

    std::vector<u8> bytes_;
    Item database_;
    u32 strings_ = 0;
};

// The file is chosen by the machine, by user mode too, which looks up in it what we answer.
const Database& database_for(u32 machine) {
    static const Database wide(u"\\SystemRoot\\AppPatch\\AppPatch64\\sysmain.sdb"), narrow_(u"\\SystemRoot\\AppPatch\\sysmain.sdb");
    return machine == 0xAA64 || machine == 0x8664 || machine == 0x200 ? wide : narrow_;
}

// ---- the table of quirks ----------------------------------------------------------------------------

#pragma pack(push, 1)
struct QuirkComponent {
    u16 count;
    u32 size;
    u16 number;
    u64 offset;
};
struct QuirkEntry {
    char16_t name[0x80];
    u32 name_hash;
    u64 version_below;  // the quirk is on for packages that were tested with an earlier version at most
    u64 platforms;
    u16 code, component;
    u8 id[16];
    char16_t description[0x80];
    u32 flags;  // 4 unless the database wants its use reported
};
#pragma pack(pop)
static_assert(sizeof(QuirkComponent) == 16 && sizeof(QuirkEntry) == 0x22C);

std::vector<u8> quirk_table() {
    const Database& db = database_for(0xAA64);
    std::vector<QuirkEntry> all;
    for (const Item& library : db.children(db.database())) {
        if (library.tag != kLibrary) continue;
        for (const Item& quirk : db.children(library)) {
            if (quirk.tag != kQuirk) continue;
            QuirkEntry e{};
            e.code = e.component = 0xFFFF, e.flags = 4;
            for (const Item& i : db.children(quirk)) {
                switch (i.tag) {
                    case kComponent: e.component = static_cast<u16>(db.number(i)); break;
                    case kCode: e.code = static_cast<u16>(db.number(i)); break;
                    case kVersionBelow: e.version_below = db.number(i); break;
                    case kPlatforms: e.platforms = db.number(i); break;
                    case kReported: e.flags &= ~4u; break;
                    case kId: db.bytes(i, e.id, sizeof e.id); break;
                    case kName: db.text(i).copy(e.name, 0x7F); break;
                    case kDescription: db.text(i).copy(e.description, 0x7F); break;
                }
            }
            for (char16_t c : upcase(e.name)) e.name_hash = e.name_hash * 65599 + c;
            all.push_back(e);
        }
        break;
    }
    // They are sorted by component and code without a gap: the place in the table is the number.
    std::vector<QuirkComponent> components;
    for (const QuirkEntry& e : all) {
        if (components.empty() || components.back().number != e.component) components.push_back({0, 0, e.component, 0});
        QuirkComponent& c = components.back();
        if (c.number != components.size() - 1 || e.code != c.count) return {};
        ++c.count, c.size += sizeof(QuirkEntry);
    }
    if (all.empty()) return {};
    std::vector<u8> t(8 + components.size() * sizeof(QuirkComponent) + all.size() * sizeof(QuirkEntry));
    const u16 head[] = {static_cast<u16>(all.size()), static_cast<u16>(components.size())};
    const u32 size = static_cast<u32>(t.size() + 0x10);
    std::memcpy(&t[0], head, 4);
    std::memcpy(&t[4], &size, 4);
    u64 at = 8 + components.size() * sizeof(QuirkComponent);
    for (size_t i = 0; i < components.size(); ++i) {
        components[i].offset = at, at += components[i].size;
        std::memcpy(&t[8 + i * sizeof(QuirkComponent)], &components[i], sizeof(QuirkComponent));
    }
    std::memcpy(&t[at - all.size() * sizeof(QuirkEntry)], all.data(), all.size() * sizeof(QuirkEntry));
    return t;
}

NTSTATUS map_quirks(u64 out) {
    static std::mutex mu;
    static u64 mapped = 0;
    std::lock_guard lk(mu);
    if (!mapped) {
        const std::vector<u8> t = quirk_table();
        if (t.empty()) return 0xC0000001;  // what the driver answers when it could not make the table
        u64 base = 0, size = t.size();
        if (NTSTATUS s = AddressSpace::get().allocate(base, size, 0x3000, 4); !nt_success(s)) return s;
        std::memcpy(gp<void>(base), t.data(), t.size());  // stays writable: apphelp.dll marks in it what its program gets
        mapped = base;
    }
    *gp<u64>(out) = mapped;
    return st::SUCCESS;
}

// ---- one package ------------------------------------------------------------------------------------

struct PackageKey {  // as the caller writes it, separated by tabs
    u32 architecture = 0;
    u64 version = 0, max_tested = 0;
    std::u16string name, publisher_id, full_name;
};

bool parse_key(const std::u16string& key, PackageKey& p) {
    std::vector<std::u16string> parts(1);
    for (char16_t c : key) {
        if (c == u'\t') parts.emplace_back();
        else parts.back() += c;
    }
    if (parts.size() != 7) return false;
    auto hex = [&](size_t i) { return std::strtoull(narrow(parts[i]).c_str(), nullptr, 16); };
    p.architecture = static_cast<u32>(hex(0)), p.version = hex(1), p.max_tested = hex(2);
    p.name = upcase(parts[4]), p.publisher_id = upcase(parts[5]), p.full_name = upcase(parts[6]);
    return true;
}

// '*' is any text and '?' any character.
bool matches(const char16_t* pattern, const char16_t* text) {
    for (; *pattern; ++pattern, ++text) {
        if (*pattern == u'*') {
            for (const char16_t* t = text;; ++t) {
                if (matches(pattern + 1, t)) return true;
                if (!*t) return false;
            }
        }
        if (!*text || (*pattern != u'?' && *pattern != *text)) return false;
    }
    return !*text;
}

// Compares part by part; FFFF in the database's version is any. For equal versions both hold.
bool version_is(u64 wanted, u64 version, bool upto) {
    for (int shift = 48; shift >= 0; shift -= 16) {
        const u16 w = static_cast<u16>(wanted >> shift), v = static_cast<u16>(version >> shift);
        if (w != 0xFFFF && w != v) return upto ? v < w : v > w;
    }
    return true;
}

bool attributes_match(const Database& db, const Item& entry, const PackageKey& p) {
    for (const Item& i : db.children(entry)) {
        bool ok = true;
        const u64 n = i.tag >> 12 < 6 ? db.number(i) : 0;
        switch (i.tag) {
            case kPackageName: ok = matches(upcase(db.text(i)).c_str(), p.name.c_str()); break;
            case kPublisherId: ok = matches(upcase(db.text(i)).c_str(), p.publisher_id.c_str()); break;
            case kPackageFullName: ok = matches(upcase(db.text(i)).c_str(), p.full_name.c_str()); break;
            case kArchitecture: ok = n == p.architecture; break;
            case kPackageVersion: ok = version_is(n, p.version, true) && version_is(n, p.version, false); break;
            case kMaxTested: ok = version_is(n, p.max_tested, true) && version_is(n, p.max_tested, false); break;
            case kFromPackageVersion: ok = version_is(n, p.version, false); break;
            case kUptoPackageVersion: ok = version_is(n, p.version, true); break;
            case kFromMaxTested: ok = version_is(n, p.max_tested, false); break;
            case kUptoMaxTested: ok = version_is(n, p.max_tested, true); break;
            case kMatchingFile: ok = attributes_match(db, i, p); break;
        }
        if (!ok) return false;
    }
    return true;
}

#pragma pack(push, 1)
struct QueryResult {  // SDBQUERYRESULT
    u32 entries[16], entry_flags[16], layers[8], layer_flags, reported, entry_count, layer_count;
    u8 id[16];
    u32 flags, databases;
    u8 database_ids[16][16];
};
#pragma pack(pop)
static_assert(sizeof(QueryResult) == 0x1C8);

NTSTATUS look_up(u64 data) {
    if (*gp<u32>(data) != 1) return kNotFound;  // 1: a package
    PackageKey p;
    const std::u16string key = read_ustr(data + 8);
    if (!parse_key(key, p)) {
        PN_INFO("[apphelp] a key of an unknown form: %s", narrow(key).c_str());
        return kInvalidParameter;
    }
    const Database& db = database_for(*gp<u16>(data + 0x28));
    struct {
        u32 type = 1, size = sizeof(QueryResult);
        QueryResult result{};
    } out;
    QueryResult& r = out.result;
    // Entries with a pattern for a name come before those with a name.
    for (const u32 by : {kWildcardName, kName}) {
        for (const Item& entry : db.children(db.database())) {
            if (entry.tag != kPackage || r.entry_count == std::size(r.entries)) continue;
            bool named = false;
            for (const Item& i : db.children(entry)) {
                if (i.tag == by) named = matches(upcase(db.text(i)).c_str(), p.name.c_str());
            }
            if (named && attributes_match(db, entry, p)) r.entries[r.entry_count++] = entry.at;
        }
    }
    if (r.entry_count) {
        r.databases = 1;
        for (const Item& i : db.children(db.database())) {
            if (i.tag == kDatabaseId) db.bytes(i, r.database_ids[0], 16);
        }
    }
    const u64 buffer = *gp<u64>(data + 0x168);
    const u32 room = *gp<u32>(data + 0x170);
    *gp<u32>(data + 0x170) = sizeof out;
    if (room < sizeof out) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(buffer), &out, sizeof out);
    PN_TRACE("    %s: %u entries", narrow(p.full_name).c_str(), r.entry_count);
    return st::SUCCESS;
}

}  // namespace

// NtApphelpCacheControl(class, data of 0x178 bytes)
NTSYS(NtApphelpCacheControl) {
    const u64 data = c.arg(1);
    if (!data) return kInvalidParameter;
    switch (c.arg32(0)) {
        case 0: return look_up(data);
        case 8: return *gp<u32>(data + 0x170) == 8 ? map_quirks(*gp<u64>(data + 0x168)) : kInvalidParameter;
    }
    return kNotFound;
}

}  // namespace pn
