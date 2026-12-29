#include <unordered_set>
#include "nt/nsi.hpp"
#include "fs.hpp"
#include "registry.hpp"

#include "roots.hpp"

#include <asm/hwcap.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>
#include <string_view>
#include <unordered_map>

#include "boot.hpp"
#include "hardware.hpp"
#include "hostinfo.hpp"
#include "log.hpp"
#include "oldcpu.hpp"
#include "../../shell/texts.hpp"
#include "win32k/session.hpp"

namespace pn {

// ---- hive files ------------------------------------------------------------------------------
//
// A regf file is a 4 KB base block followed by hive bins. Every structure lives in a cell,
// addressed by its offset from the end of the base block; a cell starts with its size as a
// negative int32 when allocated.

class Hive {
public:
    static std::unique_ptr<Hive> open(const std::string& path) {
        int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return nullptr;
        struct stat sb;
        if (fstat(fd, &sb) != 0 || sb.st_size < 0x2000) {
            close(fd);
            return nullptr;
        }
        void* p = mmap(nullptr, sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (p == MAP_FAILED) return nullptr;
        auto h = std::unique_ptr<Hive>(new Hive());
        h->base_ = static_cast<const u8*>(p);
        h->size_ = static_cast<u64>(sb.st_size);
        if (std::memcmp(h->base_, "regf", 4) != 0) {
            logf("[registry] %s is not a hive", path.c_str());
            return nullptr;
        }
        u32 seq1 = h->u32at(4), seq2 = h->u32at(8);
        if (seq1 != seq2) logf("[registry] %s was not cleanly saved; its logs are not applied", path.c_str());
        h->root_ = h->u32at(36);
        h->minor_ = h->u32at(24);
        return h;
    }
    ~Hive() {
        if (base_) munmap(const_cast<u8*>(base_), size_);
    }

    u32 root() const { return root_; }

    // The cell's data (after the size field) and its usable length, or nullptr when out of range.
    const u8* cell(u32 off, u32* len = nullptr) const {
        u64 at = 0x1000ull + off;
        if (off == 0xFFFFFFFF || at + 4 > size_) return nullptr;
        int32_t sz = static_cast<int32_t>(u32at(at));
        u32 n = static_cast<u32>(sz < 0 ? -sz : sz);
        if (n < 4 || at + n > size_) return nullptr;
        if (len) *len = n - 4;
        return base_ + at + 4;
    }

    bool big_data() const { return minor_ >= 4; }

private:
    Hive() = default;
    u32 u32at(u64 at) const {
        u32 v;
        std::memcpy(&v, base_ + at, 4);
        return v;
    }
    const u8* base_ = nullptr;
    u64 size_ = 0;
    u32 root_ = 0;
    u32 minor_ = 0;
};

namespace {

template <typename T>
T rd(const u8* p, u32 off) {
    T v;
    std::memcpy(&v, p + off, sizeof(T));
    return v;
}

// Names are Latin-1 when the "compressed name" flag is set, UTF-16 otherwise.
std::u16string cell_name(const u8* p, u32 len, bool compressed) {
    std::u16string s;
    if (compressed) {
        s.resize(len);
        for (u32 i = 0; i < len; ++i) s[i] = p[i];
    } else {
        s.resize(len / 2);
        std::memcpy(s.data(), p, s.size() * 2);
    }
    return s;
}

// Key node ("nk") fields.
namespace nk {
constexpr u32 Flags = 0x02, LastWrite = 0x04, SubKeyCount = 0x14, SubKeyList = 0x1C, ValueCount = 0x24,
              ValueList = 0x28, ClassName = 0x30, NameLength = 0x48, ClassLength = 0x4A, Name = 0x4C;
constexpr u16 CompName = 0x20, SymLink = 0x10;
}  // namespace nk

// Value ("vk") fields.
namespace vk {
constexpr u32 NameLength = 0x02, DataSize = 0x04, DataOffset = 0x08, Type = 0x0C, Flags = 0x10, Name = 0x14;
}

void collect_subkeys(const Hive& h, u32 list, std::vector<u32>& out, int depth = 0) {
    u32 len;
    const u8* p = h.cell(list, &len);
    if (!p || len < 4 || depth > 4) return;
    u16 count = rd<u16>(p, 2);
    if ((p[0] == 'l' && (p[1] == 'f' || p[1] == 'h'))) {
        for (u32 i = 0; i < count && 4 + 8 * i + 4 <= len; ++i) out.push_back(rd<u32>(p, 4 + 8 * i));
    } else if (p[0] == 'l' && p[1] == 'i') {
        for (u32 i = 0; i < count && 4 + 4 * i + 4 <= len; ++i) out.push_back(rd<u32>(p, 4 + 4 * i));
    } else if (p[0] == 'r' && p[1] == 'i') {
        for (u32 i = 0; i < count && 4 + 4 * i + 4 <= len; ++i) collect_subkeys(h, rd<u32>(p, 4 + 4 * i), out, depth + 1);
    }
}

bool read_value(const Hive& h, u32 off, RegValue& v) {
    u32 len;
    const u8* p = h.cell(off, &len);
    if (!p || len < vk::Name || p[0] != 'v' || p[1] != 'k') return false;
    u16 nlen = rd<u16>(p, vk::NameLength);
    if (vk::Name + nlen > len) return false;
    v.name = cell_name(p + vk::Name, nlen, rd<u16>(p, vk::Flags) & 1);
    v.type = rd<u32>(p, vk::Type);
    u32 size = rd<u32>(p, vk::DataSize);
    u32 doff = rd<u32>(p, vk::DataOffset);
    v.data.clear();
    if (size & 0x80000000u) {  // stored in the offset field itself
        size &= 0x7FFFFFFF;
        size = std::min<u32>(size, 4);
        v.data.assign(p + vk::DataOffset, p + vk::DataOffset + size);
        return true;
    }
    if (!size) return true;
    u32 dlen;
    const u8* d = h.cell(doff, &dlen);
    if (!d) return true;
    if (h.big_data() && size > 16344 && dlen >= 8 && d[0] == 'd' && d[1] == 'b') {
        // Big data: a list of segments of up to 16344 bytes each.
        u16 n = rd<u16>(d, 2);
        u32 slen;
        const u8* segs = h.cell(rd<u32>(d, 4), &slen);
        if (!segs) return true;
        for (u32 i = 0; i < n && 4 * i + 4 <= slen && v.data.size() < size; ++i) {
            u32 sl;
            const u8* s = h.cell(rd<u32>(segs, 4 * i), &sl);
            if (!s) break;
            u32 take = std::min<u32>({sl, 16344u, static_cast<u32>(size - v.data.size())});
            v.data.insert(v.data.end(), s, s + take);
        }
        return true;
    }
    v.data.assign(d, d + std::min(size, dlen));
    return true;
}

// The hives of an install image name the system drive X:, the letter it had while the
// image was built; Windows Setup turns that into C: when it first boots. Same here.
void fix_system_drive(RegValue& v) {
    auto fix = [](char16_t* s, size_t n) {
        for (size_t i = 0; i + 2 < n; ++i)
            if ((s[i] == u'X' || s[i] == u'x') && s[i + 1] == u':' && s[i + 2] == u'\\' &&
                (i == 0 || !((s[i - 1] | 0x20) >= u'a' && (s[i - 1] | 0x20) <= u'z')))
                s[i] = u'C';
    };
    fix(v.name.data(), v.name.size());
    if (v.type == reg::REG_SZ || v.type == reg::REG_EXPAND_SZ || v.type == reg::REG_MULTI_SZ)
        fix(reinterpret_cast<char16_t*>(v.data.data()), v.data.size() / 2);
}

std::shared_ptr<RegNode> g_root;
std::vector<std::unique_ptr<Hive>> g_hives;
int g_journal = -1;
bool g_replaying = false;

// Names in the order of their upcased form. Some keys have tens of thousands below them, which every process sorts and
// searches: no upcased copies are made for it.
int compare_names(std::u16string_view a, std::u16string_view b) {
    auto up = [](char16_t c) { return c >= u'a' && c <= u'z' ? c - 32 : c + 0; };
    const size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i)
        if (a[i] != b[i] && up(a[i]) != up(b[i])) return up(a[i]) - up(b[i]);
    return a.size() == b.size() ? 0 : a.size() < b.size() ? -1 : 1;
}

bool same_name(std::u16string_view a, std::u16string_view b) { return a.size() == b.size() && !compare_names(a, b); }

bool name_less(const std::shared_ptr<RegNode>& a, std::u16string_view name) { return compare_names(a->name, name) < 0; }

void insert_kid(RegNode& parent, std::shared_ptr<RegNode> kid) {
    kid->parent = &parent;
    auto it = std::lower_bound(parent.kids.begin(), parent.kids.end(), std::u16string_view(kid->name), name_less);
    parent.kids.insert(it, std::move(kid));
}

std::shared_ptr<RegNode> make_node(const std::u16string& name, bool is_volatile) {
    auto n = std::make_shared<RegNode>();
    n->name = name;
    n->loaded = true;
    n->is_volatile = is_volatile;
    n->last_write = system_time_100ns();
    return n;
}

std::shared_ptr<RegNode> mount_hive(RegNode& parent, const std::u16string& name, const std::string& file) {
    auto h = Hive::open(file);
    std::shared_ptr<RegNode> n;
    if (h) {
        n = std::make_shared<RegNode>();
        n->name = name;
        n->hive = h.get();
        n->nk = h->root();
        g_hives.push_back(std::move(h));
    } else {
        PN_INFO("[registry] %s not found; %s starts empty", file.c_str(), narrow(name).c_str());
        n = make_node(name, false);
    }
    insert_kid(parent, n);
    return n;
}

std::vector<std::u16string> split(const std::u16string& path) {
    std::vector<std::u16string> parts;
    std::u16string cur;
    for (char16_t ch : path) {
        if (ch == u'\\') {
            if (!cur.empty()) parts.push_back(cur);
            cur.clear();
        } else {
            cur += ch;
        }
    }
    if (!cur.empty()) parts.push_back(cur);
    return parts;
}

// ---- journal ---------------------------------------------------------------------------------
//
// Records: u32 op, u32 type, u32 path bytes, path, u32 name bytes, name, u32 data bytes, data.

enum JournalOp : u32 { kCreateKey = 1, kDeleteKey = 2, kSetValue = 3, kDeleteValue = 4, kRenameKey = 5,
                       kCompacted = 6,    // the first record of a journal that compact_journal wrote
                       kLater = 7 };      // its data are records, all of them of the key or below it

// All processes of the session have the registry in their own memory and learn of each other's
// changes from the journal: before anything is read, records others have added are applied.
// Changes under volatile keys are there too, marked, and count only in the session they are from.
constexpr u32 kVolatile = 0x100;

struct SharedRegistry {
    win32k::ShmLock lock;      // held while adding a record
    std::atomic<u64> end{0};   // of the journal
    u64 session_start = ~0ull; // records before it are from earlier sessions
};
SharedRegistry& shared() { return win32k::shared_state<SharedRegistry>(win32k::SLOT_REGISTRY); }
u64 g_seen = 0;  // how much of the journal has been applied here

bool persistent(const RegNode& n) {
    for (const RegNode* p = &n; p; p = p->parent)
        if (p->is_volatile) return false;
    return true;
}

// What an installer writes can be tens of megabytes that hardly any program looks at: Windows Installer's components, certificates.
// The records of such a key are in one of kLater, and are applied when somebody first looks into it (reg_load).
struct Later {
    std::u16string key;
    std::shared_ptr<RegNode> node;
};
std::vector<Later> g_later;

// Whether `path` is the key or below it.
bool within(std::u16string_view path, std::u16string_view key) {
    return path.size() >= key.size() && same_name(path.substr(0, key.size()), key) && (path.size() == key.size() || path[key.size()] == u'\\');
}

// The hives of programs are below it, each by the mark in its file.
constexpr std::u16string_view kAppHives = u"\\REGISTRY\\A";

bool is_app_hive(const RegNode& n) {
    return n.parent && n.parent->parent && !n.parent->parent->parent && upcase(n.parent->name) == u"A";
}

void replay();

void journal(u32 op, const RegNode& n, const std::u16string& name, u32 type, const u8* data, size_t size) {
    if (g_replaying || g_journal < 0) return;
    if (!persistent(n)) op |= kVolatile;
    std::u16string path = reg_path(n);
    std::vector<u8> rec;
    auto put32 = [&](u32 v) { rec.insert(rec.end(), reinterpret_cast<u8*>(&v), reinterpret_cast<u8*>(&v) + 4); };
    auto putstr = [&](const std::u16string& s) {
        put32(static_cast<u32>(s.size() * 2));
        rec.insert(rec.end(), reinterpret_cast<const u8*>(s.data()), reinterpret_cast<const u8*>(s.data()) + s.size() * 2);
    };
    put32(op);
    put32(type);
    putstr(path);
    putstr(name);
    put32(static_cast<u32>(size));
    if (size) rec.insert(rec.end(), data, data + size);
    SharedRegistry& sh = shared();
    sh.lock.lock();
    if (sh.end != g_seen) replay();
    if (write(g_journal, rec.data(), rec.size()) != static_cast<ssize_t>(rec.size())) {
        // The storage is full. Half a record would hide everything that comes after it.
        logf("[registry] a change is not kept: %s", strerror(errno));
        if (ftruncate(g_journal, static_cast<off_t>(sh.end.load())) != 0) logf("[registry] and the journal has half of it");
    }
    g_seen = static_cast<u64>(lseek(g_journal, 0, SEEK_END));
    sh.end = g_seen;
    sh.lock.unlock();
}

// Applies the records at `from` up to `to`, both places in the journal. Returns where the last whole one ends.
u64 apply_records(u64 from, u64 to, size_t& applied) {
    const u64 page = from & ~u64{0xFFFF};
    if (from >= to) return from;
    void* map = mmap(nullptr, to - page, PROT_READ, MAP_PRIVATE, g_journal, static_cast<off_t>(page));
    if (map == MAP_FAILED) {
        logf("[registry] cannot read the journal: %s", strerror(errno));
        return from;
    }
    const u8* buf = static_cast<const u8*>(map) + (from - page);
    const u64 end = to - from, start = shared().session_start;
    const bool before = g_replaying;
    g_replaying = true;
    u64 at = 0, done = 0;
    auto get32 = [&](u32& v) {
        if (at + 4 > end) return false;
        std::memcpy(&v, buf + at, 4);
        at += 4;
        return true;
    };
    auto getstr = [&](std::u16string& s) {
        u32 n;
        if (!get32(n) || at + n > end) return false;
        s.resize(n / 2);
        std::memcpy(s.data(), buf + at, n / 2 * 2);
        at += n;
        return true;
    };
    for (;;) {
        u32 op, type, size;
        std::u16string path, name;
        if (!get32(op) || !get32(type) || !getstr(path) || !getstr(name) || !get32(size) || at + size > end) break;
        const u8* data = buf + at;
        const u64 record = from + done;
        at += size;
        done = at;
        const bool is_volatile = op & kVolatile;
        if (is_volatile && record < start) continue;
        op &= ~kVolatile;
        if (!g_later.empty() && (op != kLater || within(path, kAppHives))) {
            // Also a new one waits, if what is before it does.
            auto of = std::find_if(g_later.begin(), g_later.end(), [&](const Later& l) { return within(path, l.key); });
            if (of != g_later.end() && !(path.size() == of->key.size() && (op == kDeleteKey || op == kRenameKey))) {
                auto& all = of->node->later;
                if (!all.empty() && all.back().second == record) all.back().second = from + at;
                else all.push_back({record, from + at});
                continue;
            }
        }
        std::shared_ptr<RegNode> n;
        bool created;
        switch (op) {
            case kCreateKey:
                reg_create(path, is_volatile ? reg::OPTION_VOLATILE : 0, name, n, created);
                // Only the program whose hive it is looks into it.
                if (created && n && is_app_hive(*n)) g_later.push_back({path, n});
                break;
            case kDeleteKey:
                if (nt_success(reg_open(path, true, n))) reg_delete(*n);
                break;
            case kSetValue:
                if (nt_success(reg_open(path, true, n))) reg_set_value(*n, name, type, data, size);
                break;
            case kDeleteValue:
                if (nt_success(reg_open(path, true, n))) reg_delete_value(*n, name);
                break;
            case kRenameKey:
                if (nt_success(reg_open(path, true, n))) reg_rename(*n, name);
                break;
            case kLater:
                if (nt_success(reg_open(path, true, n)) && same_name(reg_path(*n), path)) {
                    n->later.push_back({from + at - size, from + at});
                    g_later.push_back({path, n});
                } else {
                    apply_records(from + at - size, from + at, applied);
                }
                break;
        }
        ++applied;
    }
    g_replaying = before;
    munmap(map, to - page);
    return from + done;
}

// Applies the records from g_seen on.
void replay() {
    struct stat sb;
    if (fstat(g_journal, &sb) != 0) return;
    size_t applied = 0;
    g_seen = apply_records(g_seen, static_cast<u64>(sb.st_size), applied);
    if (applied > 1000) PN_INFO("[registry] replayed %zu journal records", applied);
}

// What waits for the key, now that somebody looks into it.
void apply_later(RegNode& n) {
    const auto all = std::move(n.later);
    n.later.clear();
    std::erase_if(g_later, [&](const Later& l) { return l.node.get() == &n; });
    size_t applied = 0;
    for (auto [from, to] : all) apply_records(from, to, applied);
    PN_INFO("[registry] %zu journal records of %s", applied, narrow(reg_path(n)).c_str());
}

// The size of the record at `at`, or 0 if there is none.
size_t record_size(const std::vector<u8>& in, size_t at) {
    auto num = [&](size_t i) { return u64{rd<u32>(in.data(), static_cast<u32>(i))}; };
    if (at + 20 > in.size()) return 0;
    const u64 op = num(at) & ~u64{kVolatile};
    if (op < kCreateKey || op > kLater) return 0;
    size_t p = at + 8;
    for (int i = 0; i < 2; ++i) {
        if (p + 4 > in.size()) return 0;
        const u64 n = num(p);
        if (n & 1 || n > 0x20000 || p + 4 + n > in.size()) return 0;
        // Every path begins with \REGISTRY.
        static constexpr char16_t kRoot[] = u"\\REGISTRY";
        if (!i && op != kCompacted) {
            char16_t is[9];
            if (n < sizeof is) return 0;
            std::memcpy(is, &in[p + 4], sizeof is);
            for (int k = 0; k < 9; ++k)
                if ((is[k] >= u'a' && is[k] <= u'z' ? is[k] - 32 : is[k]) != kRoot[k]) return 0;
        }
        p += 4 + n;
    }
    if (p + 4 > in.size() || p + 4 + num(p) > in.size()) return 0;
    return p + 4 + num(p) - at;
}

// Takes out what is not a record: before 0.1.5 half a one stayed there when the storage was full, and nothing after it
// was read again. For the first process of a session, before there are others.
void mend_journal(const std::string& path) {
    struct stat sb;
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    std::vector<u8> in, out;
    if (fstat(fd, &sb) == 0) in.resize(static_cast<size_t>(sb.st_size));
    size_t got = 0;
    for (ssize_t r; got < in.size() && (r = pread(fd, &in[got], in.size() - got, static_cast<off_t>(got))) > 0;) got += static_cast<size_t>(r);
    ::close(fd);
    if (got != in.size()) return;
    size_t at = 0, lost = 0;
    while (at < in.size()) {
        if (const size_t n = record_size(in, at)) {
            // Half a record takes the beginning of the next ones for its data. They are found inside it.
            size_t next = at + n;
            if (next < in.size() && !record_size(in, next)) {
                size_t inner = at + 20;
                while (inner < next && !record_size(in, inner)) ++inner;
                if (inner < next) {
                    lost += inner - at;
                    at = inner;
                    continue;
                }
            }
            out.insert(out.end(), in.begin() + static_cast<long>(at), in.begin() + static_cast<long>(next));
            at = next;
        } else {
            ++at, ++lost;
        }
    }
    if (!lost) return;
    const std::string temp = path + ".new";
    fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    size_t put = 0;
    for (ssize_t w; fd >= 0 && put < out.size() && (w = write(fd, &out[put], out.size() - put)) > 0;) put += static_cast<size_t>(w);
    const bool ok = fd >= 0 && put == out.size() && fsync(fd) == 0;
    if (fd >= 0) ::close(fd);
    if (ok && rename(temp.c_str(), path.c_str()) == 0) logf("[registry] the journal was damaged: %zu of %zu bytes are left out", lost, in.size());
    else unlink(temp.c_str());
}

// Leaves out what later records make pointless: values that are set again, what is below keys that are deleted
// later, and volatile keys of earlier sessions. Every process reads the journal when it starts. Only for the first
// process of a session, before there are others.
void compact_journal(const std::string& path, const std::u16string& user_sid) {
    // Older records have the user's classes by the way of the link (registry_init). They are the same keys.
    const std::u16string tree = upcase(u"\\REGISTRY\\USER\\" + user_sid), link = tree + u"\\SOFTWARE\\CLASSES";
    struct stat sb;
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    std::vector<u8> in;
    if (fstat(fd, &sb) == 0) in.resize(static_cast<size_t>(sb.st_size));
    size_t got = 0;
    for (ssize_t r; got < in.size() && (r = pread(fd, &in[got], in.size() - got, static_cast<off_t>(got))) > 0;) got += static_cast<size_t>(r);
    ::close(fd);
    if (got != in.size() || got < 24) return;
    auto num = [&](size_t at) { return rd<u32>(in.data(), static_cast<u32>(at)); };
    // Again when it has doubled, and then some.
    const bool with_later = num(0) == kCompacted && num(16) == 4;  // from 0.2.7 on
    if (with_later && got < 2ull * num(4) + (1u << 20)) return;
    if (!with_later && got < (1u << 20)) return;

    struct Record {
        size_t at, size;
        u32 op;
        std::u16string key, name;
        bool keep = true;
    };
    std::vector<Record> all;
    for (size_t at = 0; at + 20 <= in.size();) {
        Record r;
        r.at = at;
        r.op = num(at);
        size_t p = at + 8;
        bool whole = true;
        for (std::u16string* s : {&r.key, &r.name}) {
            const u32 n = p + 4 <= in.size() ? num(p) : ~0u;
            if (p + 4 + u64{n} > in.size()) {
                whole = false;
                break;
            }
            s->resize(n / 2);
            std::memcpy(s->data(), &in[p + 4], n / 2 * 2);
            p += 4 + n;
        }
        if (!whole || p + 4 > in.size() || p + 4 + u64{num(p)} > in.size()) break;
        at = p + 4 + (r.op == kLater ? 0 : num(p));  // those in it are next
        r.size = at - r.at;
        r.key = upcase(r.key);
        if (r.key.starts_with(link) && (r.key.size() == link.size() || r.key[link.size()] == u'\\')) r.key = tree + u"_CLASSES" + r.key.substr(link.size());
        if (r.op != kRenameKey && r.op != kCreateKey) r.name = upcase(r.name);
        r.keep = !(r.op & kVolatile) && r.op != kCompacted && r.op != kLater;
        all.push_back(std::move(r));
    }
    // From the end: what is set or deleted again later.
    std::set<std::u16string> values, gone;  // "KEY\0VALUE"; keys that are deleted later
    auto below_gone = [&](const std::u16string& key, bool itself) {
        for (size_t n = key.size(); n != std::u16string::npos && n; n = key.rfind(u'\\', n - 1)) {
            if ((n < key.size() || itself) && gone.count(key.substr(0, n))) return true;
        }
        return false;
    };
    for (size_t i = all.size(); i-- > 0;) {
        Record& r = all[i];
        if (!r.keep) continue;
        if (r.op == kSetValue || r.op == kDeleteValue) {
            std::u16string v = r.key + u'\0' + r.name;
            r.keep = !below_gone(r.key, true) && values.insert(v).second;
        } else if (r.op == kCreateKey) {
            r.keep = !below_gone(r.key, true);
        } else if (r.op == kDeleteKey) {
            // Also below others that go: a key with keys in it, maybe from the hive, cannot be deleted.
            r.keep = !gone.count(r.key);
            const std::u16string from = r.key + u'\0', to = r.key + u'\1';
            values.erase(values.lower_bound(from), values.lower_bound(to));
            gone.insert(r.key);
        } else {
            values.clear();
            gone.clear();
        }
    }
    // From the start: keys that are there already.
    std::set<std::u16string> made;
    for (Record& r : all) {
        if (!r.keep) continue;
        if (r.op == kCreateKey) r.keep = made.insert(r.key).second;
        else if (r.op == kDeleteKey) made.erase(r.key);
        else if (r.op == kRenameKey) made.clear();
    }
    // Which keys have much of it. Of one with others in it, those, unless it is the many small ones that make it large.
    constexpr size_t kMuch = 128 << 10;
    std::map<std::u16string, size_t> much;
    std::set<std::u16string> renamed;  // of what is below the latter, some records have another path
    for (const Record& r : all) {
        if (!r.keep) continue;
        if (r.op == kRenameKey) renamed.insert(r.key), renamed.insert(r.key.substr(0, r.key.rfind(u'\\') + 1) + upcase(r.name));
        for (size_t n = r.key.size(); n != std::u16string::npos && n; n = r.key.rfind(u'\\', n - 1)) much[r.key.substr(0, n)] += r.size;
    }
    std::erase_if(much, [&](const auto& k) { return k.second < kMuch; });
    std::vector<std::u16string> later;
    auto look = [&](auto& self, const std::u16string& key, size_t size) -> void {
        if (renamed.count(key)) return;
        size_t inner = 0;
        std::vector<std::pair<std::u16string, size_t>> below;
        for (auto it = much.lower_bound(key + u'\\'); it != much.end() && it->first.starts_with(key + u'\\'); ++it)
            if (it->first.find(u'\\', key.size() + 1) == std::u16string::npos) below.push_back(*it), inner += it->second;
        // \REGISTRY\MACHINE\SOFTWARE\VENDOR\PROGRAM at least: everybody looks into what is above that.
        if (std::count(key.begin(), key.end(), u'\\') >= 5 && size - inner >= kMuch && size - inner >= inner) {
            later.push_back(key);
            return;
        }
        for (auto& [k, n] : below) self(self, k, n);
    };
    if (auto top = much.find(u"\\REGISTRY"); top != much.end()) look(look, top->first, top->second);

    std::vector<u8> out(24);
    auto add = [&](const Record& r) { out.insert(out.end(), in.begin() + static_cast<long>(r.at), in.begin() + static_cast<long>(r.at + r.size)); };
    std::vector<std::vector<const Record*>> waiting(later.size());
    std::vector<const Record*> after(later.size());  // where the key itself was deleted last, to be made again
    for (const Record& r : all)
        for (size_t i = 0; r.keep && r.op == kDeleteKey && i < later.size(); ++i)
            if (within(later[i], r.key)) after[i] = &r;
    for (const Record& r : all) {
        if (!r.keep) continue;
        size_t i = 0;
        while (i < later.size() && !(r.key.starts_with(later[i]) && (r.key.size() == later[i].size() ? r.op != kCreateKey : r.key[later[i].size()] == u'\\'))) ++i;
        if (i < later.size() && &r > after[i]) waiting[i].push_back(&r);
        else add(r);
    }
    for (size_t i = 0; i < later.size(); ++i) {
        size_t size = 0;
        for (const Record* r : waiting[i]) size += r->size;
        const u32 bytes = static_cast<u32>(later[i].size() * 2);
        auto put32 = [&](size_t v) {
            const u32 n = static_cast<u32>(v);
            out.insert(out.end(), reinterpret_cast<const u8*>(&n), reinterpret_cast<const u8*>(&n) + 4);
        };
        put32(kLater), put32(0), put32(bytes);
        out.insert(out.end(), reinterpret_cast<const u8*>(later[i].data()), reinterpret_cast<const u8*>(later[i].data()) + bytes);
        put32(0), put32(size);
        for (const Record* r : waiting[i]) add(*r);
        PN_INFO("[registry] journal: %zu bytes of %s wait until they are needed", size, narrow(later[i]).c_str());
    }
    const u32 head[6] = {kCompacted, static_cast<u32>(out.size()), 0, 0, 4, 1};
    std::memcpy(out.data(), head, sizeof head);
    const std::string temp = path + ".new";
    fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    size_t put = 0;
    for (ssize_t w; fd >= 0 && put < out.size() && (w = write(fd, &out[put], out.size() - put)) > 0;) put += static_cast<size_t>(w);
    const bool ok = put == out.size() && fsync(fd) == 0;
    if (fd >= 0) ::close(fd);
    if (ok && rename(temp.c_str(), path.c_str()) == 0) PN_INFO("[registry] journal: %zu bytes became %zu", in.size(), out.size());
    else unlink(temp.c_str());
}

void set_sz(RegNode& n, const std::u16string& name, const std::u16string& s, u32 type = reg::REG_SZ) {
    std::u16string z = s;
    z.push_back(0);
    reg_set_value(n, name, type, reinterpret_cast<const u8*>(z.data()), z.size() * 2);
}

void drop_value(RegNode& n, const std::u16string& name) {
    reg_load(n);
    std::erase_if(n.values, [&](auto& v) { return upcase(v.name) == upcase(name); });
}

void drop_key(RegNode& n, const std::u16string& name) {
    reg_load(n);
    std::erase_if(n.kids, [&](auto& k) { return upcase(k->name) == upcase(name); });
}

std::u16string sz_of(RegNode& n, const std::u16string& name) {
    const RegValue* v = reg_value(n, name);
    if (!v || (v->type != reg::REG_SZ && v->type != reg::REG_EXPAND_SZ)) return {};
    std::u16string s(v->data.size() / 2, 0);
    std::memcpy(s.data(), v->data.data(), s.size() * 2);
    return s.substr(0, s.find(u'\0'));
}

// Whether the program a command starts is in the image.
bool program_there(std::u16string command) {
    const std::pair<const char16_t*, const char16_t*> folders[] = {
        {u"%SYSTEMROOT%", u"C:\\Windows"}, {u"%WINDIR%", u"C:\\Windows"}, {u"%PROGRAMFILES%", u"C:\\Program Files"},
        {u"%PROGRAMFILES(X86)%", u"C:\\Program Files (x86)"}, {u"%PROGRAMW6432%", u"C:\\Program Files"}};
    for (auto& [name, folder] : folders)
        for (size_t at; (at = upcase(command).find(name)) != std::u16string::npos;)
            command.replace(at, std::u16string(name).size(), folder);
    std::u16string file;
    if (command.starts_with(u'"')) file = command.substr(1, command.find(u'"', 1) - 1);
    else if (size_t end = upcase(command).find(u".EXE"); end != std::u16string::npos) file = command.substr(0, end + 4);
    if (file.empty()) return false;
    if (file.find(u'\\') == std::u16string::npos) file = u"C:\\Windows\\System32\\" + file;
    ResolvedPath rp;
    return nt_success(resolve_nt_path(dos_to_nt(file), rp)) && rp.exists;
}

void set_dword(RegNode& n, const std::u16string& name, u32 v) {
    reg_set_value(n, name, reg::REG_DWORD, reinterpret_cast<const u8*>(&v), 4);
}

void set_qword(RegNode& n, const std::u16string& name, u64 v) {
    reg_set_value(n, name, 11, reinterpret_cast<const u8*>(&v), 8);
}

RegNode& ensure(RegNode& parent, const std::u16string& name, bool is_volatile) {
    if (RegNode* k = reg_child(parent, name)) return *k;
    auto n = make_node(name, is_volatile);
    RegNode& ref = *n;
    insert_kid(parent, n);
    return ref;
}

// Which processor this is (MIDR_EL1), from /proc/cpuinfo.
u64 processor_id(u32 cpu) {
    u64 id = 0;
    if (FILE* f = fopen("/proc/cpuinfo", "re")) {
        char line[256];
        u32 at = 0, v = 0;
        // A processor that is off is not in the list: the last one before it stands for it, as its like come together.
        while (fgets(line, sizeof line, f)) {
            if (sscanf(line, "processor : %u", &at) == 1 && at > cpu) break;
            if (sscanf(line, "CPU implementer : %x", &v) == 1) id = u64(v & 0xFF) << 24 | 0xF << 16;  // the architecture: see its features
            else if (sscanf(line, "CPU variant : %x", &v) == 1) id |= (v & 0xF) << 20;
            else if (sscanf(line, "CPU part : %x", &v) == 1) id |= (v & 0xFFF) << 4;
            else if (sscanf(line, "CPU revision : %u", &v) == 1) id |= v & 0xF;
        }
        fclose(f);
    }
    return id ? id : 0x410FD034;  // a Cortex-A53
}

// Linux before 4.11 does not let a program read the processor's identification registers: it would end with an illegal
// instruction. This is what they hold as far as it says otherwise; the rest are features such a processor hardly has.
u64 id_register(std::string_view reg, u32 cpu) {
    const unsigned long has = processor_features();
    auto put = [&](unsigned long feature, u64 bits) { return has & feature ? bits : 0; };
    if (reg == "S3_0_C0_C0_0") return processor_id(cpu);
    if (reg == "S3_0_C0_C0_5") return 0x80000000;  // MPIDR_EL1
    if (reg == "S3_0_C0_C4_0") return 0x11;        // ID_AA64PFR0_EL1: 64-bit programs, floating point and vectors
    if (reg == "S3_0_C0_C5_0") return 6;           // ID_AA64DFR0_EL1
    if (reg == "S3_0_C0_C6_0")                     // ID_AA64ISAR0_EL1
        return (has & HWCAP_PMULL ? 0x20 : put(HWCAP_AES, 0x10)) | put(HWCAP_SHA1, 0x100) | put(HWCAP_SHA2, 0x1000) | put(HWCAP_CRC32, 0x10000) |
               put(HWCAP_ATOMICS, 0x200000);
    if (reg == "S3_0_C0_C7_0") return 0xFF000000;  // ID_AA64MMFR0_EL1, as Linux shows it: no page sizes
    return 0;
}

void build_hardware(RegNode& machine) {
    const HostCpuInfo& cpu = host_cpu();
    const HostSystemInfo& sys = host_system();
    RegNode& hw = ensure(machine, u"HARDWARE", true);
    RegNode& desc = ensure(hw, u"DESCRIPTION", true);
    RegNode& system = ensure(desc, u"System", true);
    char system_ident[96];
    std::snprintf(system_ident, sizeof system_ident, "ARM64 Family 8 Model %03X Revision %u", cpu.part & 0xFFF, cpu.revision & 0xF);
    set_sz(system, u"Identifier", widen(system_ident));
    RegNode& bios = ensure(system, u"BIOS", true);
    set_sz(bios, u"SystemManufacturer", widen(sys.manufacturer));
    set_sz(bios, u"SystemProductName", widen(sys.model));
    if (!sys.version.empty()) set_sz(bios, u"SystemVersion", widen(sys.version));
    if (!sys.family.empty()) set_sz(bios, u"SystemFamily", widen(sys.family));
    if (!sys.sku.empty()) set_sz(bios, u"SystemSKU", widen(sys.sku));
    set_sz(bios, u"BIOSVendor", widen(sys.bios_vendor));
    set_sz(bios, u"BIOSVersion", widen(sys.bios_version));
    if (!sys.bios_date.empty()) set_sz(bios, u"BIOSReleaseDate", widen(sys.bios_date));
    set_sz(bios, u"BaseBoardManufacturer", widen(sys.board_manufacturer));
    set_sz(bios, u"BaseBoardProduct", widen(sys.board_product));
    if (!sys.board_version.empty()) set_sz(bios, u"BaseBoardVersion", widen(sys.board_version));

    RegNode& cp = ensure(system, u"CentralProcessor", true);
    const bool readable = processor_features() & HWCAP_CPUID;
    for (u32 i = 0; i < g_config.cpus; ++i) {
        RegNode& c = ensure(cp, widen(std::to_string(i)), true);
        set_sz(c, u"ProcessorNameString", widen(cpu.name));
        set_sz(c, u"Identifier", widen(cpu.identifier));
        set_sz(c, u"VendorIdentifier", widen(cpu.vendor));
        set_dword(c, u"~MHz", i < cpu.max_mhz.size() && cpu.max_mhz[i] ? cpu.max_mhz[i] : 2000);
        // The processor's identification registers, as "CP" and the register's encoding. Linux answers for them, from 4.11 on.
        // Before that, those of a program (S3_3) can be read, and for the others stands what Linux says that the processor has.
        // Volatile, or the compiler reads them ahead of the question whether they can be read.
        const unsigned long has = processor_features();
#define PN_ID(name, reg)                                                       \
    {                                                                          \
        u64 v = 0;                                                             \
        if (readable || reg[3] == '3') __asm__ volatile("mrs %0, " reg : "=r"(v)); \
        else v = id_register(reg, i);                                          \
        set_qword(c, name, v);                                                 \
    }
        PN_ID(u"CP 4000", "S3_0_C0_C0_0") PN_ID(u"CP 4005", "S3_0_C0_C0_5") PN_ID(u"CP 4006", "S3_0_C0_C0_6")
        PN_ID(u"CP 5801", "S3_3_C0_C0_1") PN_ID(u"CP 5807", "S3_3_C0_C0_7")
        PN_ID(u"CP 4020", "S3_0_C0_C4_0")
        PN_ID(u"CP 4021", "S3_0_C0_C4_1")
        PN_ID(u"CP 4022", "S3_0_C0_C4_2")
        PN_ID(u"CP 4023", "S3_0_C0_C4_3")
        PN_ID(u"CP 4024", "S3_0_C0_C4_4")
        PN_ID(u"CP 4025", "S3_0_C0_C4_5")
        PN_ID(u"CP 4026", "S3_0_C0_C4_6")
        PN_ID(u"CP 4027", "S3_0_C0_C4_7")
        PN_ID(u"CP 4028", "S3_0_C0_C5_0")
        PN_ID(u"CP 4029", "S3_0_C0_C5_1")
        PN_ID(u"CP 402A", "S3_0_C0_C5_2")
        PN_ID(u"CP 402B", "S3_0_C0_C5_3")
        PN_ID(u"CP 402C", "S3_0_C0_C5_4")
        PN_ID(u"CP 402D", "S3_0_C0_C5_5")
        PN_ID(u"CP 402E", "S3_0_C0_C5_6")
        PN_ID(u"CP 402F", "S3_0_C0_C5_7")
        PN_ID(u"CP 4030", "S3_0_C0_C6_0")
        PN_ID(u"CP 4031", "S3_0_C0_C6_1")
        PN_ID(u"CP 4032", "S3_0_C0_C6_2")
        PN_ID(u"CP 4033", "S3_0_C0_C6_3")
        PN_ID(u"CP 4034", "S3_0_C0_C6_4")
        PN_ID(u"CP 4035", "S3_0_C0_C6_5")
        PN_ID(u"CP 4036", "S3_0_C0_C6_6")
        PN_ID(u"CP 4037", "S3_0_C0_C6_7")
        PN_ID(u"CP 4038", "S3_0_C0_C7_0")
        PN_ID(u"CP 4039", "S3_0_C0_C7_1")
        PN_ID(u"CP 403A", "S3_0_C0_C7_2")
        PN_ID(u"CP 403B", "S3_0_C0_C7_3")
        PN_ID(u"CP 403C", "S3_0_C0_C7_4")
        PN_ID(u"CP 403D", "S3_0_C0_C7_5")
        PN_ID(u"CP 403E", "S3_0_C0_C7_6")
        PN_ID(u"CP 403F", "S3_0_C0_C7_7")
#undef PN_ID
    }
    ensure(system, u"FloatingPointProcessor", true);
    ensure(hw, u"DEVICEMAP", true);
    ensure(hw, u"RESOURCEMAP", true);
}

}  // namespace

std::recursive_mutex& registry_mutex() {
    static std::recursive_mutex m;
    return m;
}

RegistryLock::RegistryLock() : lk_(registry_mutex()) {
    if (g_journal < 0 || g_replaying || shared().end == g_seen) return;
    SharedRegistry& sh = shared();
    sh.lock.lock();
    replay();
    sh.lock.unlock();
}

// Which of Windows' services run. The rest of those that would start with the system need
// drivers and other services that do not exist here; a program can still start them by name.
// All use the system account: one Android user is behind every account anyway.
// The local session manager waits for a sign of life from the session's csrss, which is this kernel, so
// it never says that it has started, though it answers. It may not keep the others: it starts after them.
static void set_dword(RegNode& n, const char16_t* name, u32 value) {
    std::erase_if(n.values, [&](auto& v) { return upcase(v.name) == upcase(name); });
    auto* p = reinterpret_cast<const u8*>(&value);
    n.values.push_back({name, reg::REG_DWORD, std::vector<u8>(p, p + 4)});
}

// What the user chose: POCKETNT_SERVICES=NAME=start,NAME=start... with 2 at the start, 3 when a program wants it, 4 never.
static const std::unordered_map<std::u16string, u32>& chosen_services() {
    static const auto& all = *[] {
        auto* m = new std::unordered_map<std::u16string, u32>;
        const char* p = std::getenv("POCKETNT_SERVICES");
        while (p && *p) {
            const char* e = std::strchr(p, ',');
            std::string one = e ? std::string(p, e) : std::string(p);
            size_t at = one.find('=');
            if (at != std::string::npos && one.size() == at + 2 && one[at + 1] >= '2' && one[at + 1] <= '4')
                (*m)[upcase(std::u16string(one.begin(), one.begin() + static_cast<long>(at)))] = static_cast<u32>(one[at + 1] - '0');
            p = e ? e + 1 : nullptr;
        }
        return m;
    }();
    return all;
}

// Android ends processes of an app that has more than 32, the oldest first, which is the session's: so services
// share processes. These have a group of their own for the account or the protection it has, and here all have
// the same. Dnscache stays apart, as it waits for ZTHelper when it starts, and a process starts one service at a time; so does
// CoreMessagingRegistrar, which the desktop needs early. What their groups say about COM is what the new group says.
static const std::map<std::u16string, std::u16string>& regrouped() {
    static const std::map<std::u16string, std::u16string> groups = {
        {u"EVENTSYSTEM", u"LocalService"}, {u"EVENTLOG", u"LocalService"}, {u"DHCP", u"LocalService"},
        {u"LANMANWORKSTATION", u"LocalService"},
        {u"SSDPSRV", u"LocalService"}, {u"NETPROFM", u"LocalService"}, {u"WINHTTPAUTOPROXYSVC", u"LocalService"},
        {u"CRYPTSVC", u"LocalService"}, {u"ZTHELPER", u"LocalService"},
        {u"PROFSVC", u"netsvcs"}, {u"CAMSVC", u"netsvcs"},
        {u"STATEREPOSITORY", u"netsvcs"}, {u"APPXSVC", u"netsvcs"}, {u"CLIPSVC", u"netsvcs"}};
    return groups;
}

// The names of a group's services, which svchost.exe looks its own up in.
static void fix_groups(RegNode& n) {
    for (const auto& [service, group] : regrouped())
        for (auto& v : n.values) {
            if (upcase(v.name) != upcase(group) || v.type != reg::REG_MULTI_SZ) continue;
            std::u16string all(reinterpret_cast<const char16_t*>(v.data.data()), v.data.size() / 2);
            while (!all.empty() && all.back() == 0) all.pop_back();
            all = u'\0' + all + u'\0';
            if (upcase(all).find(u'\0' + service + u'\0') == std::u16string::npos) all += service + u'\0';
            all = all.substr(1) + u'\0';
            auto* p = reinterpret_cast<const u8*>(all.data());
            v.data.assign(p, p + all.size() * 2);
        }
}

static bool is_service_node(const RegNode& n) {
    return n.parent && n.parent->parent && upcase(n.parent->name) == u"SERVICES" &&
           upcase(n.parent->parent->name).compare(0, 10, u"CONTROLSET") == 0;
}

// The kernel does the work of these drivers itself; the service manager cannot see them run.
static void strip_builtin_dependencies(std::vector<u8>& data) {
    static const std::unordered_set<std::u16string> built_in = {
        u"NSI", u"AFD", u"TDX", u"TCPIP", u"NDIS", u"NETBT", u"NETBIOS", u"BFE",
        u"MUP", u"RDBSS", u"MRXSMB", u"MRXSMB20", u"BOWSER", u"NSIPROXY", u"NPFS",
        u"KSECDD", u"CNG", u"HTTP", u"SYSTEMEVENTSBROKER"};  // disabled below
    std::u16string all(reinterpret_cast<const char16_t*>(data.data()), data.size() / 2), kept;
    for (size_t i = 0; i < all.size() && all[i];) {
        size_t e = std::min(all.find(u'\0', i), all.size());
        std::u16string one = all.substr(i, e - i);
        if (!built_in.count(upcase(one))) kept += one + u'\0';
        i = e + 1;
    }
    kept += u'\0';
    auto* p = reinterpret_cast<const u8*>(kept.data());
    data.assign(p, p + kept.size() * 2);
}

static const std::unordered_set<std::u16string>& automatic_services() {
    static const std::unordered_set<std::u16string> automatic = {u"RPCSS", u"RPCEPTMAPPER", u"DCOMLAUNCH", u"POWER",
                                                                 u"DNSCACHE", u"NSI", u"LSM"};
    return automatic;
}

static const std::unordered_set<std::u16string>& disabled_services() {
    // services.exe starts the first ones by itself, whatever the registry says about when. They look
    // after packaged apps, devices and network adapters. The search index needs the first one.
    // Delivery Optimization and Windows Update Medic cannot run here and stall delayed-autostart services.
    static const std::unordered_set<std::u16string> disabled = {u"SYSTEMEVENTSBROKER", u"DEVICEINSTALL", u"NETSETUPSVC",
                                                                u"WSEARCH", u"DOSVC", u"WAASMEDICSVC"};
    return disabled;
}

static u32 clamped_service_start(const RegNode& n, u32 value) {
    if (!n.hive) return value;  // third-party service created at runtime
    std::u16string name = upcase(n.name);
    if (auto it = chosen_services().find(name); it != chosen_services().end() && !automatic_services().count(name))
        return it->second;
    if (disabled_services().count(name)) return 4;  // SERVICE_DISABLED
    // Programs' keys (CNG) are with this one. Windows starts it when somebody looks for its interface, which nobody tells the service
    // manager here, and no program starts it by name. It runs in lsass.exe, so it costs no process.
    if (name == u"KEYISO") return 2;  // SERVICE_AUTO_START
    if (value <= 2 && !automatic_services().count(name)) return 3;  // SERVICE_DEMAND_START
    return value;
}

static void fix_service(RegNode& n) {
    if (auto to = regrouped().find(upcase(n.name)); to != regrouped().end())
        for (auto& v : n.values) {
            if (upcase(v.name) != u"IMAGEPATH") continue;
            std::u16string path(reinterpret_cast<const char16_t*>(v.data.data()), v.data.size() / 2);
            size_t at = path.find(u"svchost.exe -k ");
            if (at == std::u16string::npos) continue;
            at += 15;
            path.replace(at, std::min(path.find_first_of(std::u16string_view(u" \0", 2), at), path.size()) - at, to->second);
            auto* p = reinterpret_cast<const u8*>(path.data());
            v.data.assign(p, p + path.size() * 2);
            set_dword(n, u"Type", 0x20);  // SERVICE_WIN32_SHARE_PROCESS
            break;                        // the values moved
        }
    if (upcase(n.name) == u"LSM") {
        set_dword(n, u"DelayedAutostart", 1);
        std::erase_if(n.values, [](auto& v) { return upcase(v.name) == u"GROUP"; });  // one in a group cannot be delayed
    }
    RegValue *start = nullptr, *account = nullptr;
    u32 type = 0;
    for (auto& v : n.values) {
        std::u16string name = upcase(v.name);
        if (name == u"START") start = &v;
        else if (name == u"OBJECTNAME") account = &v;
        else if (name == u"TYPE" && v.data.size() >= 4) std::memcpy(&type, v.data.data(), 4);
    }
    if (!start || start->data.size() < 4) return;
    for (auto& v : n.values) {
        if (upcase(v.name) != u"DEPENDONSERVICE") continue;
        strip_builtin_dependencies(v.data);
        // BITS ends without the resource policies that this one gives out. It always runs on Windows, and only on demand here.
        if (upcase(n.name) == u"BITS") {
            const std::u16string_view more(u"BrokerInfrastructure\0", 21);
            auto* p = reinterpret_cast<const u8*>(more.data());
            v.data.insert(v.data.begin(), p, p + more.size() * 2);
        }
    }
    // Without its triggers a service no longer starts because of a device, a network, a policy...
    std::erase_if(n.kids, [](auto& k) { return upcase(k->name) == u"TRIGGERINFO"; });
    u32 value;
    std::memcpy(&value, start->data.data(), 4);
    value = clamped_service_start(n, value);
    std::memcpy(start->data.data(), &value, 4);
    if (account && (type & 0x30)) {
        const std::u16string system = u"LocalSystem";
        auto* p = reinterpret_cast<const u8*>(system.c_str());
        account->data.assign(p, p + system.size() * 2 + 2);
    }
}

static void load_hive(RegNode& n);

void reg_load(RegNode& n) {
    if (!n.loaded) load_hive(n);
    if (!n.later.empty()) apply_later(n);
}

static void load_hive(RegNode& n) {
    n.loaded = true;
    if (!n.hive) return;
    const Hive& h = *n.hive;
    u32 len;
    const u8* p = h.cell(n.nk, &len);
    if (!p || len < nk::Name || p[0] != 'n' || p[1] != 'k') return;
    u16 flags = rd<u16>(p, nk::Flags);
    n.last_write = rd<u64>(p, nk::LastWrite);
    // Class name.
    u16 clen = rd<u16>(p, nk::ClassLength);
    if (clen) {
        u32 cl;
        if (const u8* cp = h.cell(rd<u32>(p, nk::ClassName), &cl)) n.cls = cell_name(cp, std::min<u32>(clen, cl), false);
    }
    // Subkeys: stubs that load themselves when touched.
    if (rd<u32>(p, nk::SubKeyCount)) {
        std::vector<u32> subs;
        collect_subkeys(h, rd<u32>(p, nk::SubKeyList), subs);
        n.kids.reserve(subs.size());
        for (u32 s : subs) {
            u32 sl;
            const u8* sp = h.cell(s, &sl);
            if (!sp || sl < nk::Name || sp[0] != 'n' || sp[1] != 'k') continue;
            u16 nl = rd<u16>(sp, nk::NameLength);
            if (nk::Name + nl > sl) continue;
            auto kid = std::make_shared<RegNode>();
            kid->name = cell_name(sp + nk::Name, nl, rd<u16>(sp, nk::Flags) & nk::CompName);
            kid->hive = n.hive;
            kid->nk = s;
            kid->parent = &n;
            n.kids.push_back(std::move(kid));
        }
        // Windows keeps them sorted, too, but by its own table of capital letters.
        auto less = [](const auto& a, const auto& b) { return compare_names(a->name, b->name) < 0; };
        if (!std::is_sorted(n.kids.begin(), n.kids.end(), less)) std::sort(n.kids.begin(), n.kids.end(), less);
    }
    // Values.
    u32 vcount = rd<u32>(p, nk::ValueCount);
    if (vcount) {
        u32 ll;
        const u8* list = h.cell(rd<u32>(p, nk::ValueList), &ll);
        for (u32 i = 0; list && i < vcount && 4 * i + 4 <= ll; ++i) {
            RegValue v;
            if (!read_value(h, rd<u32>(list, 4 * i), v)) continue;
            fix_system_drive(v);
            n.values.push_back(std::move(v));
        }
    }
    if (is_service_node(n))
        fix_service(n);
    if (n.parent && upcase(n.name) == u"CONTROL" && upcase(n.parent->name).compare(0, 10, u"CONTROLSET") == 0) {
        set_dword(n, u"AutostartDelay", 1);  // seconds, for services with DelayedAutostart
        // With this much memory each service would get a process of its own. No phone has 64 GB.
        set_dword(n, u"SvcHostSplitThresholdInKB", 64u << 20);
    }
    if (n.parent && upcase(n.name) == u"SVCHOST" && upcase(n.parent->name) == u"CURRENTVERSION") fix_groups(n);
    if (flags & nk::SymLink) {
        for (auto& v : n.values) {
            if (upcase(v.name) == u"SYMBOLICLINKVALUE" && v.type == reg::REG_LINK) {
                n.link.assign(reinterpret_cast<const char16_t*>(v.data.data()), v.data.size() / 2);
                while (!n.link.empty() && n.link.back() == 0) n.link.pop_back();
            }
        }
    }
}

std::u16string reg_path(const RegNode& n) {
    std::vector<const RegNode*> chain;
    for (const RegNode* p = &n; p; p = p->parent) chain.push_back(p);
    std::u16string s;
    for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
        s += u'\\';
        s += (*it)->name;
    }
    return s;
}

RegNode* reg_child(RegNode& n, const std::u16string& name) {
    reg_load(n);
    if (name.find(u'\\') != std::u16string::npos) {  // a relative path, for internal callers
        RegNode* cur = &n;
        for (auto& part : split(name)) {
            cur = reg_child(*cur, part);
            if (!cur) return nullptr;
        }
        return cur;
    }
    auto it = std::lower_bound(n.kids.begin(), n.kids.end(), std::u16string_view(name), name_less);
    if (it != n.kids.end() && same_name((*it)->name, name)) return it->get();
    return nullptr;
}

static std::shared_ptr<RegNode> shared_of(RegNode* n) {
    if (!n->parent) return g_root;
    auto& kids = n->parent->kids;
    for (auto it = std::lower_bound(kids.begin(), kids.end(), std::u16string_view(n->name), name_less);
         it != kids.end() && same_name((*it)->name, n->name); ++it)
        if (it->get() == n) return *it;
    return nullptr;
}

// Whether parts[at..], a path below SOFTWARE\WOW6432Node, is one that 32-bit programs share with the others: the list is
// Microsoft's, "Registry Keys Affected by WOW64".
static bool shared_with_wow(const std::vector<std::u16string>& parts, size_t at, size_t count) {
    static const std::vector<std::vector<std::u16string>> keys = [] {
        std::vector<std::vector<std::u16string>> k;
        for (const char16_t* p : {u"COM3", u"Cryptography\\Calais\\Current", u"Cryptography\\Calais\\Readers", u"Cryptography\\Services",
                                  u"CTF\\SystemShared", u"CTF\\TIP", u"DFS", u"Driver Signing", u"EnterpriseCertificates", u"EventSystem",
                                  u"MSMQ", u"Non-Driver Signing", u"Notepad\\DefaultFonts", u"OLE", u"RAS", u"RPC",
                                  u"Shared Tools\\MSInfo", u"SystemCertificates", u"TermServLicensing", u"Transaction Server",
                                  u"Windows\\CurrentVersion\\Control Panel\\Cursors\\Schemes",
                                  u"Windows\\CurrentVersion\\Explorer\\AutoplayHandlers", u"Windows\\CurrentVersion\\Explorer\\DriveIcons",
                                  u"Windows\\CurrentVersion\\Explorer\\KindMap", u"Windows\\CurrentVersion\\Group Policy",
                                  u"Windows\\CurrentVersion\\Policies", u"Windows\\CurrentVersion\\PreviewHandlers",
                                  u"Windows\\CurrentVersion\\Setup", u"Windows\\CurrentVersion\\Telephony\\Locations",
                                  u"Windows NT\\CurrentVersion\\Console", u"Windows NT\\CurrentVersion\\FontDpi",
                                  u"Windows NT\\CurrentVersion\\FontLink", u"Windows NT\\CurrentVersion\\FontMapper",
                                  u"Windows NT\\CurrentVersion\\Fonts", u"Windows NT\\CurrentVersion\\FontSubstitutes",
                                  u"Windows NT\\CurrentVersion\\Gre_Initialize", u"Windows NT\\CurrentVersion\\ICM",
                                  u"Windows NT\\CurrentVersion\\Image File Execution Options", u"Windows NT\\CurrentVersion\\LanguagePack",
                                  u"Windows NT\\CurrentVersion\\NetworkCards", u"Windows NT\\CurrentVersion\\Perflib",
                                  u"Windows NT\\CurrentVersion\\Ports", u"Windows NT\\CurrentVersion\\Print",
                                  u"Windows NT\\CurrentVersion\\ProfileList", u"Windows NT\\CurrentVersion\\Time Zones"})
            k.push_back(split(upcase(u"Microsoft\\" + std::u16string(p))));
        k.push_back({u"POLICIES"});
        k.push_back({u"REGISTEREDAPPLICATIONS"});
        return k;
    }();
    for (auto& k : keys) {
        if (k.size() > count - at) continue;
        size_t i = 0;
        while (i < k.size() && upcase(parts[at + i]) == k[i]) ++i;
        if (i == k.size()) return true;
    }
    return false;
}

// Walks parts[0..count) from the root. Links are followed except, when open_link, at the end.
static NTSTATUS walk(const std::vector<std::u16string>& parts, size_t count, bool open_link, RegNode*& out,
                     int depth = 0) {
    if (depth > 16) return 0xC0000034;
    if (parts.empty() || upcase(parts[0]) != u"REGISTRY") return 0xC0000033;  // OBJECT_NAME_INVALID
    RegNode* cur = g_root.get();
    for (size_t i = 1; i < count; ++i) {
        RegNode* next = reg_child(*cur, parts[i]);
        if (!next) return 0xC0000034;
        reg_load(*next);
        bool last = i + 1 == count;
        if (!next->link.empty() && !(last && open_link)) {
            auto target = split(next->link);
            NTSTATUS s = walk(target, target.size(), false, next, depth + 1);
            if (!nt_success(s)) return s;
        }
        if (i == 3 && upcase(parts[3]) == u"WOW6432NODE" && upcase(parts[2]) == u"SOFTWARE" && upcase(parts[1]) == u"MACHINE" &&
            shared_with_wow(parts, 4, parts.size()))
            continue;  // stays at SOFTWARE
        cur = next;
    }
    out = cur;
    return st::SUCCESS;
}

// Fills the store of third-party roots with the host's, when somebody first looks there.
static void load_roots(const std::u16string& path) {
    static bool done = false;
    if (done || g_replaying || path.size() < 60) return;
    std::u16string up = upcase(path);
    if (size_t wow = up.find(u"\\SOFTWARE\\WOW6432NODE\\"); wow != std::u16string::npos) up.erase(wow + 9, 12);  // shared
    size_t at = up.find(u"\\SOFTWARE\\MICROSOFT\\SYSTEMCERTIFICATES\\AUTHROOT");
    if (at == std::u16string::npos || up.find(u"\\MACHINE") != at - 8) return;
    done = true;
    auto parts = split(u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\SystemCertificates\\AuthRoot");
    RegNode* store;
    if (!nt_success(walk(parts, parts.size(), false, store))) return;
    RegNode& list = ensure(*store, u"Certificates", true);
    auto roots = host_roots();
    for (Root& r : roots) {
        RegNode& n = ensure(list, widen(r.name.c_str()), true);
        if (!reg_value(n, u"Blob")) n.values.push_back({u"Blob", reg::REG_BINARY, std::move(r.blob)});
    }
    PN_INFO("[registry] %zu trusted roots of the host", roots.size());
}

NTSTATUS reg_open(const std::u16string& path, bool open_link, std::shared_ptr<RegNode>& out) {
    RegistryLock lk;
    load_roots(path);
    auto parts = split(path);
    RegNode* n;
    NTSTATUS s = walk(parts, parts.size(), open_link, n);
    if (!nt_success(s)) return s;
    out = shared_of(n);
    return out ? st::SUCCESS : 0xC0000034;
}

NTSTATUS reg_create(const std::u16string& path, u32 options, const std::u16string& cls,
                    std::shared_ptr<RegNode>& out, bool& created) {
    RegistryLock lk;
    created = false;
    auto parts = split(path);
    if (parts.size() < 2) return 0xC0000033;
    RegNode* n;
    NTSTATUS s = walk(parts, parts.size(), options & reg::OPTION_OPEN_LINK, n);
    if (nt_success(s)) {
        out = shared_of(n);
        return st::SUCCESS;
    }
    RegNode* parent;
    s = walk(parts, parts.size() - 1, false, parent);
    if (!nt_success(s)) return s;
    if (parent->deleted) return reg::KEY_DELETED;
    bool vol = (options & reg::OPTION_VOLATILE) || parent->is_volatile;
    auto node = make_node(parts.back(), vol);
    node->cls = cls;
    if (options & reg::OPTION_CREATE_LINK) node->link = u"\\";  // target comes with SymbolicLinkValue
    insert_kid(*parent, node);
    parent->last_write = node->last_write;
    journal(kCreateKey, *node, cls, 0, nullptr, 0);
    out = node;
    created = true;
    return st::SUCCESS;
}

NTSTATUS reg_delete(RegNode& n) {
    RegistryLock lk;
    reg_load(n);
    if (n.deleted) return reg::KEY_DELETED;
    if (!n.parent) return st::ACCESS_DENIED;
    for (auto& k : n.kids)
        if (!k->deleted) return st::CANNOT_DELETE;
    journal(kDeleteKey, n, u"", 0, nullptr, 0);
    n.deleted = true;
    auto& sib = n.parent->kids;
    for (auto it = sib.begin(); it != sib.end(); ++it) {
        if (it->get() == &n) {
            sib.erase(it);  // open handles keep the node itself alive
            break;
        }
    }
    return st::SUCCESS;
}

NTSTATUS reg_rename(RegNode& n, const std::u16string& name) {
    RegistryLock lk;
    if (n.deleted) return reg::KEY_DELETED;
    if (!n.parent) return st::ACCESS_DENIED;
    if (reg_child(*n.parent, name)) return 0xC0000035;  // OBJECT_NAME_COLLISION
    // What waits below it has the old path.
    const std::u16string path = reg_path(n);
    for (bool found = true; found;) {
        found = false;
        for (const Later& l : g_later) {
            if (!within(l.key, path)) continue;
            const std::shared_ptr<RegNode> node = l.node;
            reg_load(*node);
            found = true;
            break;
        }
    }
    journal(kRenameKey, n, name, 0, nullptr, 0);
    auto self = shared_of(&n);
    auto& sib = n.parent->kids;
    sib.erase(std::find(sib.begin(), sib.end(), self));
    n.name = name;
    insert_kid(*n.parent, self);
    return st::SUCCESS;
}

const RegValue* reg_value(RegNode& n, const std::u16string& name) {
    reg_load(n);
    for (auto& v : n.values)
        if (same_name(v.name, name)) return &v;
    return nullptr;
}

NTSTATUS reg_set_value(RegNode& n, const std::u16string& name, u32 type, const u8* data, size_t size) {
    RegistryLock lk;
    reg_load(n);
    if (n.deleted) return reg::KEY_DELETED;
    RegValue* v = const_cast<RegValue*>(reg_value(n, name));
    if (!v) {
        n.values.push_back({name, 0, {}});
        v = &n.values.back();
    }
    v->type = type;
    v->data.assign(data, data + size);
    if (is_service_node(n) && type == reg::REG_MULTI_SZ && upcase(name) == u"DEPENDONSERVICE")
        strip_builtin_dependencies(v->data);
    if (is_service_node(n) && type == reg::REG_DWORD && upcase(name) == u"START" && v->data.size() == 4) {
        u32 value;
        std::memcpy(&value, v->data.data(), 4);
        value = clamped_service_start(n, value);
        std::memcpy(v->data.data(), &value, 4);
    }
    n.last_write = system_time_100ns();
    if (!n.link.empty() && upcase(name) == u"SYMBOLICLINKVALUE" && type == reg::REG_LINK) {
        n.link.assign(reinterpret_cast<const char16_t*>(data), size / 2);
        while (!n.link.empty() && n.link.back() == 0) n.link.pop_back();
    }
    journal(kSetValue, n, name, type, v->data.data(), v->data.size());
    return st::SUCCESS;
}

NTSTATUS reg_delete_value(RegNode& n, const std::u16string& name) {
    RegistryLock lk;
    reg_load(n);
    if (n.deleted) return reg::KEY_DELETED;
    for (auto it = n.values.begin(); it != n.values.end(); ++it) {
        if (same_name(it->name, name)) {
            journal(kDeleteValue, n, name, 0, nullptr, 0);
            n.values.erase(it);
            n.last_write = system_time_100ns();
            return st::SUCCESS;
        }
    }
    return 0xC0000034;
}

namespace {

std::u16string g_user_sid;
constexpr const char16_t* kUserFolder = u"C:\\Users\\user";

// Copies what is missing in a folder from another one. Nothing there is replaced.
void copy_missing(const std::filesystem::path& from, const std::filesystem::path& to, bool top) {
    namespace fs = std::filesystem;
    std::error_code ec;
    std::map<std::u16string, fs::path> have;
    for (fs::directory_iterator i(to, ec), end; !ec && i != end; i.increment(ec)) have[upcase(widen(i->path().filename().string()))] = i->path();
    ec.clear();
    for (fs::directory_iterator i(from, ec), end; !ec && i != end; i.increment(ec)) {
        const std::string name = i->path().filename().string();
        const std::u16string up = upcase(widen(name));
        if (top && up.starts_with(u"NTUSER")) continue;
        std::error_code e;
        const fs::file_status kind = i->symlink_status(e);
        const auto old = have.find(up);
        const fs::path target = old == have.end() ? to / name : old->second;
        if (fs::is_directory(kind)) {
            if (old == have.end()) fs::create_directory(target, e);
            if (fs::is_directory(target, e)) copy_missing(i->path(), target, false);
        } else if (fs::is_regular_file(kind) && old == have.end()) {
            if (!fs::copy_file(i->path(), target, e) || e) fs::remove(target, e);
            else fs::last_write_time(target, fs::last_write_time(i->path(), e), e);
        }
    }
}

// Versions up to 0.1.6 could not tell the profile service that the person's registry is loaded. It then made a temporary
// profile each time a program loaded the profile, and left it registered as the person's. Programs have kept their settings
// there since, and Windows the keys it encrypts passwords with: they go to the person's folder, and that is registered again.
void leave_temporary_profile(const std::string& root) {
    RegNode* n = nullptr;
    const auto parts = split(u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + g_user_sid);
    if (!nt_success(walk(parts, parts.size(), false, n))) return;
    const RegValue* v = reg_value(*n, u"ProfileImagePath");
    std::u16string path;
    for (size_t i = 0; v && i + 1 < v->data.size() && (v->data[i] | v->data[i + 1]); i += 2)
        path += static_cast<char16_t>(v->data[i] | v->data[i + 1] << 8);
    if (upcase(path) == upcase(kUserFolder)) return;
    PN_INFO("[registry] the profile was %s", narrow(path).c_str());

    namespace fs = std::filesystem;
    std::error_code ec;
    std::vector<std::pair<fs::file_time_type, fs::path>> temporary;  // the newest first, and before them the one in use
    for (fs::directory_iterator i(root + "/Users", ec), end; !ec && i != end; i.increment(ec)) {
        const std::u16string name = upcase(widen(i->path().filename().string()));
        std::error_code e;
        if ((name != u"TEMP" && !name.starts_with(u"TEMP.")) || !fs::exists(i->path() / "NTUSER.DAT", e)) continue;
        const bool in_use = upcase(path).ends_with(u"\\" + name);
        temporary.emplace_back(in_use ? fs::file_time_type::max() : i->last_write_time(e), i->path());
    }
    std::sort(temporary.begin(), temporary.end(), [](auto& a, auto& b) { return a.first > b.first; });
    for (auto& t : temporary) copy_missing(t.second, root + "/Users/user", true);

    const std::u16string folder = std::u16string(kUserFolder) + u'\0';
    reg_set_value(*n, u"ProfileImagePath", reg::REG_EXPAND_SZ, reinterpret_cast<const u8*>(folder.data()), folder.size() * 2);
    const u32 state = 0;
    reg_set_value(*n, u"State", reg::REG_DWORD, reinterpret_cast<const u8*>(&state), sizeof state);
}

}  // namespace

// ---- hives of programs -------------------------------------------------------------------------
//
// A program can keep a registry of its own in a file (RegLoadAppKey). Its keys are in our journal like all others, below
// \REGISTRY\A, and the file has a mark that says which they are; so they stay with it when it is renamed. What a hive from
// elsewhere has in it is copied there when it is first loaded.

constexpr char kMark[] = "PocketNT";    // and 16 bytes, in a part of the base block that Windows leaves empty
constexpr off_t kMarkAt = 0xE00;

// A hive with nothing but its root.
static std::vector<u8> empty_hive() {
    std::vector<u8> f(0x2000);
    auto put = [&](size_t at, auto v) { std::memcpy(&f[at], &v, sizeof v); };
    const u64 now = system_time_100ns();
    std::memcpy(&f[0], "regf", 4);
    put(4, 1u), put(8, 1u), put(12, now);
    put(20, 1u), put(24, 5u), put(32, 1u);          // version 1.5, loaded directly
    put(36, 0x20u), put(40, 0x1000u), put(44, 1u);  // the root, the size of the bins
    u32 sum = 0;
    for (u32 i = 0; i < 508; i += 4) sum ^= rd<u32>(f.data(), i);
    put(508, sum);
    std::memcpy(&f[0x1000], "hbin", 4);
    put(0x1008, 0x1000u), put(0x1014, now);
    constexpr u32 kRoot = 0x58;
    put(0x1020, -static_cast<int32_t>(kRoot));
    std::memcpy(&f[0x1024], "nk", 2);
    put(0x1026, u16{0x2C});  // a root that cannot be deleted, with a name in Latin-1
    put(0x1028, now);
    for (u32 at : {0x20u, 0x24u, 0x2Cu, 0x30u, 0x34u}) put(0x1020 + at, 0xFFFFFFFFu);  // no lists, security and class
    put(0x1024 + nk::NameLength, u16{1});
    f[0x1024 + nk::Name] = 'R';
    put(0x1020 + kRoot, static_cast<int32_t>(0x1000 - 0x20 - kRoot));
    return f;
}

static void copy_keys(RegNode& from, const std::u16string& to) {
    reg_load(from);
    std::shared_ptr<RegNode> n;
    bool created;
    if (!nt_success(reg_create(to, 0, from.cls, n, created))) return;
    for (auto& v : from.values) reg_set_value(*n, v.name, v.type, v.data.data(), v.data.size());
    for (auto& k : from.kids) copy_keys(*k, to + u"\\" + k->name);
}

NTSTATUS reg_app_hive(const std::string& file, std::shared_ptr<RegNode>& out) {
    RegistryLock lk;
    int fd = ::open(file.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return errno == ENOENT || errno == ENOTDIR ? 0xC000003A : st::ACCESS_DENIED;  // OBJECT_PATH_NOT_FOUND
    struct Closer {
        int fd;
        ~Closer() { ::close(fd); }
    } closer{fd};
    flock(fd, LOCK_EX);  // another process may be about to mark it
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) return st::ACCESS_DENIED;
    u8 mark[24] = {};
    bool marked = pread(fd, mark, sizeof mark, kMarkAt) == sizeof mark && std::memcmp(mark, kMark, 8) == 0;
    const bool fresh = !marked;
    if (fresh) {
        if (sb.st_size == 0) {
            const std::vector<u8> f = empty_hive();
            if (pwrite(fd, f.data(), f.size(), 0) != static_cast<ssize_t>(f.size())) {
                if (ftruncate(fd, 0) != 0) logf("[registry] half a hive stays in %s", file.c_str());
                return 0xC000007F;  // DISK_FULL
            }
        }
        std::memcpy(mark, kMark, 8);
        if (getrandom(mark + 8, 16, 0) != 16) return st::ACCESS_DENIED;
    }
    char name[33];
    for (int i = 0; i < 16; ++i) std::snprintf(name + 2 * i, 3, "%02x", mark[8 + i]);
    const std::u16string path = std::u16string(kAppHives) + u"\\" + widen(name);
    if (fresh) {
        if (auto h = Hive::open(file)) {
            RegNode top;
            top.hive = h.get();
            top.nk = h->root();
            copy_keys(top, path);
        } else {
            return 0xC000014C;  // REGISTRY_CORRUPT
        }
        if (pwrite(fd, mark, sizeof mark, kMarkAt) != sizeof mark) return 0xC000007F;
    }
    bool created;
    NTSTATUS s = reg_create(path, 0, u"", out, created);
    if (!nt_success(s)) return s;
    reg_load(*out);
    std::erase_if(g_later, [&](const Later& l) { return l.node == out; });  // from now on changes count at once
    PN_INFO("[registry] a program's hive %s: %s%s", file.c_str(), name, fresh ? ", new" : "");
    return st::SUCCESS;
}

bool reg_is_users(const RegNode& n) {
    if (!n.parent || !n.parent->parent || n.parent->parent->parent || upcase(n.parent->name) != u"USER") return false;
    const std::u16string name = upcase(n.name), own = upcase(g_user_sid);
    return name == own || name == own + u"_CLASSES";
}

void registry_init(const std::string& root, const std::u16string& user_sid) {
    g_user_sid = user_sid;
    std::lock_guard lk(registry_mutex());
    g_root = make_node(u"REGISTRY", false);
    RegNode& machine = ensure(*g_root, u"MACHINE", false);
    RegNode& user = ensure(*g_root, u"USER", false);
    ensure(*g_root, u"A", false);  // hives that programs keep to themselves (reg_app_hive)
    const std::string cfg = root + "/Windows/System32/config/";

    auto system = mount_hive(machine, u"SYSTEM", cfg + "SYSTEM");
    mount_hive(machine, u"SOFTWARE", cfg + "SOFTWARE");
    mount_hive(machine, u"SAM", cfg + "SAM");
    mount_hive(machine, u"SECURITY", cfg + "SECURITY");
    ensure(machine, u"BCD00000000", true);
    build_hardware(machine);

    // CurrentControlSet links to the control set Select\Current names.
    u32 current = 1;
    if (RegNode* sel = reg_child(*system, u"Select"))
        if (const RegValue* v = reg_value(*sel, u"Current"); v && v->data.size() >= 4) std::memcpy(&current, v->data.data(), 4);
    char set[32];
    std::snprintf(set, sizeof(set), "ControlSet%03u", current);
    auto ccs = make_node(u"CurrentControlSet", true);
    ccs->link = u"\\REGISTRY\\MACHINE\\SYSTEM\\" + widen(set);
    reg_load(*system);
    insert_kid(*system, ccs);

    mount_hive(user, u".DEFAULT", cfg + "DEFAULT");
    // Services that Windows runs as LocalService or NetworkService have the account of the system here (fix_service).
    for (const char16_t* account : {u"S-1-5-18", u"S-1-5-19", u"S-1-5-20"}) {
        auto k = make_node(account, true);
        k->link = u"\\REGISTRY\\USER\\.DEFAULT";
        insert_kid(user, k);
    }
    // What the user has of HKEY_CLASSES_ROOT is a tree of its own, and Software\Classes a link to it. Windows reads the one and
    // programs write to the other.
    auto person = mount_hive(user, user_sid, root + "/Users/user/NTUSER.DAT");
    auto mine = make_node(user_sid + u"_Classes", false);
    RegNode& their = ensure(*person, u"Software", false);
    if (RegNode* c = reg_child(their, u"Classes")) {
        mine->hive = c->hive;
        mine->nk = c->nk;
        mine->loaded = !c->hive;
        drop_key(their, u"Classes");
    }
    insert_kid(user, mine);
    auto to_mine = make_node(u"Classes", true);
    to_mine->link = u"\\REGISTRY\\USER\\" + mine->name;
    insert_kid(their, to_mine);

    // The user's profile, as the profile service would have registered it. The known folders are
    // found through it.
    RegNode* pl = &machine;
    for (const char16_t* k : {u"SOFTWARE", u"Microsoft", u"Windows NT", u"CurrentVersion", u"ProfileList"}) pl = &ensure(*pl, k, false);
    RegNode& prof = ensure(*pl, user_sid, false);
    set_sz(prof, u"ProfileImagePath", kUserFolder, reg::REG_EXPAND_SZ);
    set_dword(prof, u"Flags", 0);
    set_dword(prof, u"State", 0);

    // The files come from an installation image, whose registry says setup is still running. It is
    // not: services.exe would wait for it.
    RegNode& setup = ensure(*system, u"Setup", false);
    for (const char16_t* v : {u"SystemSetupInProgress", u"OOBEInProgress", u"SetupPhase", u"SetupType", u"RestartSetup",
                              u"FactoryPreInstallInProgress", u"AuditInProgress"})
        set_dword(setup, v, 0);
    set_sz(setup, u"CmdLine", u"");
    RegNode* state = &machine;
    for (const char16_t* k : {u"SOFTWARE", u"Microsoft", u"Windows", u"CurrentVersion", u"Setup", u"State"}) state = &ensure(*state, k, false);
    set_sz(*state, u"ImageState", u"IMAGE_STATE_COMPLETE");

    // What Windows Installer finds on a computer with Windows installed. It removes the keys it leaves
    // empty, up to one it still has open, which Patches keeps it from; and it removes a program's folders
    // only when it could note in Folders that it had made them.
    RegNode* installer = &machine;
    for (const char16_t* k : {u"SOFTWARE", u"Microsoft", u"Windows", u"CurrentVersion", u"Installer"}) installer = &ensure(*installer, k, false);
    ensure(*installer, u"Folders", false);
    ensure(ensure(ensure(*installer, u"UserData", false), u"S-1-5-18", false), u"Patches", false);

    // Sound: our own driver (driver/audio) instead of the one that needs a sound card's.
    for (const bool narrow : {false, true}) {  // the second for 32-bit programs
        RegNode* drivers = &ensure(machine, u"SOFTWARE", false);
        if (narrow) drivers = &ensure(*drivers, u"WOW6432Node", false);
        for (const char16_t* k : {u"Microsoft", u"Windows NT", u"CurrentVersion", u"Drivers32"}) drivers = &ensure(*drivers, k, false);
        set_sz(*drivers, u"wave", u"pntaudio.dll");
        std::erase_if(drivers->values, [](auto& v) {
            std::u16string name = upcase(v.name);
            return name == u"AUX" || name == u"MIDI" || name == u"MIXER";
        });
    }
    // Windows would send who reads the drivers' names in system.ini to the registry.
    const std::string ini = root + "/Windows/system.ini";
    if (access(ini.c_str(), F_OK) != 0) {
        if (FILE* f = fopen(ini.c_str(), "we")) {
            fputs("[drivers]\r\nwave=pntaudio.dll\r\ntimer=timer.drv\r\n", f);
            for (const char* section : {"mci", "mci32"})
                fprintf(f, "\r\n[%s]\r\nAVIVideo=mciavi32.dll\r\nMPEGVideo=mciqtz32.dll\r\nSequencer=mciseq.dll\r\nWaveAudio=mciwave.dll\r\n", section);
            fclose(f);
        }
    }

    // What the Notepad app of the Store would have registered: "Text Document" in the menu New, and the
    // name of the type.
    RegNode* classes = &machine;
    for (const char16_t* k : {u"SOFTWARE", u"Classes"}) classes = &ensure(*classes, k, false);
    RegNode& fresh = ensure(ensure(*classes, u".txt", false), u"ShellNew", false);
    set_sz(fresh, u"ItemName", u"@%SystemRoot%\\system32\\notepad.exe,-470", reg::REG_EXPAND_SZ);
    set_sz(fresh, u"NullFile", u"");
    RegNode& text = ensure(*classes, u"txtfilelegacy", false);
    set_sz(text, u"", u"Text Document");
    set_sz(text, u"FriendlyTypeName", u"@%SystemRoot%\\system32\\notepad.exe,-469", reg::REG_EXPAND_SZ);
    set_sz(ensure(text, u"DefaultIcon", false), u"", u"%SystemRoot%\\system32\\imageres.dll,-102", reg::REG_EXPAND_SZ);
    set_sz(ensure(ensure(ensure(text, u"shell", false), u"open", false), u"command", false), u"", u"%SystemRoot%\\system32\\notepad.exe \"%1\"",
           reg::REG_EXPAND_SZ);

    // Many packages for x64 and ARM64 have parts for 32-bit programs. Without Windows' 32-bit part
    // our shell finds a way around them (shell/packages.cpp).
    if (RegNode* package = reg_child(*classes, u"Msi.Package"))
        set_sz(ensure(ensure(ensure(*package, u"shell", false), u"Open", false), u"command", false), u"",
               u"\"%SystemRoot%\\System32\\pntshell.exe\" msi \"%1\" %*", reg::REG_EXPAND_SZ);

    // Every file can go to Android's programs, from its menu. What no program here opens goes there right away.
    auto text_of = [](Text t) { return text_in(g_config.lcid, t); };
    auto to_android = [&](RegNode& type, const char16_t* key, const char16_t* verb, const char16_t* title) -> RegNode& {
        RegNode& shell = ensure(type, u"shell", false);
        RegNode& v = ensure(shell, key, false);
        if (title) set_sz(v, u"MUIVerb", title);
        set_sz(ensure(v, u"command", false), u"",
               std::u16string(u"\"C:\\Windows\\System32\\pntshell.exe\" android ") + verb + u" \"%1\"");
        return shell;
    };
    RegNode& all = ensure(*classes, u"*", false);
    to_android(all, u"PocketNT.Open", u"open", text_of(Text::OpenAndroid));
    to_android(all, u"PocketNT.Share", u"share", text_of(Text::ShareAndroid));
    const std::u16string ours = u"\"C:\\Windows\\System32\\pntshell.exe\" ";
    auto command = [&](RegNode& verb, const char16_t* does) {
        RegNode& c = ensure(verb, u"command", false);
        drop_value(c, u"DelegateExecute");
        set_sz(c, u"", ours + does + u" \"%1\"");
    };
    // The account is an administrator, and so is all that it starts. Some programs refuse to run as one.
    RegNode& less = ensure(ensure(ensure(*classes, u"exefile", false), u"shell", false), u"PocketNT.User", false);
    set_sz(less, u"MUIVerb", text_of(Text::NoAdmin));
    command(less, u"user");
    // "Pin to Start": Windows' own is for its Start menu, which does not run here.
    for (const char16_t* type : {u"exefile", u"lnkfile", u"Folder"}) {
        RegNode& t = ensure(*classes, type, false);
        drop_key(ensure(ensure(t, u"shellex", false), u"ContextMenuHandlers", false), u"PintoStartScreen");
        RegNode& pin = ensure(ensure(t, u"shell", false), u"PocketNT.Pin", false);
        set_sz(pin, u"MUIVerb", u"@%SystemRoot%\\system32\\shell32.dll,-51606", reg::REG_EXPAND_SZ);
        command(pin, u"pin");
    }
    // What no program of the image opens, our shell finds one for (shell/files.cpp), or Android has it.
    RegNode& unknown = ensure(ensure(*classes, u"Unknown", false), u"shell", false);
    RegNode& open = ensure(unknown, u"PocketNT.File", false);
    set_sz(open, u"MUIVerb", text_of(Text::Open));
    command(open, u"open");
    set_sz(unknown, u"", u"PocketNT.File");
    command(ensure(unknown, u"Open", false), u"open");
    // Links, too: Windows asks which program is to open them when more than one has registered for them since the last choice.
    // Those that ask for "open" by name need it there, too: it has "openas" alone.
    for (const char16_t* verb : {u"openas", u"open"}) command(ensure(ensure(ensure(*classes, u"AllProtocols", false), u"shell", false), verb, false), u"open");
    // "Open with": Windows' own is made of XAML, and ends at once.
    RegNode& every = ensure(all, u"shell", false);
    for (RegNode* shell : {&unknown, &every}) {
        RegNode& with = ensure(*shell, u"openas", false);
        set_sz(with, u"", u"@%SystemRoot%\\system32\\shell32.dll,-5376", reg::REG_EXPAND_SZ);
        set_sz(with, u"MultiSelectModel", u"Single");
        command(with, u"with");
    }
    drop_key(ensure(ensure(all, u"shellex", false), u"ContextMenuHandlers", false), u"Open With");
    // These have a type with a program that is not in the image, such as Media Player, or with none at all: then the
    // first verb there is would run, which is to print a picture.
    const bool viewer = program_there(u"\"%ProgramFiles%\\Windows Photo Viewer\\PhotoViewer.dll\"");
    std::set<std::u16string> gone;
    for (const char16_t* ext : {u".jpg", u".jpeg", u".jpe", u".jfif", u".png", u".gif", u".bmp", u".dib", u".ico", u".tif", u".tiff", u".wdp", u".jxr",
                                u".svg", u".heic", u".avif", u".webp", u".mp4", u".m4v", u".mp4v", u".mov", u".mkv", u".avi", u".wmv", u".asf", u".mpg",
                                u".mpeg", u".mpe", u".m2v", u".mod", u".vob", u".ts", u".tts", u".m2t", u".m2ts", u".mts", u".3gp", u".3gpp", u".3g2",
                                u".webm", u".mp3", u".mp2", u".m4a", u".aac", u".adt", u".adts", u".flac", u".wav", u".wma", u".aif", u".aiff", u".aifc",
                                u".au", u".snd", u".mid", u".midi", u".rmi", u".mka", u".ogg", u".oga", u".opus", u".m3u", u".m3u8", u".wpl", u".zpl",
                                u".htm", u".html", u".xhtml", u".xht", u".shtml", u".mht", u".mhtml", u".pdf", u".rtf", u".xml", u".ini", u".inf", u".log"}) {
        RegNode* e = reg_child(*classes, ext);
        const std::u16string id = e ? sz_of(*e, u"") : u"";
        RegNode* type = id.empty() ? nullptr : reg_child(*classes, id);
        if (!type) continue;
        RegNode& shell = ensure(*type, u"shell", false);
        RegNode& verb = ensure(shell, u"open", false);
        RegNode& how = ensure(verb, u"command", false);
        const std::u16string now = sz_of(how, u"");
        const bool photo = upcase(now).find(u"PHOTOVIEWER.DLL") != std::u16string::npos;  // by way of rundll32
        if (reg_value(how, u"DelegateExecute") ? now.empty() : photo ? viewer : program_there(now)) continue;
        // The type of a program that is not there, such as Media Player: as long as it is known, Windows asks which one to use.
        if (!now.empty()) {
            RegNode& mine = ensure(*classes, std::u16string(u"PocketNT") + ext, false);
            for (const char16_t* v : {u"", u"FriendlyTypeName"}) set_sz(mine, v, sz_of(*type, v), reg::REG_EXPAND_SZ);
            if (RegNode* icon = reg_child(*type, u"DefaultIcon")) set_sz(ensure(mine, u"DefaultIcon", false), u"", sz_of(*icon, u""), reg::REG_EXPAND_SZ);
            command(ensure(ensure(mine, u"shell", false), u"open", false), u"open");
            set_sz(*e, u"", mine.name);
            drop_key(*e, u"OpenWithProgIds");
            if (upcase(id).starts_with(u"WMP11.")) gone.insert(id);
            continue;
        }
        command(verb, u"open");
        for (const char16_t* v : {u"LegacyDisable", u"ProgrammaticAccessOnly", u"NeverDefault"}) drop_value(verb, v);
        drop_key(verb, u"ddeexec");
        drop_key(verb, u"DropTarget");
        for (const char16_t* v : {u"Play", u"Enqueue"}) drop_key(shell, v);
        set_sz(shell, u"", u"open");
    }
    // Disc images: opening one puts it into the drive (nt/disc.cpp). Windows' own verb asks a driver that is not here.
    if (RegNode* disc = reg_child(*classes, u"Windows.IsoFile")) {
        RegNode& shell = ensure(*disc, u"shell", false);
        command(ensure(shell, u"mount", false), u"mount");
        set_sz(shell, u"", u"mount");
        drop_key(shell, u"burn");
    }
    RegNode& kinds = ensure(*classes, u"SystemFileAssociations", false);
    if (!program_there(u"\"%ProgramFiles%\\Windows Media Player\\wmplayer.exe\"") && !program_there(u"\"%ProgramFiles(x86)%\\Windows Media Player\\wmplayer.exe\""))
    {
        for (const char16_t* kind : {u"audio", u"video", u"Directory.Audio", u"Directory.Video"})
            for (const char16_t* v : {u"Play", u"Enqueue"}) drop_key(ensure(ensure(kinds, kind, false), u"shell", false), v);
        for (const std::u16string& id : gone) drop_key(*classes, id);
        drop_key(ensure(*classes, u"Applications", false), u"wmplayer.exe");
        drop_value(ensure(ensure(machine, u"SOFTWARE", false), u"RegisteredApplications", false), u"Windows Media Player");
    }
    // "Set as desktop background" asks Explorer's desktop, which does not run here.
    for (const char16_t* ext : {u".jpg", u".jpeg", u".jpe", u".jfif", u".png", u".gif", u".bmp", u".dib", u".tif", u".tiff", u".wdp"})
        if (RegNode* kind = reg_child(kinds, ext))
            if (RegNode* shell = reg_child(*kind, u"shell"))
                if (RegNode* verb = reg_child(*shell, u"setdesktopwallpaper")) command(*verb, u"background");
    // Printing pictures is Photo Viewer's, too.
    if (!viewer) drop_key(ensure(ensure(kinds, u"image", false), u"shell", false), u"print");
    // The Settings app needs the app platform. Its links open what the Control Panel has for them, or the menu of PocketNT.
    RegNode& settings = ensure(*classes, u"ms-settings", false);
    set_sz(settings, u"URL Protocol", u"");
    RegNode& link = ensure(ensure(settings, u"shell", false), u"open", false);
    reg_load(link);
    link.values.clear();
    command(link, u"settings");
    for (const char16_t* v : {u"Display", u"Personalize"}) {
        RegNode& item = ensure(ensure(ensure(*classes, u"DesktopBackground", false), u"Shell", false), v, false);
        RegNode& c = ensure(item, u"command", false);
        drop_value(item, u"SettingsUri");
        drop_value(c, u"DelegateExecute");
        set_sz(c, u"", ours + u"settings " + (v[0] == u'D' ? u"ms-settings:display" : u"ms-settings:personalization"));
    }
    to_android(ensure(*classes, u"mailto", false), u"open", u"open", nullptr);
    set_sz(ensure(*classes, u"mailto", false), u"URL Protocol", u"");
    // Edge's own setup, which does this, has not run. With it, "msedge" starts it from Win+R and from scripts.
    const std::u16string edge_at = u"C:\\Program Files (x86)\\Microsoft\\Edge\\Application";
    std::vector<std::u16string> apps = split(u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths");
    if (RegNode* paths = nullptr; nt_success(walk(apps, apps.size(), false, paths)) && !reg_child(*paths, u"msedge.exe") && program_there(u"\"" + edge_at + u"\\msedge.exe\"")) {
        RegNode& n = ensure(*paths, u"msedge.exe", false);
        set_sz(n, u"", edge_at + u"\\msedge.exe");
        set_sz(n, u"Path", edge_at);
    }
    // The web's pages go to Edge, to another browser that is there, or to Android's. The image has nothing for them.
    for (const char16_t* scheme : {u"http", u"https"}) {
        set_sz(ensure(*classes, scheme, false), u"URL Protocol", u"");
        RegNode& verb = ensure(ensure(ensure(*classes, scheme, false), u"shell", false), u"open", false);
        const std::u16string now = sz_of(ensure(verb, u"command", false), u"");
        if (now.empty() || !program_there(now)) command(verb, u"open");
    }
    // A program that opens one does not come to these: for as long as nobody chose a browser, Windows takes the type of
    // all protocols, where its own "Open with" is, made of XAML.
    command(ensure(ensure(ensure(*classes, u"AllProtocols", false), u"shell", false), u"openas", false), u"open");

    // The image's own name is the one of the machine it was made on.
    for (const char16_t* k : {u"ComputerName", u"ActiveComputerName"}) {
        RegNode& name = ensure(ensure(ensure(ensure(*system, widen(set), false), u"Control", false), u"ComputerName", false), k, false);
        set_sz(name, u"ComputerName", u"POCKETNT");
    }

    // The user has no password, and nobody can log on from elsewhere.
    set_dword(ensure(ensure(ensure(*system, widen(set), false), u"Control", false), u"Lsa", false), u"LimitBlankPasswordUse", 0);

    // The Program Compatibility Assistant: its service does not run here, and starting an administrator's
    // program waits five seconds for it.
    RegNode* policy = &machine;
    for (const char16_t* k : {u"SOFTWARE", u"Policies", u"Microsoft", u"Windows", u"AppCompat"}) policy = &ensure(*policy, k, false);
    set_dword(*policy, u"DisablePCA", 1);

    // Edge puts its pages into app containers, whose making ends in the firewall's service, which does not
    // run here. What Chromium's sandbox does otherwise stays on.
    RegNode* edge = &machine;
    for (const char16_t* k : {u"SOFTWARE", u"Policies", u"Microsoft", u"Edge"}) edge = &ensure(*edge, k, false);
    set_dword(*edge, u"RendererAppContainerEnabled", 0);
    // The pages of its first start need services that are not there, and end the browser.
    set_dword(*edge, u"HideFirstRunExperience", 1);
    // Its last window takes the browser with it: a phone has no memory to spare for some forty processes in waiting.
    set_dword(*edge, u"BackgroundModeEnabled", 0);
    set_dword(*edge, u"StartupBoostEnabled", 0);
    set_sz(ensure(ensure(*edge, u"WebView2", false), u"AdditionalBrowserArguments", false), u"*", u"--disable-features=RendererAppContainer");
    // The image has WebView2, with which programs show pages, in a folder of its own, with the same files as Edge. We install
    // Edge's only (setup/main.cpp), and WebView2 does not start from there: it gets a folder of links to them. One link for
    // the whole folder would have WebView2's updates clear Edge's away. Without either, a program's setup is to bring it.
    {
        namespace fs = std::filesystem;
        const fs::path of = root + "/Program Files (x86)/Microsoft", ours = of / "EdgeWebView/Application";
        RegNode* updates = &machine;
        for (const char16_t* k : {u"SOFTWARE", u"WOW6432Node", u"Microsoft", u"EdgeUpdate"}) updates = &ensure(*updates, k, false);
        const std::u16string view = u"{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
        RegNode &states = ensure(*updates, u"ClientState", false), &clients = ensure(*updates, u"Clients", false);
        const std::string version = narrow(sz_of(ensure(clients, view, false), u"pv"));
        std::error_code e;
        if (const fs::path edges = of / "Edge/Application" / version; !version.empty() && !fs::exists(ours, e) && fs::exists(edges / "msedgewebview2.exe", e)) {
            // Under another name until it is whole: this may be the last thing the process does.
            const fs::path making = of / ("EdgeWebView." + std::to_string(getpid())), to = making / "Application" / version;
            fs::create_directories(to, e);
            for (auto i = fs::recursive_directory_iterator(edges, e); !e && i != fs::recursive_directory_iterator(); i.increment(e)) {
                const fs::path name = i->path().lexically_relative(edges);
                if (i->is_directory(e)) fs::create_directory(to / name, e);
                else fs::create_symlink((of / "Edge/Application" / version / name).lexically_relative((of / "EdgeWebView/Application" / version / name).parent_path()), to / name, e);
                if (e) break;
            }
            if (!e) fs::rename(making, of / "EdgeWebView", e);
            if (e) fs::remove_all(making, e);
        }
        bool there = false;
        for (auto i = fs::directory_iterator(ours, e); !e && i != fs::directory_iterator(); i.increment(e)) {
            std::error_code none;
            there |= fs::exists(i->path() / "msedgewebview2.exe", none);
        }
        if (!there) {
            drop_key(states, view);
            drop_key(clients, view);
        }
    }
    RegNode* chrome = &machine;
    for (const char16_t* k : {u"SOFTWARE", u"Policies", u"Google", u"Chrome"}) chrome = &ensure(*chrome, k, false);
    // It asks to be the default browser, and then for the Settings app. It has the pages as it is (shell/files.cpp).
    set_dword(*chrome, u"DefaultBrowserSettingEnabled", 0);
    set_dword(*chrome, u"RendererAppContainerEnabled", 0);
    set_dword(*chrome, u"BackgroundModeEnabled", 0);

    // What Windows writes here as it starts. Installers read it to choose their files, letter by letter.
    RegNode* vars = system.get();
    for (const std::u16string& k : {widen(set), std::u16string(u"Control"), std::u16string(u"Session Manager"), std::u16string(u"Environment")})
        vars = &ensure(*vars, k, false);
    set_sz(*vars, u"PROCESSOR_ARCHITECTURE", u"ARM64");
    set_sz(*vars, u"NUMBER_OF_PROCESSORS", widen(std::to_string(g_config.cpus)));
    {
        const HostCpuInfo& cpu = host_cpu();
        set_sz(*vars, u"PROCESSOR_IDENTIFIER", widen(cpu.identifier + (cpu.vendor.empty() ? "" : ", " + cpu.vendor)));
    }

    // What msinfo32 and other programs read when WMI is not running: the phone's identity.
    {
        const HostSystemInfo& sys = host_system();
        RegNode* info = &ensure(*system, widen(set), false);
        for (const char16_t* k : {u"Control", u"SystemInformation"}) info = &ensure(*info, k, false);
        set_sz(*info, u"SystemManufacturer", widen(sys.manufacturer));
        set_sz(*info, u"SystemProductName", widen(sys.model));
        if (!sys.version.empty()) set_sz(*info, u"SystemVersion", widen(sys.version));
        if (!sys.family.empty()) set_sz(*info, u"SystemFamily", widen(sys.family));
        if (!sys.sku.empty()) set_sz(*info, u"SystemSKU", widen(sys.sku));
        set_sz(*info, u"BIOSVendor", widen(sys.bios_vendor));
        set_sz(*info, u"BIOSVersion", widen(sys.bios_version));
        if (!sys.bios_date.empty()) set_sz(*info, u"BIOSReleaseDate", widen(sys.bios_date));
        set_sz(*info, u"BaseBoardManufacturer", widen(sys.board_manufacturer));
        set_sz(*info, u"BaseBoardProduct", widen(sys.board_product));
        if (!sys.board_version.empty()) set_sz(*info, u"BaseBoardVersion", widen(sys.board_version));
    }

    // The name server that answers with Android's resolver (nt/dns.cpp).
    RegNode* tcp = system.get();
    for (const std::u16string& k : {widen(set), std::u16string(u"Services"), std::u16string(u"Tcpip"), std::u16string(u"Parameters")})
        tcp = &ensure(*tcp, k, false);
    set_sz(*tcp, u"Hostname", u"PocketNT");
    set_sz(*tcp, u"NV Hostname", u"PocketNT");

    RegNode& services = ensure(ensure(*system, widen(set), false), u"Services", false);
    for (const char16_t* stack : {u"Tcpip", u"Tcpip6"}) {
        RegNode& nics = ensure(ensure(ensure(services, stack, false), u"Parameters", false), u"Interfaces", false);
        for (auto& i : interfaces()) {
            RegNode& nic = ensure(nics, i.guid, true);
            if (i.type == 24 || stack[5]) continue;
            set_dword(nic, u"EnableDHCP", 0);
            set_sz(nic, u"NameServer", u"192.0.2.53");
        }
    }

    const std::string jpath = cfg + "POCKETNT.JOURNAL";
    SharedRegistry& sh = shared();
    sh.lock.lock();
    const bool first = sh.session_start == ~0ull;
    if (first) {
        mend_journal(jpath);
        compact_journal(jpath, user_sid);
    }
    g_journal = ::open(jpath.c_str(), O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (g_journal < 0) {
        PN_INFO("[registry] changes will not be kept: cannot open %s", jpath.c_str());
        sh.lock.unlock();
        return;
    }
    if (first) sh.session_start = sh.end = static_cast<u64>(lseek(g_journal, 0, SEEK_END));
    replay();
    sh.lock.unlock();
    if (first) leave_temporary_profile(root);
}

u32 installed_build() {
    RegistryLock lk;
    RegNode* n = nullptr;
    auto parts = split(u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
    if (!nt_success(walk(parts, parts.size(), false, n))) return 0;
    const RegValue* v = reg_value(*n, u"CurrentBuildNumber");
    u32 build = 0;
    for (size_t i = 0; v && i + 1 < v->data.size() && v->data[i] >= '0' && v->data[i] <= '9'; i += 2) build = build * 10 + (v->data[i] - '0');
    return build;
}

bool security_database_exists() {
    RegNode* n = nullptr;  // the Administrator's account
    auto parts = split(u"\\REGISTRY\\MACHINE\\SECURITY\\SAM\\Domains\\Account\\Users\\000001F4");
    return nt_success(walk(parts, parts.size(), false, n));
}

}  // namespace pn
