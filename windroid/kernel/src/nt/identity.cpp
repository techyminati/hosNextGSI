#include "identity.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <map>
#include <mutex>

#include "../bytes.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../win32k/session.hpp"

namespace pn {

// ---- SIDs ---------------------------------------------------------------------------------

u32 Sid::write(u64 at) const {
    u8* b = gp<u8>(at);
    std::memset(b, 0, 8);
    b[0] = 1;
    b[1] = count;
    b[7] = authority;
    std::memcpy(b + 8, parts, 4u * count);
    return size();
}

bool Sid::read(u64 at, Sid& out) {
    if (!at || *gp<u8>(at) != 1 || *gp<u8>(at + 1) > 15) return false;
    out = {};
    out.authority = *gp<u8>(at + 7);
    out.count = *gp<u8>(at + 1);
    std::memcpy(out.parts, gp<void>(at + 8), 4u * out.count);
    return true;
}

std::string Sid::text() const {
    std::string s = "S-1-" + std::to_string(authority);
    for (u32 i = 0; i < count; ++i) s += "-" + std::to_string(parts[i]);
    return s;
}

bool read_groups(u64 list, u32 count, Groups& out) {
    for (u32 i = 0; i < count; ++i) {
        SidAndAttributes g{};
        if (!Sid::read(*gp<u64>(list + 16 * i), g.sid)) return false;
        g.attributes = *gp<u32>(list + 16 * i + 8);
        out.push_back(g);
    }
    return true;
}

// ---- answers ------------------------------------------------------------------------------

u64 Answer::add(size_t size, size_t align) {
    size_t at = (bytes_.size() + align - 1) & ~(align - 1);
    bytes_.resize(at + size);
    return base_ + at;
}

u64 Answer::add(const Sid& sid) {
    u64 at = add(sid.size(), 4);
    sid.write(reinterpret_cast<u64>(&bytes_[at - base_]));
    return at;
}

void Answer::groups(u64 list, const Groups& g) {
    for (size_t i = 0; i < g.size(); ++i) {
        u64 sid = add(g[i].sid);
        put<u64>(list + 16 * i, sid);
        put<u64>(list + 16 * i + 8, g[i].attributes);
    }
}

void Answer::string(u64 at, const std::u16string& s) {
    u64 text = add(2 * s.size(), 2);
    raw(text, s.data(), 2 * s.size());
    put<u16>(at, static_cast<u16>(2 * s.size()));
    put<u16>(at + 2, static_cast<u16>(2 * s.size()));
    put<u64>(at + 8, text);
}

NTSTATUS Answer::finish(u32 len, u32* need, NTSTATUS small) const {
    if (need) *need = size();
    if (len < size()) return small;
    std::memcpy(gp<void>(base_), bytes_.data(), bytes_.size());
    return st::SUCCESS;
}

// ---- attributes ---------------------------------------------------------------------------

namespace {

constexpr u32 kHeader = 16, kEntry = 0x28;  // {version, reserved, count, entries*}; {name, type, reserved, flags, count, values*}

u32 value_size(u16 type) {
    switch (type) {
        case Attribute::Int: case Attribute::Uint: case Attribute::Boolean: return 8;
        case Attribute::String: case Attribute::SidValue: case Attribute::Octets: return 16;
        case Attribute::Fqbn: return 24;
    }
    return 0;
}

std::u16string string_at(u64 us) { return {gp<char16_t>(*gp<u64>(us + 8)), *gp<u16>(us) / size_t{2}}; }

bool same_name(const std::u16string& a, const std::u16string& b) {
    auto up = [](char16_t ch) { return ch >= u'a' && ch <= u'z' ? static_cast<char16_t>(ch - 32) : ch; };
    return std::equal(a.begin(), a.end(), b.begin(), b.end(), [&](char16_t x, char16_t y) { return up(x) == up(y); });
}

}  // namespace

const Attribute* Identity::attribute(const std::u16string& name) const {
    for (auto& a : attributes)
        if (same_name(a.name, name)) return &a;
    return nullptr;
}

NTSTATUS write_attributes(const Attributes& all, const std::vector<std::u16string>& names, u64 out, u32 len, u32* need) {
    std::vector<const Attribute*> list;
    for (auto& a : all)
        if (names.empty()) list.push_back(&a);
    // A name that is not there is an error, except that a token without any attribute answers with none.
    for (auto& n : names) {
        if (all.empty()) break;
        auto it = std::find_if(all.begin(), all.end(), [&](const Attribute& a) { return same_name(a.name, n); });
        if (it == all.end()) return st::NOT_FOUND;
        list.push_back(&*it);
    }
    Answer a(out);
    u64 head = a.add(kHeader);
    a.put<u16>(head, 1);
    a.put<u32>(head + 4, static_cast<u32>(list.size()));
    u64 entry = list.empty() ? 0 : a.add(kEntry * list.size());
    a.put<u64>(head + 8, entry);
    for (auto* x : list) {
        u32 each = value_size(x->type);
        u64 values = a.add(each * x->values.size());
        a.put<u16>(entry + 0x10, x->type);
        a.put<u32>(entry + 0x14, x->flags);
        a.put<u32>(entry + 0x18, static_cast<u32>(x->values.size()));
        a.put<u64>(entry + 0x20, values);
        a.string(entry, x->name);
        for (auto& v : x->values) {
            if (each != 16) a.put<u64>(values, v.number);
            if (x->type == Attribute::String) a.string(values, v.text);
            if (x->type == Attribute::Fqbn) a.string(values + 8, v.text);
            if (x->type == Attribute::SidValue || x->type == Attribute::Octets) {
                u64 data = a.add(v.bytes.size(), 4);
                a.raw(data, v.bytes.data(), v.bytes.size());
                a.put<u64>(values, data);
                a.put<u32>(values + 8, static_cast<u32>(v.bytes.size()));
            }
            values += each;
        }
        entry += kEntry;
    }
    return a.finish(len, need, st::BUFFER_TOO_SMALL);
}

NTSTATUS read_attributes(u64 in, Attributes& out) {
    if (!in) return st::SUCCESS;
    if (*gp<u16>(in) != 1) return st::INVALID_PARAMETER;
    u64 entry = *gp<u64>(in + 8);
    for (u32 n = *gp<u32>(in + 4); n--; entry += kEntry) {
        Attribute a;
        a.name = string_at(entry);
        a.type = *gp<u16>(entry + 0x10);
        a.flags = *gp<u32>(entry + 0x14);
        u32 each = value_size(a.type);
        if (!each || a.name.empty()) return st::INVALID_PARAMETER;
        u64 v = *gp<u64>(entry + 0x20);
        for (u32 k = *gp<u32>(entry + 0x18); k--; v += each) {
            Attribute::Value x;
            if (each != 16) x.number = *gp<u64>(v);
            if (a.type == Attribute::String) x.text = string_at(v);
            if (a.type == Attribute::Fqbn) x.text = string_at(v + 8);
            if (a.type == Attribute::SidValue || a.type == Attribute::Octets) x.bytes.assign(gp<char>(*gp<u64>(v)), *gp<u32>(v + 8));
            a.values.push_back(std::move(x));
        }
        out.push_back(std::move(a));
    }
    return st::SUCCESS;
}

NTSTATUS change_attributes(u64 in, Attributes& attributes) {
    enum { None, ReplaceAll, Add, Delete, Replace };
    Attributes given;
    if (NTSTATUS s = read_attributes(*gp<u64>(in), given); !nt_success(s)) return s;
    u64 operations = *gp<u64>(in + 8);
    if (!operations) return given.empty() ? st::SUCCESS : st::INVALID_PARAMETER;
    if (*gp<u32>(operations) == ReplaceAll) {
        attributes = std::move(given);
        return st::SUCCESS;
    }
    Attributes now = attributes;
    for (size_t i = 0; i < given.size(); ++i) {
        u32 what = *gp<u32>(operations + 4 * i);
        auto it = std::find_if(now.begin(), now.end(), [&](const Attribute& a) { return same_name(a.name, given[i].name); });
        if (what == None) continue;
        if (what < Add || what > Replace) return st::INVALID_PARAMETER;
        if (what == Delete) {
            if (it == now.end()) return st::NOT_FOUND;
            now.erase(it);
        } else if (it == now.end()) {
            now.push_back(given[i]);
        } else if (what == Replace) {
            *it = given[i];
        } else {  // Add: more values for one that is there
            if (it->type != given[i].type) return st::INVALID_PARAMETER;
            for (auto& v : given[i].values)
                if (std::find(it->values.begin(), it->values.end(), v) == it->values.end()) it->values.push_back(v);
        }
    }
    attributes = std::move(now);
    return st::SUCCESS;
}

// ---- integrity ----------------------------------------------------------------------------

u32 Identity::integrity() const {
    for (auto& g : groups)
        if (g.attributes & kGroupIntegrity) return g.sid.parts[0];
    return 0x2000;
}

void Identity::set_integrity(u32 level) {
    std::erase_if(groups, [](const SidAndAttributes& g) { return g.attributes & kGroupIntegrity; });
    groups.push_back({Sid(16, {level}), kGroupIntegrity | kGroupIntegrityEnabled});
}

// ---- records ------------------------------------------------------------------------------

namespace {

struct Record {
    u64 hash;
    win32k::svector<char> bytes;
};
struct Records {
    std::atomic<u32> count{1};  // 0 is none
    Record* all[8192] = {};
    win32k::svector<Sid> containers;  // the packages of those that there were, in the order of their numbers
};
Records& records() { return win32k::shared_state<Records>(win32k::SLOT_IDENTITIES); }

void put(Writer& w, const Sid& s) {
    w.num(s.authority);
    w.num(s.count);
    w.raw(s.parts, 4u * s.count);
}
void put(Writer& w, const Groups& g) {
    w.num<u32>(static_cast<u32>(g.size()));
    for (auto& x : g) put(w, x.sid), w.num(x.attributes);
}
Sid get_sid(Reader& r) {
    Sid s;
    s.authority = r.num<u8>();
    s.count = std::min<u8>(r.num<u8>(), 15);
    r.raw(s.parts, 4u * s.count);
    return s;
}
void get(Reader& r, Groups& g) {
    for (u32 n = r.num<u32>(); n-- && r.ok;) {
        Sid s = get_sid(r);
        g.push_back({s, r.num<u32>()});
    }
}

std::string encode(const Identity& i) {
    Writer w;
    w.num(i.session);
    w.num(i.privileges);
    w.num(i.flags);
    w.num(i.container);
    w.raw(i.source, sizeof(i.source));
    for (auto* s : {&i.user, &i.package, &i.owner, &i.primary_group}) put(w, *s);
    for (auto* g : {&i.groups, &i.restricted, &i.capabilities}) put(w, *g);
    w.bytes(i.default_dacl);
    w.num<u32>(static_cast<u32>(i.attributes.size()));
    for (auto& a : i.attributes) {
        w.str(a.name);
        w.num(a.type);
        w.num(a.flags);
        w.num<u32>(static_cast<u32>(a.values.size()));
        for (auto& v : a.values) w.num(v.number), w.str(v.text), w.bytes(v.bytes);
    }
    return std::move(w.out);
}

std::shared_ptr<const Identity> decode(const std::string& bytes) {
    auto i = std::make_shared<Identity>();
    Reader r{bytes};
    i->session = r.num<u64>();
    i->privileges = r.num<u64>();
    i->flags = r.num<u32>();
    i->container = r.num<u32>();
    r.raw(i->source, sizeof(i->source));
    for (auto* s : {&i->user, &i->package, &i->owner, &i->primary_group}) *s = get_sid(r);
    for (auto* g : {&i->groups, &i->restricted, &i->capabilities}) get(r, *g);
    i->default_dacl = r.bytes();
    for (u32 n = r.num<u32>(); n-- && r.ok;) {
        Attribute a;
        a.name = r.str();
        a.type = r.num<u16>();
        a.flags = r.num<u32>();
        for (u32 k = r.num<u32>(); k-- && r.ok;) {
            Attribute::Value v;
            v.number = r.num<u64>();
            v.text = r.str();
            v.bytes = r.bytes();
            a.values.push_back(std::move(v));
        }
        i->attributes.push_back(std::move(a));
    }
    return i;
}

}  // namespace

std::shared_ptr<const Identity> identity(u32 record) {
    static std::mutex mu;
    static std::map<u32, std::shared_ptr<const Identity>> known;  // they never change
    if (!record || !win32k::session_has(win32k::SLOT_IDENTITIES) || record >= records().count) return nullptr;
    std::lock_guard lk(mu);
    auto& i = known[record];
    if (!i) {
        const Record* r = records().all[record];
        i = decode({r->bytes.begin(), r->bytes.end()});
    }
    return i;
}

u32 record_of(const Identity& who) {
    std::string bytes = encode(who);
    u64 hash = std::hash<std::string>()(bytes);
    ke::Guard lk;
    Records& l = records();
    u32 n = l.count;
    for (u32 i = 1; i < n; ++i)
        if (l.all[i]->hash == hash && std::equal(bytes.begin(), bytes.end(), l.all[i]->bytes.begin(), l.all[i]->bytes.end())) return i;
    if (n == std::size(l.all)) {
        PN_INFO("[token] there is no room for another identity");
        return 0;
    }
    auto* r = win32k::shm_new<Record>();
    r->hash = hash;
    r->bytes.assign(bytes.begin(), bytes.end());
    l.all[n] = r;
    l.count = n + 1;
    return n;
}

u32 container_number(const Sid& package) {
    ke::Guard lk;
    auto& all = records().containers;
    auto it = std::find(all.begin(), all.end(), package);
    if (it == all.end()) it = all.insert(it, package);
    return static_cast<u32>(it - all.begin()) + 1;
}

}  // namespace pn
