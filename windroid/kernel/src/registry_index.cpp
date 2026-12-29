#include "registry_index.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <unordered_map>

#include "boot.hpp"

namespace pn::regjournal {

bool next(const u8* journal, u64 size, u64& at, Record& r) {
    u64 p = at;
    auto number = [&](u32& v) {
        if (size - p < 4) return false;
        std::memcpy(&v, journal + p, 4);
        p += 4;
        return true;
    };
    auto text = [&](std::u16string& s) {
        u32 n;
        if (!number(n) || size - p < n) return false;
        s.resize(n / 2);
        std::memcpy(s.data(), journal + p, s.size() * 2);
        p += n;
        return true;
    };
    if (!number(r.op) || !number(r.type) || !text(r.key) || !text(r.name) || !number(r.size) || size - p < r.size) return false;
    if (r.op == kTogether && size - p - r.size < r.type) return false;
    r.at = at;
    r.data = journal + p;
    at = p + r.size;
    return true;
}

}  // namespace pn::regjournal

namespace pn::index {

using regjournal::Record;

u64 sum(const u8* p, u64 size) {
    // Four at a time, for speed: the journal's 15 MB are looked at in every start of the session.
    constexpr u64 kMul = 0x9E3779B97F4A7C15ull;
    u64 h[4] = {size, 1, 2, 3};
    auto mix = [](u64 a, u64 v) {
        a = (a ^ v) * kMul;
        return a ^ (a >> 32);
    };
    for (; size >= 32; p += 32, size -= 32) {
        u64 v[4];
        std::memcpy(v, p, 32);
        for (int i = 0; i < 4; ++i) h[i] = mix(h[i], v[i]);
    }
    u64 rest[4] = {};
    std::memcpy(rest, p, size);
    u64 all = 0;
    for (int i = 0; i < 4; ++i) all = mix(all, mix(h[i], rest[i]));
    return all;
}

namespace {

struct Bytes {  // in the journal
    const u8* p = nullptr;
    u32 size = 0;
};

struct HiveChanges;

// What the records change in a key.
struct Changes {
    std::u16string name, below;  // see Key
    bool made = false, link = false, is_volatile = false;
    std::u16string cls;
    Bytes made_with, security;
    struct Set {
        std::u16string name;
        u32 type;
        Bytes data;
        bool there = true;
    };
    std::vector<Set> values;
    std::unordered_map<std::u16string, size_t> value_at;  // by the name in upper case
    std::set<std::u16string> no_values, no_kids;
    std::map<std::u16string, std::unique_ptr<Changes>> kids;
    HiveChanges* hive = nullptr;  // not a key of this hive: another one is loaded here
};

struct HiveChanges {
    std::string file;
    u32 mark = 0;
    bool kept = false, first = false;  // first: there without a record
    std::u16string at;  // where it is loaded, or empty
    Changes root;
};

std::vector<std::u16string> split(const std::u16string& path) {
    std::vector<std::u16string> parts;
    for (size_t from = 0; from < path.size();) {
        const size_t to = std::min(path.find(u'\\', from), path.size());
        if (to > from) parts.push_back(path.substr(from, to - from));
        from = to + 1;
    }
    return parts;
}

// Does the records as registry.cpp's replay() does them, without knowing what the hives have. A record about a key that is
// not mentioned before means one that is there; if the hive then has none, what is said about it is about nothing.
class Replay {
public:
    Replay(const Input& in, bool of_session) : in_(in), of_session_(of_session) {
        for (const Mount& m : in.mounts) {
            HiveChanges& h = hives_[m.file];
            h.file = m.file;
            h.mark = m.mark;
            h.kept = m.kept;
            h.first = true;
            attach(h, m.key);
        }
    }

    void record(const Record& r) {
        const bool is_volatile = r.op & regjournal::kVolatile;
        if (is_volatile && (!of_session_ || r.at < in_.session_start)) return;
        if (of_session_ && r.at >= in_.session_start) begin_session();
        switch (r.op & ~regjournal::kVolatile) {
            case regjournal::kCreateKey: create(r, is_volatile); break;
            case regjournal::kDeleteKey: remove(r); break;
            case regjournal::kSetValue:
                if (Changes* k = find(split(r.key))) set(*k, r);
                break;
            case regjournal::kDeleteValue:
                if (Changes* k = find(split(r.key))) unset(*k, upcase(r.name));
                break;
            case regjournal::kSetSecurity:
                if (Changes* k = find(split(r.key))) k->security = {r.data, r.size};
                break;
            case regjournal::kRenameKey: rename(r); break;
            case regjournal::kLoadHive: load(r); break;
            case regjournal::kUnloadHive: unload(r); break;
        }
    }

    // In a new session nothing is loaded that a program has loaded in an earlier one.
    void begin_session() {
        if (begun_) return;
        begun_ = true;
        for (auto& [file, h] : hives_)
            if (!h.kept) detach(h);
    }

    Changes& root() { return root_; }
    std::map<std::string, HiveChanges>& hives() { return hives_; }

private:
    const Input& in_;
    const bool of_session_;
    bool begun_ = false;
    Changes root_;
    std::map<std::string, HiveChanges> hives_;  // by their files
    std::vector<std::unique_ptr<HiveChanges>> nowhere_;  // whose file is gone: what is said about them counts no more
    std::unordered_map<std::u16string, std::string> files_;

    Changes* kid(Changes& parent, const std::u16string& name) {
        const std::u16string up = upcase(name);
        auto it = parent.kids.find(up);
        if (it != parent.kids.end()) return it->second->hive ? &it->second->hive->root : it->second.get();
        if (parent.no_kids.count(up)) return nullptr;
        auto& k = parent.kids[up] = std::make_unique<Changes>();
        k->name = name;
        k->below = up;
        return k.get();
    }
    // parts[0] is REGISTRY.
    Changes* find(const std::vector<std::u16string>& parts, size_t less = 0) {
        if (parts.size() < 1 + less) return nullptr;
        Changes* k = &root_;
        for (size_t i = 1; k && i + less < parts.size(); ++i) k = kid(*k, parts[i]);
        return k;
    }

    void create(const Record& r, bool is_volatile) {
        const auto parts = split(r.key);
        Changes* parent = parts.size() < 2 ? nullptr : find(parts, 1);
        if (!parent) return;
        const std::u16string up = upcase(parts.back());
        auto& k = parent->kids[up];
        if (!k) {
            k = std::make_unique<Changes>();
            k->name = parts.back();
            if (!parent->no_kids.count(up)) k->below = up;
        }
        if (k->made || k->hive) return;
        k->made = true;
        k->is_volatile = is_volatile;
        k->link = r.type & 2;  // REG_OPTION_CREATE_LINK
        k->cls = r.name;
        k->made_with = {r.data, r.size};
    }

    void remove(const Record& r) {
        const auto parts = split(r.key);
        Changes* parent = parts.size() < 2 ? nullptr : find(parts, 1);
        if (!parent) return;
        const std::u16string up = upcase(parts.back());
        auto it = parent->kids.find(up);
        if (it != parent->kids.end()) {
            if (it->second->hive) return;
            if (!it->second->below.empty()) parent->no_kids.insert(it->second->below);
            parent->kids.erase(it);
        }
        parent->no_kids.insert(up);
    }

    void rename(const Record& r) {
        const auto parts = split(r.key);
        Changes* parent = parts.size() < 2 ? nullptr : find(parts, 1);
        if (!parent || !kid(*parent, parts.back())) return;
        auto it = parent->kids.find(upcase(parts.back()));
        if (it->second->hive) return;
        auto k = std::move(it->second);
        parent->kids.erase(it);
        if (!k->below.empty()) parent->no_kids.insert(k->below);
        k->name = r.name;
        parent->kids[upcase(r.name)] = std::move(k);
        const std::u16string from = r.key + u'\\', to = r.key.substr(0, r.key.rfind(u'\\') + 1) + r.name + u'\\';
        for (auto& [file, h] : hives_)
            if (h.at.size() > from.size() && upcase(h.at.substr(0, from.size())) == upcase(from)) h.at = to + h.at.substr(from.size());
    }

    static void set(Changes& k, const Record& r) {
        auto [it, is_new] = k.value_at.try_emplace(upcase(r.name), k.values.size());
        if (is_new) k.values.push_back({r.name, r.type, {r.data, r.size}});
        else k.values[it->second].type = r.type, k.values[it->second].data = {r.data, r.size};
    }
    static void unset(Changes& k, const std::u16string& up) {
        if (auto it = k.value_at.find(up); it != k.value_at.end()) {
            k.values[it->second].there = false;
            k.value_at.erase(it);
        }
        k.no_values.insert(up);
    }

    void attach(HiveChanges& h, const std::u16string& at) {
        const auto parts = split(at);
        Changes* parent = parts.size() < 2 ? nullptr : find(parts, 1);
        if (!parent) return;
        auto& k = parent->kids[upcase(parts.back())];
        if (k && k->hive) k->hive->at.clear();
        k = std::make_unique<Changes>();
        k->hive = &h;
        h.at = at;
        h.root.name = parts.back();
    }
    void detach(HiveChanges& h) {
        if (h.at.empty()) return;
        const auto parts = split(h.at);
        h.at.clear();
        Changes* parent = find(parts, 1);
        if (!parent) return;
        auto it = parent->kids.find(upcase(parts.back()));
        if (it != parent->kids.end() && it->second->hive == &h) parent->kids.erase(it);
    }

    void load(const Record& r) {
        auto [name, is_new] = files_.try_emplace(r.name);
        if (is_new) name->second = in_.host_file(r.name);
        const std::string& file = name->second;
        if (file.empty()) return attach(*nowhere_.emplace_back(std::make_unique<HiveChanges>()), r.key);
        HiveChanges& h = hives_[file];
        if (!h.at.empty() && upcase(h.at) == upcase(r.key) && (h.first || h.mark == r.type)) return;
        detach(h);
        if (h.mark != r.type) {  // another file in its place: what was changed in the one before is not true of it
            h = {};
            h.mark = r.type;
        }
        h.file = file;
        attach(h, r.key);
    }
    void unload(const Record& r) {
        const auto parts = split(r.key);
        Changes* parent = parts.size() < 2 ? nullptr : find(parts, 1);
        if (!parent) return;
        auto it = parent->kids.find(upcase(parts.back()));
        if (it == parent->kids.end() || !it->second->hive || it->second->hive->kept) return;
        it->second->hive->at.clear();
        parent->kids.erase(it);
    }
};

class Writer {
public:
    std::vector<u8> out = std::vector<u8>(align_up(sizeof(Header), 8));
    size_t keys = 0;

    Tree tree(Replay& r) {
        Tree t{};
        t.root = array<Key>(1);
        key(r.root(), t.root);
        // A hive can be loaded at a key of another one: that one comes first.
        std::vector<HiveChanges*> all;
        for (auto& [file, h] : r.hives()) all.push_back(&h);
        std::stable_sort(all.begin(), all.end(), [](auto* a, auto* b) { return a->at.size() < b->at.size(); });
        t.hive_count = static_cast<u32>(all.size());
        t.hives = array<Hive>(t.hive_count);
        for (u32 i = 0; i < t.hive_count; ++i) {
            Hive h{data(all[i]->file.data(), all[i]->file.size()), all[i]->mark, text(all[i]->at), array<Key>(1)};
            key(all[i]->root, h.root);
            put(t.hives + i * u32{sizeof h}, h);
        }
        return t;
    }

private:
    std::unordered_map<std::string, u32> known_;

    template <typename T>
    void put(u32 at, const T& v) { std::memcpy(&out[at], &v, sizeof v); }
    template <typename T>
    u32 array(size_t count) {
        if (!count) return 0;
        const u32 at = static_cast<u32>(out.size());
        out.resize(at + align_up(count * sizeof(T), 4));
        return at;
    }
    u32 data(const void* p, size_t size) {
        auto [it, is_new] = known_.try_emplace(std::string(static_cast<const char*>(p), size), 0);
        if (is_new) {
            it->second = array<u8>(4 + size);
            put(it->second, static_cast<u32>(size));
            if (size) std::memcpy(&out[it->second + 4], p, size);
        }
        return it->second;
    }
    u32 text(const std::u16string& s) { return s.empty() ? 0 : data(s.data(), s.size() * 2); }
    u32 names(const std::set<std::u16string>& all) {
        u32 at = array<u32>(all.size()), i = at;
        for (auto& s : all) put(i, data(s.data(), s.size() * 2)), i += 4;
        return at;
    }

    void key(Changes& c, u32 at) {
        ++keys;
        Key k{};
        k.name = text(c.name);
        k.below = text(c.below);
        k.flags = (c.made ? kMade : 0) | (c.link ? kLink : 0) | (c.is_volatile ? kIsVolatile : 0);
        k.cls = text(c.cls);
        if (c.made_with.p) k.made_with = data(c.made_with.p, c.made_with.size);
        if (c.security.p) k.security = data(c.security.p, c.security.size);
        k.value_count = static_cast<u32>(c.value_at.size());
        k.values = array<Value>(k.value_count);
        u32 next = k.values;
        for (auto& v : c.values) {
            if (!v.there) continue;
            put(next, Value{data(v.name.data(), v.name.size() * 2), v.type, data(v.data.p, v.data.size)});
            next += sizeof(Value);
        }
        k.no_values = names(c.no_values);
        k.no_value_count = static_cast<u32>(c.no_values.size());
        k.no_kids = names(c.no_kids);
        k.no_kid_count = static_cast<u32>(c.no_kids.size());
        for (auto& [up, kid] : c.kids) k.kid_count += !kid->hive;
        k.kids = array<Key>(k.kid_count);
        next = k.kids;
        for (auto& [up, kid] : c.kids) {
            if (kid->hive) continue;
            key(*kid, next);
            next += sizeof(Key);
        }
        put(at, k);
    }
};

}  // namespace

Made make(const Input& in) {
    Replay lasting(in, false), of_session(in, true);
    Made made;
    u64 at = 0;
    for (Record r; regjournal::next(in.journal, in.size, at, r); ++made.records) {
        lasting.record(r);
        of_session.record(r);
    }
    of_session.begin_session();
    Writer w;
    Header h{};
    h.lasting = w.tree(lasting);
    h.of_session = w.tree(of_session);
    std::memcpy(h.magic, kMagic, sizeof kMagic);
    h.size = w.out.size();
    h.session = in.session;
    h.environment = in.environment;
    h.covers = at;
    h.journal_sum = sum(in.journal, at);
    h.time = system_time_100ns();
    std::memcpy(w.out.data(), &h, sizeof h);
    constexpr u32 kSummed = offsetof(Header, sum) + sizeof h.sum;
    h.sum = sum(&w.out[kSummed], w.out.size() - kSummed);
    std::memcpy(&w.out[offsetof(Header, sum)], &h.sum, sizeof h.sum);
    made.keys = w.keys;
    made.file = std::move(w.out);
    return made;
}

}  // namespace pn::index
