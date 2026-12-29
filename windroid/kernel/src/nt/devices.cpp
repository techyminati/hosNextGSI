// The store of devices: see devices.hpp.
//
// The session's lock (ke::Guard) guards it. A state is published only after that is given back: publish_wnf takes it itself.
#include "devices.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <thread>

#include "../deaths.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "afd.hpp"

namespace pn::devices {

namespace {

constexpr size_t kMaxObjects = 256, kMaxProperties = 128, kMaxBytes = 256 * 1024, kMaxSubscriptions = 512, kMaxOfProcess = 64, kMaxNotices = 64;

struct Stored {
    Key key;
    u32 type = 0;
    svector<u8> data;
};

struct Object {
    Kind kind = Kind::Device;
    sstring id;      // a device's instance id, or an interface's path
    sstring device;  // an interface's device; a device's parent
    Guid cls;        // an interface's
    sstring reference;
    bool enabled = true;
    u32 lifetime = 0;  // SWDeviceLifetimeHandle: with the handle; 1: while its parent is there, that is as long as the session
    u64 owner = 0, pid = 0;
    bool late = false;  // arrives for everyone who asks to hear of its kind, also when it is there already
    u64 change = 0;
    svector<Stored> properties;
};

struct Subscription {
    u64 id = 0, pid = 0, state = 0;
    u32 flags = 0, type = 0;
    Guid cls;
    sstring device;
    u32 dropped = 0;
    svector<svector<u8>> notices;
};

struct Shared {
    svector<Object> objects;
    svector<Subscription> subscriptions;
    u64 next = 1;
    u64 change = 0;
    bool full = false;  // has been said
    win32k::ShmEvent changed;
};
Shared& shared() { return win32k::shared_state<Shared>(win32k::SLOT_DEVICES); }

struct State {  // to publish when the lock is given back
    u64 name;
    u32 bytes;
};

char16_t lower(char16_t c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
template <typename A, typename B>
bool same_name(const A& a, const B& b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](char16_t x, char16_t y) { return lower(x) == lower(y); });
}
template <typename T>
std::u16string text(const T& s) { return {s.begin(), s.end()}; }

Property string_property(const Key& k, const std::u16string& s) {
    Property p{k, kTypeString, {}};
    p.data.resize(s.size() * 2 + 2);
    std::memcpy(p.data.data(), s.data(), s.size() * 2);
    return p;
}
Property bool_property(const Key& k, bool on) { return {k, kTypeBoolean, {static_cast<u8>(on ? 0xFF : 0)}}; }
Property u32_property(const Key& k, u32 v) {
    Property p{k, kTypeUint32, std::vector<u8>(4)};
    std::memcpy(p.data.data(), &v, 4);
    return p;
}

// ---- properties that nobody sets ------------------------------------------------------------

constexpr Guid kDeviceSet = guid("a45c254e-df1c-4efd-8020-67d146a850e0");
constexpr Key kInstanceId = {guid("78c34fc8-104a-4aca-9ea4-524d52996e57"), 256};
constexpr Key kEnumerator = {kDeviceSet, 24};
constexpr Guid kRelations = guid("4340a6c5-93fa-4706-972c-7b648008a5a7");
constexpr Key kStatus = {kRelations, 2}, kProblem = {kRelations, 3}, kParent = {kRelations, 8};
constexpr Key kIsPresent = {guid("540b947e-8b40-45bc-a8a2-6a0b894cbda2"), 5};
constexpr Guid kInterfaceSet = guid("026e516e-b814-414b-83cd-856d6fef4822");
constexpr Key kEnabled = {kInterfaceSet, 3}, kClass = {kInterfaceSet, 4}, kReference = {kInterfaceSet, 5};
constexpr u32 kDriverLoaded = 2, kStarted = 8;  // DN_…, in the status

constexpr Key kOwnKeys[] = {kInstanceId, kEnabled, kClass, kReference, kEnumerator, kParent, kStatus, kProblem, kIsPresent};

std::optional<Property> own_property(const Object& o, const Key& k) {
    if (o.kind == Kind::Interface) {
        if (k == kInstanceId) return string_property(k, text(o.device));
        if (k == kEnabled) return bool_property(k, o.enabled);
        if (k == kClass) return Property{k, kTypeGuid, {o.cls.b, o.cls.b + 16}};
        if (k == kReference && !o.reference.empty()) return string_property(k, text(o.reference));
        return {};
    }
    if (k == kInstanceId) return string_property(k, text(o.id));
    if (k == kEnumerator) return string_property(k, text(o.id).substr(0, o.id.find(u'\\')));
    if (k == kParent) return string_property(k, text(o.device));
    if (k == kStatus) return u32_property(k, kDriverLoaded | kStarted);
    if (k == kProblem) return u32_property(k, 0);
    if (k == kIsPresent) return bool_property(k, true);
    return {};
}
std::vector<Property> own_properties(const Object& o) {
    std::vector<Property> all;
    for (const Key& k : kOwnKeys)
        if (auto p = own_property(o, k)) all.push_back(std::move(*p));
    return all;
}

std::optional<Property> get(const Object& o, const Key& k) {
    for (const Stored& s : o.properties)
        if (s.key == k) return Property{k, s.type, {s.data.begin(), s.data.end()}};
    return own_property(o, k);
}

// With the lock held.
Object* look_up(Shared& sh, Kind kind, const std::u16string& id) {
    for (Object& o : sh.objects)
        if (o.kind == kind && same_name(o.id, id)) return &o;
    return nullptr;
}

size_t bytes_of(const Object& o) {
    size_t n = 0;
    for (const Stored& s : o.properties) n += s.data.size();
    return n;
}

NTSTATUS put(Shared& sh, Object& o, const std::vector<Property>& all) {
    for (const Property& p : all) {
        auto at = std::find_if(o.properties.begin(), o.properties.end(), [&](const Stored& s) { return s.key == p.key; });
        if (!p.type) {
            if (at != o.properties.end()) o.properties.erase(at);
            continue;
        }
        if (at == o.properties.end()) {
            if (o.properties.size() >= kMaxProperties || bytes_of(o) + p.data.size() > kMaxBytes) {
                PN_INFO("[pnp] %s: no room for more properties", narrow(text(o.id)).c_str());
                return st::INSUFFICIENT_RESOURCES;
            }
            at = o.properties.emplace(o.properties.end());
            at->key = p.key;
        } else if (bytes_of(o) - at->data.size() + p.data.size() > kMaxBytes) {
            return st::INSUFFICIENT_RESOURCES;
        }
        at->type = p.type;
        at->data.assign(p.data.begin(), p.data.end());
    }
    o.change = ++sh.change;
    return st::SUCCESS;
}

NTSTATUS add(Shared& sh, Object&& o, const std::vector<Property>& properties) {
    if (sh.objects.size() >= kMaxObjects) {
        if (!std::exchange(sh.full, true)) PN_INFO("[pnp] there are %zu devices and interfaces, and no room for more", sh.objects.size());
        return st::INSUFFICIENT_RESOURCES;
    }
    if (NTSTATUS s = put(sh, o, properties); !nt_success(s)) return s;
    sh.objects.push_back(std::move(o));
    return st::SUCCESS;
}

// ---- notices --------------------------------------------------------------------------------

// As cfgmgr32 reads a list of them: {u32 how many} and for each {u32 its bytes, u8 whether it wants an answer, u8, u16,
// u32 what happened to a device, GUID what happened to an interface, and what CM_NOTIFY_EVENT_DATA has: u32 type of the
// filter, u32 0, then the interface's class and path, or the device's id}. Everything from the class on is the program's.
constexpr Guid kArrival = guid("cb3a4004-46f0-11d0-b08f-00609713053f");
constexpr Guid kRemoval = guid("cb3a4005-46f0-11d0-b08f-00609713053f");
constexpr u32 kEnumeratedDevice = 4, kStartedDevice = 11, kRemovedDevice = 10;
constexpr u32 kNoticeHead = 0x24;

struct Head {
    u32 size;
    u8 wants_answer, wants_reason;
    u16 zero;
    u32 of_device;
    Guid of_interface;
    u32 type, reserved;
};
static_assert(sizeof(Head) == kNoticeHead);

svector<u8> notice(const Head& head, const Guid* cls, const sstring& name) {
    svector<u8> v(sizeof head);
    if (cls) v.insert(v.end(), cls->b, cls->b + 16);
    const u8* chars = reinterpret_cast<const u8*>(name.c_str());
    v.insert(v.end(), chars, chars + name.size() * 2 + 2);
    while (v.size() & 3) v.push_back(0);
    Head h = head;
    h.size = static_cast<u32>(v.size());
    std::memcpy(v.data(), &h, sizeof h);
    return v;
}

u32 waiting(const Subscription& s) {
    size_t n = 4;
    for (const auto& one : s.notices) n += one.size();
    return static_cast<u32>(n);
}

void queue(Subscription& s, svector<u8>&& one, std::vector<State>& publish) {
    if (s.notices.size() >= kMaxNotices) {
        if (!s.dropped++) PN_INFO("[pnp] process %llu does not fetch what it wants to hear of devices; it misses some", (unsigned long long)s.pid);
        return;
    }
    PN_INFO("[pnp] process %llu hears of a device that comes or goes", (unsigned long long)s.pid);
    s.notices.push_back(std::move(one));
    publish.push_back({s.state, waiting(s)});
}

void tell_interface(Shared& sh, const Object& o, bool there, std::vector<State>& publish) {
    for (Subscription& s : sh.subscriptions)
        if (s.type == 0 && ((s.flags & Filter::AllInterfaces) || s.cls == o.cls))
            queue(s, notice({.of_interface = there ? kArrival : kRemoval}, &o.cls, o.id), publish);
}

void tell_device(Shared& sh, const Object& o, bool there, std::vector<State>& publish) {
    for (Subscription& s : sh.subscriptions) {
        if (s.type != 2 || !((s.flags & Filter::AllDevices) || same_name(s.device, o.id))) continue;
        if (!there) queue(s, notice({.of_device = kRemovedDevice, .type = 2}, nullptr, o.id), publish);
        else for (u32 what : {kEnumeratedDevice, kStartedDevice}) queue(s, notice({.of_device = what, .type = 2}, nullptr, o.id), publish);
    }
}

// After the lock is given back.
void after(const std::vector<State>& publish) {
    shared().changed.notify_all();
    for (const State& s : publish) publish_wnf(s.name, &s.bytes, 4);
}

void remove_devices(Shared& sh, auto&& gone, std::vector<State>& publish) {
    for (size_t i = 0; i < sh.objects.size();) {
        Object& d = sh.objects[i];
        if (d.kind != Kind::Device || !gone(d)) {
            ++i;
            continue;
        }
        PN_INFO("[pnp] device %s is gone", narrow(text(d.id)).c_str());
        const sstring id = d.id;
        for (Object& o : sh.objects)
            if (o.kind == Kind::Interface && o.device == id && o.enabled) tell_interface(sh, o, false, publish);
        tell_device(sh, d, false, publish);
        std::erase_if(sh.objects, [&](const Object& o) { return o.kind == Kind::Interface ? o.device == id : o.id == id; });
        ++sh.change;
        i = 0;
    }
}

void process_died(const Death& d) {
    if (!win32k::session_has(win32k::SLOT_DEVICES)) return;
    std::vector<State> publish;
    std::vector<u64> states;
    {
        Shared& sh = shared();
        ke::Guard g;
        std::erase_if(sh.subscriptions, [&](const Subscription& s) { return s.pid == d.pid && (states.push_back(s.state), true); });
        remove_devices(sh, [&](const Object& o) { return o.pid == d.pid && !o.lifetime; }, publish);
        for (Object& o : sh.objects)
            if (o.pid == d.pid) o.owner = o.pid = 0;  // whoever comes next may take it up
    }
    for (u64 name : states) forget_wnf(name);
    if (!publish.empty()) after(publish);
}

// ---- queries --------------------------------------------------------------------------------

// DEVPROP_OPERATOR: what to compare, how, and brackets
constexpr u32 kExists = 1, kEquals = 2, kGreater = 3, kLess = 4, kNotLess = 5, kNotGreater = 6, kAllBits = 7, kAnyBit = 8, kBegins = 9, kEnds = 10, kContains = 11;
constexpr u32 kListContains = 0x1000;
constexpr u32 kNot = 0x10000, kIgnoreCase = 0x20000;
constexpr u32 kAndOpen = 0x100000, kAndClose = 0x200000, kOrOpen = 0x300000, kOrClose = 0x400000, kNotOpen = 0x500000, kNotClose = 0x600000;

std::u16string chars(const std::vector<u8>& d, bool any_case) {
    std::u16string s(d.size() / 2, 0);
    std::memcpy(s.data(), d.data(), s.size() * 2);
    if (any_case) for (char16_t& c : s) c = lower(c);
    return s;
}
std::u16string one_string(const std::vector<u8>& d, bool any_case) {
    std::u16string s = chars(d, any_case);
    return s.substr(0, s.find(u'\0'));
}

bool compare(const std::optional<Property>& have, const Condition& c) {
    const u32 how = c.op & 0xFFF, list = c.op & 0xF000;
    if (how == kExists) return have.has_value();
    if (!have) return false;
    const bool any_case = c.op & kIgnoreCase;
    const Property& with = c.with;
    if (list == kListContains) {
        if (have->type != kTypeStringList || with.type != kTypeString) return false;
        const std::u16string all = chars(have->data, any_case), one = one_string(with.data, any_case);
        for (size_t at = 0; at < all.size() && all[at];) {
            const std::u16string s = all.substr(at, all.find(u'\0', at) - at);
            if (s == one) return true;
            at += s.size() + 1;
        }
        return false;
    }
    if (list || have->type != with.type) return false;
    if (have->type == kTypeString) {
        const std::u16string a = one_string(have->data, any_case), b = one_string(with.data, any_case);
        switch (how) {
            case kEquals: return a == b;
            case kGreater: return a > b;
            case kLess: return a < b;
            case kNotLess: return a >= b;
            case kNotGreater: return a <= b;
            case kBegins: return a.starts_with(b);
            case kEnds: return a.ends_with(b);
            case kContains: return a.find(b) != a.npos;
        }
        return false;
    }
    if (how == kEquals) return have->data == with.data;
    if (have->data.size() > 8 || have->data.size() != with.data.size()) return false;
    u64 a = 0, b = 0;
    std::memcpy(&a, have->data.data(), have->data.size());
    std::memcpy(&b, with.data.data(), with.data.size());
    switch (how) {
        case kGreater: return a > b;
        case kLess: return a < b;
        case kNotLess: return a >= b;
        case kNotGreater: return a <= b;
        case kAllBits: return (a & b) == b;
        case kAnyBit: return a & b;
    }
    return false;
}

// The conditions from `at` to the one that closes the bracket: all have to hold, or with `any` one of them.
bool matches(const Object& o, const std::vector<Condition>& all, size_t& at, u32 closing, bool any, int depth = 0) {
    if (depth > 32) return at = all.size(), false;
    bool result = !any;
    while (at < all.size()) {
        const Condition& c = all[at++];
        const u32 bracket = c.op & 0xF00000;
        bool one;
        if (bracket == closing && closing) return result;
        if (bracket == kAndOpen) one = matches(o, all, at, kAndClose, false, depth + 1);
        else if (bracket == kOrOpen) one = matches(o, all, at, kOrClose, true, depth + 1);
        else if (bracket == kNotOpen) one = !matches(o, all, at, kNotClose, false, depth + 1);
        else if (!c.op) continue;
        else one = compare(get(o, c.with.key), c) != !!(c.op & kNot);
        result = any ? result || one : result && one;
    }
    return result;
}

}  // namespace

std::string to_text(const Guid& g) {
    char s[40];
    std::snprintf(s, sizeof s, "{%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x}", g.b[3], g.b[2], g.b[1], g.b[0], g.b[5], g.b[4], g.b[7],
                  g.b[6], g.b[8], g.b[9], g.b[10], g.b[11], g.b[12], g.b[13], g.b[14], g.b[15]);
    return s;
}

void host_init() { on_death(process_died); }

// `late`: nobody is told now. Its interface arrives anew for each who asks to hear of the class. Windows' endpoint builder
// does not look for sound plugins that are there when it starts: on a computer they come later, as whoever brings one
// starts later. Here nobody does.
void announce(const std::u16string& id, const std::vector<Property>& of_device, const Guid& cls, const std::u16string& reference,
              const std::vector<Property>& of_interface, bool late) {
    std::vector<State> publish;
    {
        Shared& sh = shared();
        ke::Guard g;
        if (look_up(sh, Kind::Device, id)) return;
        Object d, i;
        d.id.assign(id.begin(), id.end());
        std::u16string path = id;
        std::replace(path.begin(), path.end(), u'\\', u'#');
        path = u"\\\\?\\" + path + u'#' + widen(to_text(cls)) + (reference.empty() ? u"" : u"\\" + reference);
        i.kind = Kind::Interface, i.id.assign(path.begin(), path.end()), i.device = d.id, i.cls = cls, i.late = late;
        i.reference.assign(reference.begin(), reference.end());
        if (!nt_success(add(sh, std::move(d), of_device))) return;
        if (!late) tell_device(sh, sh.objects.back(), true, publish);
        if (!nt_success(add(sh, std::move(i), of_interface))) return;
        if (!late) tell_interface(sh, sh.objects.back(), true, publish);
    }
    after(publish);
}

u64 new_owner() {
    Shared& sh = shared();
    ke::Guard g;
    return sh.next++;
}

NTSTATUS create(u64 owner, const std::u16string& id, const std::u16string& parent, std::vector<Property> properties) {
    std::vector<State> publish;
    {
        Shared& sh = shared();
        ke::Guard g;
        if (Object* old = look_up(sh, Kind::Device, id)) {
            if (old->owner) {
                PN_INFO("[pnp] device %s exists already", narrow(id).c_str());
                return st::OBJECT_NAME_COLLISION;
            }
            // It has outlived the handle that made it, and so have its interfaces.
            for (Object& o : sh.objects)
                if (&o == old || (o.kind == Kind::Interface && o.device == old->id)) o.owner = owner, o.pid = process().pid;
            if (NTSTATUS s = put(sh, *old, properties); !nt_success(s)) return s;
        } else {
            Object o;
            o.id.assign(id.begin(), id.end()), o.device.assign(parent.begin(), parent.end());
            o.owner = owner, o.pid = process().pid;
            if (NTSTATUS s = add(sh, std::move(o), properties); !nt_success(s)) return s;
            tell_device(sh, sh.objects.back(), true, publish);
        }
    }
    after(publish);
    return st::SUCCESS;
}

NTSTATUS set_lifetime(u64 owner, u32 lifetime) {
    Shared& sh = shared();
    ke::Guard g;
    for (Object& o : sh.objects)
        if (o.kind == Kind::Device && o.owner == owner) return o.lifetime = lifetime, st::SUCCESS;
    return st::NOT_FOUND;
}

u32 lifetime(u64 owner) {
    Shared& sh = shared();
    ke::Guard g;
    for (const Object& o : sh.objects)
        if (o.kind == Kind::Device && o.owner == owner) return o.lifetime;
    return 0;
}

void drop(u64 owner) {
    if (!win32k::session_has(win32k::SLOT_DEVICES)) return;
    std::vector<State> publish;
    {
        Shared& sh = shared();
        ke::Guard g;
        remove_devices(sh, [&](const Object& o) { return o.owner == owner && !o.lifetime; }, publish);
        for (Object& o : sh.objects)
            if (o.owner == owner) o.owner = 0;
    }
    after(publish);
}

NTSTATUS register_interface(u64 owner, const Guid& cls, const std::u16string& reference, bool enabled, std::vector<Property> properties, std::u16string& path) {
    std::vector<State> publish;
    {
        Shared& sh = shared();
        ke::Guard g;
        auto dev = std::find_if(sh.objects.begin(), sh.objects.end(), [&](const Object& o) { return o.kind == Kind::Device && o.owner == owner; });
        if (dev == sh.objects.end()) return st::NOT_FOUND;
        path = text(dev->id);
        std::replace(path.begin(), path.end(), u'\\', u'#');
        path = u"\\\\?\\" + path + u'#' + widen(to_text(cls)) + (reference.empty() ? u"" : u"\\" + reference);
        if (Object* old = look_up(sh, Kind::Interface, path)) {
            if (NTSTATUS s = put(sh, *old, properties); !nt_success(s)) return s;
            if (std::exchange(old->enabled, enabled) != enabled) tell_interface(sh, *old, enabled, publish);
        } else {
            Object o;
            o.kind = Kind::Interface;
            o.id.assign(path.begin(), path.end()), o.device = dev->id, o.cls = cls, o.reference.assign(reference.begin(), reference.end());
            o.enabled = enabled, o.owner = owner, o.pid = dev->pid;
            if (NTSTATUS s = add(sh, std::move(o), properties); !nt_success(s)) return s;
            if (enabled) tell_interface(sh, sh.objects.back(), true, publish);
        }
    }
    after(publish);
    return st::SUCCESS;
}

NTSTATUS enable_interface(u64 owner, const std::u16string& path, bool on) {
    std::vector<State> publish;
    {
        Shared& sh = shared();
        ke::Guard g;
        Object* o = look_up(sh, Kind::Interface, path);
        if (!o || o->owner != owner) return st::OBJECT_NAME_NOT_FOUND;
        if (o->enabled == on) return st::SUCCESS;
        o->enabled = on, o->change = ++sh.change;
        tell_interface(sh, *o, on, publish);
    }
    after(publish);
    return st::SUCCESS;
}

NTSTATUS set_interface_properties(u64 owner, const std::u16string& path, const std::vector<Property>& p) {
    NTSTATUS s;
    {
        Shared& sh = shared();
        ke::Guard g;
        Object* o = look_up(sh, Kind::Interface, path);
        if (!o || o->owner != owner) return st::OBJECT_NAME_NOT_FOUND;
        s = put(sh, *o, p);
    }
    after({});
    return s;
}

NTSTATUS set_device_properties(u64 owner, const std::vector<Property>& p) {
    NTSTATUS s = st::NOT_FOUND;
    {
        Shared& sh = shared();
        ke::Guard g;
        for (Object& o : sh.objects)
            if (o.kind == Kind::Device && o.owner == owner) s = put(sh, o, p);
    }
    after({});
    return s;
}

bool exists(Kind kind, const std::u16string& id) {
    Shared& sh = shared();
    ke::Guard g;
    return look_up(sh, kind, id);
}

std::u16string interfaces(const Guid& cls, const std::u16string& device, bool present) {
    std::u16string names;
    Shared& sh = shared();
    ke::Guard g;
    for (const Object& o : sh.objects)
        if (o.kind == Kind::Interface && o.cls == cls && (o.enabled || !present) && (device.empty() || same_name(o.device, device))) names += text(o.id) + u'\0';
    return names;
}

std::optional<Property> property(Kind kind, const std::u16string& id, const Key& key) {
    Shared& sh = shared();
    ke::Guard g;
    const Object* o = look_up(sh, kind, id);
    return o ? get(*o, key) : std::nullopt;
}

std::vector<Key> keys(Kind kind, const std::u16string& id) {
    std::vector<Key> all;
    Shared& sh = shared();
    ke::Guard g;
    if (const Object* o = look_up(sh, kind, id)) {
        for (const Stored& s : o->properties) all.push_back(s.key);
        for (const Property& p : own_properties(*o))
            if (std::find(all.begin(), all.end(), p.key) == all.end()) all.push_back(p.key);
    }
    return all;
}

bool set_property(Kind kind, const std::u16string& id, const Property& p) {
    {
        Shared& sh = shared();
        ke::Guard g;
        Object* o = look_up(sh, kind, id);
        if (!o || !nt_success(put(sh, *o, {p}))) return false;
    }
    after({});
    return true;
}

std::vector<Found> find(Kind kind, const std::vector<std::u16string>& ids, const std::vector<Condition>& conditions, const std::vector<Key>& wanted, bool all) {
    std::vector<Found> found;
    Shared& sh = shared();
    ke::Guard g;
    for (const Object& o : sh.objects) {
        size_t at = 0;
        if (o.kind != kind || (!ids.empty() && std::none_of(ids.begin(), ids.end(), [&](const auto& id) { return same_name(o.id, id); })) ||
            !matches(o, conditions, at, 0, false))
            continue;
        Found f{text(o.id), o.change, {}};
        if (all) {
            for (const Stored& s : o.properties) f.properties.push_back({s.key, s.type, {s.data.begin(), s.data.end()}});
            for (Property& p : own_properties(o))
                if (std::none_of(f.properties.begin(), f.properties.end(), [&](const Property& q) { return q.key == p.key; })) f.properties.push_back(std::move(p));
        } else {
            for (const Key& k : wanted) f.properties.push_back(get(o, k).value_or(Property{k, 0, {}}));
        }
        found.push_back(std::move(f));
    }
    return found;
}

u64 changes() {
    Shared& sh = shared();
    ke::Guard g;
    return sh.change;
}

void watch_changes() {
    static std::once_flag once;
    std::call_once(once, [] {
        // From here on, not from the thread's first step: the caller looks at what there is as soon as this returns.
        std::thread([&sh = shared(), seq = u32{shared().changed.seq}]() mutable {
            for (;;) {
                sh.changed.wait(seq, 3'600'000);
                seq = sh.changed.seq;
                retry_io();
            }
        }).detach();
    });
}

// cfgmgr32 ignores what it hears before it has put down that it subscribed, which it does when the request and one more
// call have returned; nothing says when. So a notice that waits from the start is announced until it has been fetched.
static void announce_until_fetched(u64 id) {
    std::thread([id] {
        for (int i = 0; i < 300; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            State s;
            {
                Shared& sh = shared();
                ke::Guard g;
                auto at = std::find_if(sh.subscriptions.begin(), sh.subscriptions.end(), [&](const Subscription& x) { return x.id == id; });
                if (at == sh.subscriptions.end() || at->notices.empty()) return;
                s = {at->state, waiting(*at)};
            }
            publish_wnf(s.name, &s.bytes, 4);
        }
        PN_INFO("[pnp] this process did not fetch in 30 s what it wanted to hear of devices");
    }).detach();
}

u64 subscribe(const Filter& f, u64& state_name) {
    Shared& sh = shared();
    state_name = temporary_wnf_name();
    std::vector<State> publish;
    u64 id = 0;
    const char* full = nullptr;
    {
        ke::Guard g;
        const auto mine = std::count_if(sh.subscriptions.begin(), sh.subscriptions.end(), [](const Subscription& s) { return s.pid == process().pid; });
        if (static_cast<size_t>(mine) >= kMaxOfProcess) full = "this process";
        if (sh.subscriptions.size() >= kMaxSubscriptions) full = "the session";
        if (!full) {
            Subscription s;
            s.id = id = sh.next++, s.pid = process().pid, s.state = state_name;
            s.flags = f.flags, s.type = f.type, s.cls = f.cls, s.device.assign(f.device.begin(), f.device.end());
            for (const Object& o : sh.objects)
                if (o.late && o.kind == Kind::Interface && s.type == 0 && s.cls == o.cls) queue(s, notice({.of_interface = kArrival}, &o.cls, o.id), publish);
            sh.subscriptions.push_back(std::move(s));
        }
    }
    if (full) {
        PN_REFUSED("[pnp] %s wants to hear of devices too often: no room for more", full);
        forget_wnf(state_name);
        return 0;
    }
    if (!publish.empty()) announce_until_fetched(id);
    return id;
}

void unsubscribe(u64 id) {
    u64 state = 0;
    {
        Shared& sh = shared();
        ke::Guard g;
        std::erase_if(sh.subscriptions, [&](const Subscription& s) { return s.id == id && (state = s.state, true); });
    }
    if (state) forget_wnf(state);
}

bool take_notices(u64 id, u32 room, std::vector<u8>& out) {
    State left{};
    {
        Shared& sh = shared();
        ke::Guard g;
        auto s = std::find_if(sh.subscriptions.begin(), sh.subscriptions.end(), [&](const Subscription& x) { return x.id == id; });
        out.assign(4, 0);
        if (s == sh.subscriptions.end() || s->notices.empty()) return true;
        u32 n = 0;
        for (const auto& one : s->notices) {
            if (out.size() + one.size() > room) break;
            out.insert(out.end(), one.begin(), one.end());
            ++n;
        }
        if (!n) return false;
        std::memcpy(out.data(), &n, 4);
        s->notices.erase(s->notices.begin(), s->notices.begin() + n);
        if (!s->notices.empty()) left = {s->state, waiting(*s)};
    }
    if (left.name) publish_wnf(left.name, &left.bytes, 4);
    return true;
}

}  // namespace pn::devices
