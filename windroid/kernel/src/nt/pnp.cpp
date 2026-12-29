// The Plug and Play manager's devices, \\Device\\DeviceApi\\…, to which cfgmgr32 and devobj send their requests.
//
// The devices are the disk (nt/disk.cpp), the monitor (win32k/panel.cpp), the phone's touch screen (win32k/rim.cpp), and
// what the store has (devices.cpp): the sound device and what programs make themselves. Of the first three only the
// interfaces are listed; what else is asked about them fails.
//
// The layouts are those of cfgmgr32 10.0.15254, from its code and from the type tables that it marshals with.
#include <algorithm>
#include <cstring>

#include "../file.hpp"
#include "../fs.hpp"
#include "../log.hpp"
#include "../object.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "../win32k/panel.hpp"
#include "../win32k/rim.hpp"
#include "afd.hpp"
#include "camera.hpp"
#include "devices.hpp"
#include "ndis.hpp"
#include "token.hpp"

namespace pn {

using namespace devices;

bool devices::may_change_devices(const char* what) {
    auto who = effective_token();
    if (who->account != Account::User && !only_identifies()) return true;
    PN_REFUSED("[pnp] %s: refused, as the user may not", what);
    return false;
}

// ---- requests about devices and interfaces ----------------------------------------------------

// The names of a class' interfaces, each with its zero.
static std::u16string disk_names() { return u"\\\\?\\" + std::u16string(kDiskInterface) + u'\0'; }
static std::u16string monitor_names() { return win32k::kMonitorInterface + std::u16string(1, u'\0'); }
static std::u16string hid_names() { return win32k::has_touch_screen() ? win32k::kTouchInterface + std::u16string(1, u'\0') : u""; }
static std::u16string ril_names() { return u"\\\\?\\PntRil" + std::u16string(1, u'\0'); }
static std::u16string volume_names() {
    std::u16string names;
    for (auto& v : volumes())
        if (v.size) names += u"\\\\?\\" + v.interface_name() + u'\0';
    return names;
}

static constexpr struct {
    u8 guid[16];
    std::u16string (*names)();
} kClasses[] = {
    {{0x07, 0x63, 0xf5, 0x53, 0xbf, 0xb6, 0xd0, 0x11, 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}, disk_names},
    {{0x0d, 0x63, 0xf5, 0x53, 0xbf, 0xb6, 0xd0, 0x11, 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}, volume_names},
    {{0x5f, 0x7b, 0xf0, 0xe6, 0x97, 0xee, 0x90, 0x4a, 0xb0, 0x76, 0x33, 0xf5, 0x7b, 0xf4, 0xea, 0xa7}, monitor_names},
    {{0xb2, 0x55, 0x1e, 0x4d, 0x6f, 0xf1, 0xcf, 0x11, 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30}, hid_names},
    {{0x28, 0x06, 0xca, 0x47, 0xc1, 0x71, 0xe1, 0x4b, 0x8f, 0xfb, 0x50, 0x32, 0x01, 0xfe, 0xad, 0x27}, ril_names},
};

// A name that a request points to: `bytes` with the final zero.
static bool name_at(u64 at, u32 bytes, std::u16string& name) {
    name.clear();
    if (!at || !bytes) return true;
    if (bytes > 0x1000 || (at & 1) || !AddressSpace::get().readable(at, bytes)) return false;
    name.resize(bytes / 2);
    std::memcpy(name.data(), gp<void>(at), name.size() * 2);
    name.resize(std::min(name.find(u'\0'), name.size()));
    return true;
}

// Every answer begins {u32 0, NTSTATUS, u32, u32}; what a request asks for follows.
static NTSTATUS answer(u64 out, u32 out_len, u64& info, NTSTATUS s, u32 a = 0, u32 b = 0, const void* data = nullptr, u32 bytes = 0) {
    const u32 head[4] = {0, static_cast<u32>(s), a, b};
    info = std::min<u32>(out_len, sizeof head);
    std::memcpy(gp<void>(out), head, info);
    if (nt_success(s) && bytes && out_len >= sizeof head + bytes) {
        std::memcpy(gp<void>(out + sizeof head), data, bytes);
        info += bytes;
    }
    return st::SUCCESS;
}

// Reads a request from a copy. Those of 32-bit programs have the same fields with pointers of 4 bytes, and no padding
// for them; `wide` tells which it is.
struct Fields {
    u8 copy[0x48]{};
    u32 at = 0;
    bool wide;

    Fields(u64 in, u32 size, bool w) : wide(w) { std::memcpy(copy, gp<void>(in), std::min<u32>(size, sizeof copy)); }
    void take(void* to, u32 n) { std::memcpy(to, copy + at, n), at += n; }
    u32 number() {
        u32 v;
        return take(&v, 4), v;
    }
    u64 pointer() {
        if (!wide) return number();
        u64 v;
        at = (at + 7) & ~7u;
        return take(&v, 8), v;
    }
};

// {u32 size, u32 flags, GUID class, pointer to a device's id, u32 its bytes, u32 size of the answer's head}
// -> {u32, NTSTATUS, u32 bytes, u32, names}. An answer that does not fit says how long the names are. The head counts
// for 0x14 bytes, with one name's first character and padding: who only wants to know the length has room for that.
constexpr u32 kPresent = 0x10000;

static NTSTATUS interface_list(u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    if (in_len < 0x24 || out_len < 12) return st::INVALID_PARAMETER;
    Fields f(in, in_len, in_len >= 0x28);
    f.number();
    const u32 flags = f.number();
    Guid cls;
    f.take(cls.b, 16);
    const u64 id_at = f.pointer();
    std::u16string names, device;
    if (!name_at(id_at, f.number(), device)) return st::INVALID_PARAMETER;
    for (auto& known : kClasses)
        if (!std::memcmp(cls.b, known.guid, 16)) names = known.names();
    const std::u16string made = interfaces(cls, device, flags & kPresent);
    if (!made.empty()) PN_INFO("[pnp] a list of interfaces has %s", narrow(made.substr(0, made.find(u'\0'))).c_str());
    names += made;
    // Two zeros at least: cfgmgr32 calls a buffer for a single one too small, and its callers would try for ever.
    names.append(names.empty() ? 2 : 1, u'\0');
    const u32 bytes = static_cast<u32>(names.size() * 2);
    return answer(out, out_len, info, out_len >= 0x14 + bytes ? st::SUCCESS : st::BUFFER_TOO_SMALL, bytes, 0, names.data(), bytes);
}

constexpr Guid kDeviceSet = guid("a45c254e-df1c-4efd-8020-67d146a850e0");
constexpr Key kClassGuid = {kDeviceSet, 10}, kDriver = {kDeviceSet, 11};

// A property as text, a GUID as it is written in the registry. Programs, too, set properties, of any length.
static std::u16string text_of(const Property& p) {
    if (p.type == kTypeString) return {reinterpret_cast<const char16_t*>(p.data.data()), std::max<size_t>(p.data.size() / 2, 1) - 1};
    if (p.type != kTypeGuid || p.data.size() < 16) return {};
    char t[40];
    const u8* g = p.data.data();
    std::snprintf(t, sizeof t, "{%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x}", g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6],
                  g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    return widen(t);
}
static bool same_text(const std::u16string& a, const std::u16string& b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](char16_t x, char16_t y) { return towlower(x) == towlower(y); });
}

// {u32 size, u32 flags, pointer to a filter, u32 its bytes, u32 size of the answer's head}; the answer is that of
// interface_list. The flags are those of CM_Get_Device_ID_List: which devices the filter names.
static NTSTATUS device_list(u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    constexpr u32 kEnumerator = 1, kClass = 0x80;
    if (in_len < 0x14 || out_len < 12) return st::INVALID_PARAMETER;
    Fields f(in, in_len, in_len >= 0x18);
    f.number();
    const u32 by = f.number() & 0xFFFF;
    const u64 filter_at = f.pointer();
    std::u16string names, filter;
    if (!name_at(filter_at, f.number(), filter)) return st::INVALID_PARAMETER;
    for (const Found& d : find(Kind::Device, {}, {}, {kClassGuid}, false)) {
        const bool wanted = by == 0 ? true : by == kClass ? same_text(text_of(d.properties[0]), filter) : by == kEnumerator && same_text(d.id.substr(0, filter.size() + 1), filter + u'\\');
        if (wanted) names += d.id + u'\0';
    }
    names.append(names.empty() ? 2 : 1, u'\0');
    const u32 bytes = static_cast<u32>(names.size() * 2);
    return answer(out, out_len, info, out_len >= 0x14 + bytes ? st::SUCCESS : st::BUFFER_TOO_SMALL, bytes, 0, names.data(), bytes);
}

// The others begin {u32 size, u32 flags, u32 what the name is of, pointer to it, u32 its bytes}; those about a property
// go on {its key, u32 type, pointer to the data, u32 its bytes}.
constexpr u32 kDeviceName = 1, kInterfaceName = 4;

// {u32 size, u32 flags, GUID class, pointer to an interface's name, u32 its bytes, u32 size of the answer's head}
// -> {u32, NTSTATUS, u32 bytes, u32, name}: the interface of the same device in another class.
static NTSTATUS interface_alias(u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    if (in_len < 0x24 || out_len < 12) return st::INVALID_PARAMETER;
    Fields f(in, in_len, in_len >= 0x28);
    f.number(), f.number();
    Guid cls;
    f.take(cls.b, 16);
    const u64 name_is = f.pointer();
    std::u16string name;
    if (!name_at(name_is, f.number(), name)) return st::INVALID_PARAMETER;
    constexpr Key kDeviceOf = {guid("78c34fc8-104a-4aca-9ea4-524d52996e57"), 256};
    const auto device = property(Kind::Interface, name, kDeviceOf);
    const size_t brace = name.rfind(u'{');
    if (!device || brace == name.npos) return answer(out, out_len, info, st::OBJECT_NAME_NOT_FOUND);
    std::u16string alias = name.substr(0, brace) + widen(to_text(cls)) + name.substr(std::min(name.size(), brace + 38));
    if (!exists(Kind::Interface, alias)) return answer(out, out_len, info, st::OBJECT_NAME_NOT_FOUND);
    alias.push_back(u'\0');
    const u32 bytes = static_cast<u32>(alias.size() * 2);
    return answer(out, out_len, info, out_len >= 0x14 + bytes ? st::SUCCESS : st::BUFFER_TOO_SMALL, bytes, 0, alias.data(), bytes);
}

// {u32 size, u32 flags, u32 what the name is of, pointer to it, u32 its bytes, u32 access, u32 1 if it has to be there,
// u32, u32 size of the answer's head} -> {u32, NTSTATUS, s32 the key's handle}: what is written about an interface. Only
// the cameras have something. (cfgmgr32: CM_Open_Device_Interface_Key)
static NTSTATUS open_interface_key(u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    if (in_len < 0x20 || out_len < 12) return st::INVALID_PARAMETER;
    Fields f(in, in_len, in_len >= 0x30);
    f.number(), f.number();
    const u32 what = f.number();
    const u64 name_is = f.pointer();
    std::u16string name;
    if (!name_at(name_is, f.number(), name)) return st::INVALID_PARAMETER;
    const u32 access = f.number();
    u64 key = 0;
    NTSTATUS s = st::OBJECT_NAME_NOT_FOUND;
    if (what == kInterfaceName && exists(Kind::Interface, name)) s = open_key_handle(interface_key(name), access, key);
    PN_TRACE("    key of %s -> %08x", narrow(name).c_str(), s);
    return answer(out, out_len, info, s, static_cast<u32>(key));
}

NTSTATUS cm_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    constexpr u32 kInterfaceList = 0x470807, kKeys = 0x47080F, kGet = 0x470813, kSet = 0x470817, kStatus = 0x470827, kAlias = 0x47083F, kValidate = 0x470843, kOpenKey = 0x470853;
    constexpr u32 kDeviceList = 0x470803, kRegistryProperty = 0x47081B, kKey = 0x47085B;
    constexpr u32 kDriverLoaded = 2, kStarted = 8;
    if (code == kInterfaceList) return interface_list(in, in_len, out, out_len, info);
    if (code == kDeviceList) return device_list(in, in_len, out, out_len, info);
    if (code == kAlias) return interface_alias(in, in_len, out, out_len, info);
    if (code == kOpenKey) return open_interface_key(in, in_len, out, out_len, info);
    const bool of_property = code == kGet || code == kSet;
    const u32 narrow_size = of_property ? 0x38 : code == kRegistryProperty ? 0x28 : code == kKey ? 0x24 : 0x1C;
    const u32 wide_size = of_property ? 0x48 : code == kRegistryProperty ? 0x38 : code == kKey ? 0x30 : 0x28;
    Fields f(in, in_len >= narrow_size && out_len >= 8 ? in_len : 0, in_len >= wide_size);  // else: about nothing
    std::u16string name;
    f.number(), f.number();
    const u32 what = f.number();
    const u64 name_is = f.pointer();
    const Kind kind = what == kInterfaceName ? Kind::Interface : Kind::Device;
    const bool ours = (what == kDeviceName || what == kInterfaceName) && name_at(name_is, f.number(), name) && exists(kind, name);
    if (ours && code == kValidate) return answer(out, out_len, info, st::SUCCESS);
    if (ours && code == kStatus && kind == Kind::Device) return answer(out, out_len, info, st::SUCCESS, kDriverLoaded | kStarted, 0);
    if (ours && code == kKeys) {  // cfgmgr32 looks at the length itself when they do not fit, and calls that a small buffer
        const std::vector<Key> all = keys(kind, name);
        const u32 bytes = static_cast<u32>(all.size() * sizeof(Key));
        return answer(out, out_len, info, st::SUCCESS, bytes, 0, all.data(), bytes);
    }
    if (ours && code == kRegistryProperty && kind == Kind::Device) {  // CM_DRP_...: {u32 which}; they are the properties of the first set
        auto have = property(kind, name, {kDeviceSet, f.number() + 1});
        if (!have) return answer(out, out_len, info, st::NOT_FOUND);
        const std::u16string as_text = text_of(*have);
        const bool is_text = have->type == kTypeString || have->type == kTypeGuid;
        const u32 bytes = static_cast<u32>(is_text ? as_text.size() * 2 + 2 : have->data.size());
        constexpr u32 kSz = 1, kBinary = 3, kDword = 4, kMultiSz = 7;
        const u32 type = is_text ? kSz : have->type == kTypeUint32 ? kDword : have->type == kTypeStringList ? kMultiSz : kBinary;
        return answer(out, out_len, info, out_len >= 0x14 + bytes ? st::SUCCESS : st::BUFFER_TOO_SMALL, bytes, type,
                      is_text ? static_cast<const void*>(as_text.c_str()) : have->data.data(), bytes);
    }
    if (ours && code == kKey && kind == Kind::Device && in_len >= 8 && (gp<u32>(in)[1] & 0xF) == 2) {  // {u32 access}: the driver's
        auto driver = property(kind, name, kDriver);
        std::shared_ptr<Object> key = driver ? adapter_key(text_of(*driver)) : nullptr;
        if (!key) return answer(out, out_len, info, st::OBJECT_NAME_NOT_FOUND);
        constexpr u32 kKeyRead = 0x20019;
        return answer(out, out_len, info, st::SUCCESS, static_cast<u32>(handles().insert(key, kKeyRead)));
    }
    if (ours && of_property) {
        Property p;
        f.take(&p.key, sizeof p.key);
        if (code == kGet) {
            auto have = property(kind, name, p.key);
            if (!have) return answer(out, out_len, info, st::NOT_FOUND);
            const u32 bytes = static_cast<u32>(have->data.size());
            return answer(out, out_len, info, out_len >= 0x14 + bytes ? st::SUCCESS : st::BUFFER_TOO_SMALL, bytes, have->type, have->data.data(), bytes);
        }
        p.type = f.number();
        const u64 data = f.pointer();
        const u32 bytes = f.number();
        if (!may_change_devices("a property of a device")) return answer(out, out_len, info, st::ACCESS_DENIED);
        if (bytes > 0x10000 || (bytes && !AddressSpace::get().readable(data, bytes))) return st::INVALID_PARAMETER;
        if (bytes) p.data.assign(gp<u8>(data), gp<u8>(data) + bytes);
        return answer(out, out_len, info, set_property(kind, name, p) ? st::SUCCESS : st::OBJECT_NAME_NOT_FOUND);
    }
    PN_REFUSED("[pnp] request 0x%x about %s not supported", code, name.empty() ? "nothing we have" : narrow(name).c_str());
    return st::INVALID_DEVICE_REQUEST;
}

// ---- what programs marshal ----------------------------------------------------------------------
//
// NDR, as MesEncodeDynBufferHandleCreate makes it: {01 10 08 00, CC CC CC CC}, and for each thing {u32 its bytes, u32 0} and those.
// A structure has its pointers as numbers, 0 for none; what they point to follows after it, in their order.

// Reads from a copy, never past its end; `ok` stays false once something did not fit.
struct Reader {
    std::vector<u8> bytes;
    size_t at = 0x10;
    bool ok;

    Reader(u64 in, u32 len) : ok(len > 0x10 && len <= 0x40000) {
        if (ok) bytes.assign(gp<u8>(in), gp<u8>(in) + len);
    }
    bool take(void* to, size_t n) {
        at = (at + 3) & ~size_t{3};
        if (!ok || at > bytes.size() || n > bytes.size() - at) return ok = false;
        std::memcpy(to, bytes.data() + at, n);
        at += n;
        return true;
    }
    u32 number() {
        u32 v = 0;
        take(&v, 4);
        return v;
    }
    Guid guid() {
        Guid g;
        take(g.b, 16);
        return g;
    }
    std::vector<u8> block(size_t each) {  // {u32 how many, those}
        const u32 n = number();
        std::vector<u8> v;
        if (n > bytes.size() / each) ok = false;
        if (ok) v.resize(n * each), take(v.data(), v.size());
        return v;
    }
    std::u16string string() {  // {u32 room, u32 0, u32 characters with the zero, those}
        const u32 room = number(), skipped = number(), n = number();
        std::u16string s;
        if (skipped || !n || n > room || n > bytes.size() / 2) ok = false;
        if (ok) s.resize(n), take(s.data(), n * 2);
        s.resize(std::min(s.find(u'\0'), s.size()));
        return s;
    }
    std::vector<std::u16string> strings() {  // a block of characters: strings with their zeros, and one more
        const std::vector<u8> b = block(2);
        std::u16string all(b.size() / 2, 0);
        std::memcpy(all.data(), b.data(), b.size());
        std::vector<std::u16string> v;
        for (size_t i = 0; i < all.size() && all[i]; i += v.back().size() + 1) v.push_back(all.substr(i, std::min(all.find(u'\0', i), all.size()) - i));
        return v;
    }
    // {DEVPROPKEY, u32 store, pointer to a language}; the language's text follows after all of them.
    Key key(std::vector<bool>& languages) {
        Key k;
        k.set = guid(), k.id = number();
        number();  // the user's own or the system's: there is one user
        languages.push_back(number());
        return k;
    }
    std::vector<Key> keys() {
        std::vector<Key> v;
        std::vector<bool> languages;
        for (u32 n = number(); ok && n; --n) v.push_back(key(languages));
        for (bool has : languages) if (has) string();
        return v;
    }
    std::vector<Condition> properties(bool with_operator) {
        std::vector<Condition> v;
        std::vector<bool> languages, data;
        for (u32 n = number(); ok && n; --n) {
            Condition c;
            if (with_operator) c.op = number();
            c.with.key = key(languages);
            c.with.type = number();
            number();  // how long the data is; it says so itself
            data.push_back(number());
            v.push_back(std::move(c));
        }
        for (size_t i = 0; ok && i < v.size(); ++i) {
            if (languages[i]) string();
            if (data[i]) v[i].with.data = block(1);
        }
        return v;
    }
};

static std::vector<Property> only_properties(std::vector<Condition>&& all) {
    std::vector<Property> v;
    for (Condition& c : all) v.push_back(std::move(c.with));
    return v;
}

struct Writer {
    std::vector<u8> bytes;

    void put(const void* p, size_t n) {
        while (bytes.size() & 3) bytes.push_back(0);
        bytes.insert(bytes.end(), static_cast<const u8*>(p), static_cast<const u8*>(p) + n);
    }
    void number(u32 v) { put(&v, 4); }
    void string(const std::u16string& s) {
        const u32 n = static_cast<u32>(s.size() + 1);
        number(n), number(0), number(n);
        put(s.c_str(), n * 2);
    }
    std::vector<u8> finish() {  // with its own head; the common one stands once before all
        while (bytes.size() & 7) bytes.push_back(0);
        const u32 head[2] = {static_cast<u32>(bytes.size()), 0};
        bytes.insert(bytes.begin(), reinterpret_cast<const u8*>(head), reinterpret_cast<const u8*>(head + 2));
        return std::move(bytes);
    }
};

// ---- software devices ---------------------------------------------------------------------------
//
// \Device\DeviceApi\SwDevice, behind SwDeviceCreate: a program's own device, which lives as long as the program holds
// the handle, or if it says so as long as the session.

struct SoftwareDevice {
    u64 owner = new_owner();
    std::u16string id;
    ~SoftwareDevice() { drop(owner); }
};

constexpr Guid kDeviceNames = guid("a45c254e-df1c-4efd-8020-67d146a850e0");
constexpr Key kDescription = {kDeviceNames, 2}, kHardwareIds = {kDeviceNames, 3}, kCompatibleIds = {kDeviceNames, 4}, kLocation = {kDeviceNames, 15};
constexpr Key kContainer = {guid("8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c"), 2};

static Property characters(const Key& k, u32 type, const std::u16string& s) {
    Property p{k, type, std::vector<u8>(s.size() * 2 + 2)};
    std::memcpy(p.data.data(), s.data(), s.size() * 2);
    return p;
}

static NTSTATUS create_device(SoftwareDevice& dev, Reader& r) {
    r.number();
    const bool has_enumerator = r.number(), has_parent = r.number(), has_name = r.number();
    r.number();
    const bool has_hardware = r.number();
    r.number();
    const bool has_compatible = r.number(), has_container = r.number();
    r.number();  // what it can do: removable, without a user interface, no display in the control panel, driver required
    const bool has_description = r.number(), has_location = r.number();
    r.number();
    const bool has_security = r.number();
    r.number();
    const bool has_properties = r.number();
    if (!r.ok || !has_enumerator || !has_parent || !has_name) return st::INVALID_PARAMETER;
    const std::u16string enumerator = r.string(), parent = r.string(), name = r.string();
    std::vector<Property> all;
    auto list = [&](const Key& k) {
        std::u16string s;
        for (const auto& one : r.strings()) s += one + u'\0';
        all.push_back(characters(k, kTypeStringList, s));
    };
    if (has_hardware) list(kHardwareIds);
    if (has_compatible) list(kCompatibleIds);
    if (has_container) {
        const Guid g = r.guid();
        all.push_back({kContainer, kTypeGuid, {g.b, g.b + 16}});
    }
    if (has_description) all.push_back(characters(kDescription, kTypeString, r.string()));
    if (has_location) all.push_back(characters(kLocation, kTypeString, r.string()));
    if (has_security) r.block(1);  // nobody opens such a device
    if (has_properties)
        for (Property& p : only_properties(r.properties(false))) all.push_back(std::move(p));
    if (!r.ok || enumerator.empty() || name.empty()) return st::INVALID_PARAMETER;
    dev.id = u"SWD\\" + enumerator + u'\\' + name;
    const NTSTATUS s = create(dev.owner, dev.id, parent, std::move(all));
    if (nt_success(s)) PN_INFO("[pnp] software device %s below %s", narrow(dev.id).c_str(), narrow(parent).c_str());
    return s;
}

static NTSTATUS give_name(const std::u16string& name, u64 out, u32 out_len, u64& info) {
    const u32 bytes = static_cast<u32>(name.size() * 2 + 2);
    if (out_len < bytes) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(out), name.c_str(), bytes);
    info = bytes;
    return st::SUCCESS;
}

NTSTATUS software_device_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    auto dev = std::static_pointer_cast<SoftwareDevice>(f.state);
    if (code == 0x470400 && !dev) {
        if (!may_change_devices("a software device")) return st::ACCESS_DENIED;
        Reader r(in, in_len);
        dev = std::make_shared<SoftwareDevice>();
        NTSTATUS s = create_device(*dev, r);
        if (nt_success(s)) s = give_name(dev->id, out, out_len, info);
        if (nt_success(s)) f.state = dev;
        return s;
    }
    if (code == 0x470404 && dev) {  // {u32 how many, pointer to properties}
        Reader r(in, in_len);
        r.number(), r.number();
        if (!r.number()) return r.ok ? st::SUCCESS : st::INVALID_PARAMETER;
        const std::vector<Property> all = only_properties(r.properties(false));
        return r.ok ? set_device_properties(dev->owner, all) : st::INVALID_PARAMETER;
    }
    if (code == 0x470408 && dev) {  // {pointers to class and reference string, u32 how many, pointer to properties, u32 enabled}
        Reader r(in, in_len);
        r.number();
        const bool has_class = r.number(), has_reference = r.number();
        r.number();
        const bool has_properties = r.number(), enabled = r.number();
        const Guid cls = has_class ? r.guid() : Guid{};
        const std::u16string reference = has_reference ? r.string() : u"";
        std::vector<Property> all;
        if (has_properties) all = only_properties(r.properties(false));
        if (!r.ok || !has_class) return st::INVALID_PARAMETER;
        std::u16string path;
        const NTSTATUS s = register_interface(dev->owner, cls, reference, enabled, std::move(all), path);
        if (nt_success(s)) PN_INFO("[pnp] interface %s, %s", narrow(path).c_str(), enabled ? "enabled" : "disabled");
        return nt_success(s) ? give_name(path, out, out_len, info) : s;
    }
    if (code == 0x47040C && dev) {  // {pointer to the interface's path, u32 enabled}
        Reader r(in, in_len);
        r.number(), r.number();
        const bool on = r.number();
        const std::u16string path = r.string();
        return r.ok ? enable_interface(dev->owner, path, on) : st::INVALID_PARAMETER;
    }
    if (code == 0x470410 && dev) {  // {pointer to the interface's path, u32 how many, pointer to properties}
        Reader r(in, in_len);
        r.number(), r.number(), r.number();
        const bool has_properties = r.number();
        const std::u16string path = r.string();
        std::vector<Property> all;
        if (has_properties) all = only_properties(r.properties(false));
        return r.ok ? set_interface_properties(dev->owner, path, all) : st::INVALID_PARAMETER;
    }
    if (code == 0x470414 && dev && in_len >= 4) return set_lifetime(dev->owner, *gp<u32>(in));
    if (code == 0x470418 && dev && out_len >= 4) {
        *gp<u32>(out) = lifetime(dev->owner);
        info = 4;
        return st::SUCCESS;
    }
    PN_REFUSED("[pnp] request 0x%x for software device %s not supported", code, dev ? narrow(dev->id).c_str() : "(none)");
    return st::INVALID_DEVICE_REQUEST;
}

// ---- queries for devices ------------------------------------------------------------------------
//
// \Device\DeviceApi\Dev\Query, behind DevCreateObjectQuery and DevGetObjects, with which programs ask for devices, their
// interfaces and what else there is of the kind, and hear of those that come and go. They find what the store has; of
// containers, classes and paired devices there is nothing, and a query says so at once. It stays open either way.
//
// 0x470000 with the query begins, 0x470004 fetches what is new. Both are answered with {u32 the request to send next,
// u32 the room that one should have, u64 0}, the common head of NDR, and as many DEV_QUERY_RESULT_ACTION_DATA as fit.

constexpr u32 kBeginQuery = 0x470000, kNextResults = 0x470004, kQueryHead = 0x10, kUsualRoom = 0x400;
constexpr u32 kStateChange = 0, kAdded = 1, kUpdated = 2, kRemoved = 3;  // DEV_QUERY_RESULT_ACTION
constexpr u32 kEnumerated = 1;                                           // DEV_QUERY_STATE

struct DeviceQuery {
    std::mutex mu;
    u32 kind = 0;
    bool updates = false, all_properties = false;
    std::vector<std::u16string> ids;
    std::vector<Condition> conditions;
    std::vector<Key> wanted;
    std::vector<std::pair<std::u16string, u64>> known;  // what it has been told of, and in which state
    std::vector<std::vector<u8>> results;               // that it has not fetched yet

    bool has_store() const { return kind == static_cast<u32>(Kind::Interface) || kind == static_cast<u32>(Kind::Device); }
    void look();
    // Whether something was put there.
    bool fetch(u64 out, u32 out_len, u64& info);
};

static std::vector<u8> result(u32 action, u32 kind, const std::u16string& id, const std::vector<Property>& properties) {
    Writer w;
    const u32 n = static_cast<u32>(properties.size());
    for (u32 v : {0x20000u, action, action, kind, 0x20004u, n, n ? 0x20008u : 0u}) w.number(v);
    w.string(id);
    if (!n) return w.finish();
    w.number(n);
    u32 pointer = 0x2000C;
    for (const Property& p : properties) {
        w.put(&p.key, sizeof p.key);
        const u32 size = static_cast<u32>(p.data.size());
        for (u32 v : {0u, 0u, p.type, size, size ? std::exchange(pointer, pointer + 4) : 0u}) w.number(v);
    }
    for (const Property& p : properties)
        if (!p.data.empty()) w.number(static_cast<u32>(p.data.size())), w.put(p.data.data(), p.data.size());
    return w.finish();
}

void DeviceQuery::look() {
    if (!has_store()) return;
    const std::vector<Found> found = find(static_cast<Kind>(kind), ids, conditions, wanted, all_properties);
    std::vector<std::pair<std::u16string, u64>> now;
    for (const Found& f : found) {
        auto old = std::find_if(known.begin(), known.end(), [&](const auto& k) { return k.first == f.id; });
        if (old == known.end()) results.push_back(result(kAdded, kind, f.id, f.properties));
        else if (old->second != f.change) results.push_back(result(kUpdated, kind, f.id, f.properties));
        now.emplace_back(f.id, f.change);
    }
    for (const auto& [id, change] : known)
        if (std::none_of(now.begin(), now.end(), [&](const auto& k) { return k.first == id; })) results.push_back(result(kRemoved, kind, id, {}));
    known = std::move(now);
}

bool DeviceQuery::fetch(u64 out, u32 out_len, u64& info) {
    if (results.empty()) return false;
    u32 at = kQueryHead + 8, next = kUsualRoom;
    size_t n = 0;
    for (; n < results.size() && at + results[n].size() <= out_len; ++n) {
        std::memcpy(gp<void>(out + at), results[n].data(), results[n].size());
        at += static_cast<u32>(results[n].size());
    }
    results.erase(results.begin(), results.begin() + static_cast<ptrdiff_t>(n));
    if (!results.empty()) next = std::max<u32>(next, kQueryHead + 8 + static_cast<u32>(results[0].size()));  // it comes again with that
    const u32 head[6] = {kNextResults, next, 0, 0, 0x00081001, 0xCCCCCCCC};
    info = n ? at : kQueryHead;  // the first request has room for no more
    std::memcpy(gp<void>(out), head, std::min<u64>(info, sizeof head));
    return true;
}

static NTSTATUS begin_query(DeviceQuery& q, u64 in, u32 in_len) {
    if (in_len > 0x10000) {
        PN_REFUSED("[pnp] a query for devices of %u bytes: refused, as the session would wait for it", in_len);
        return st::INVALID_PARAMETER;
    }
    Reader r(in, in_len);
    r.number();
    r.guid();  // a number of the program's for its own use
    q.kind = r.number();
    const u32 named = r.number();  // 0 no objects, 1 one, 2 several
    if (r.number() != named) return st::INVALID_PARAMETER;
    bool has_ids = false;
    if (named == 1) has_ids = r.number();
    else if (named == 2) r.number(), has_ids = r.number();
    else r.at += 1;  // an empty character stands for none
    const u32 flags = r.number();
    r.number();
    const bool has_languages = r.number();
    r.number();
    const bool has_wanted = r.number();
    r.number();
    const bool has_conditions = r.number();
    r.number();
    const bool has_more = r.number();
    if (has_ids && named == 1) q.ids = {r.string()};
    if (has_ids && named == 2) q.ids = r.strings();
    if (has_languages) r.block(2);
    if (has_wanted) q.wanted = r.keys();
    if (has_conditions) q.conditions = r.properties(true);
    // One object that has no name is none: not all of them. RuntimeBroker.exe asks so when an app wants a class of devices.
    if (!r.ok || named > 2 || (named == 1 && !has_ids)) return st::INVALID_PARAMETER;
    std::vector<Key> once;
    for (const Key& k : q.wanted)
        if (once.size() <= kMaxAsked && std::find(once.begin(), once.end(), k) == once.end()) once.push_back(k);
    q.wanted = std::move(once);
    if (q.ids.size() > kMaxNames || q.conditions.size() > kMaxAsked || q.wanted.size() > kMaxAsked) {
        PN_REFUSED("[pnp] a query for devices with %zu names, %zu conditions, %zu properties: refused, as the session would wait for it", q.ids.size(),
                   q.conditions.size(), q.wanted.size());
        return st::INVALID_PARAMETER;
    }
    if (has_more) PN_INFO("[pnp] a query for devices has further parameters, which are not looked at");
    q.updates = flags & 1, q.all_properties = flags & 2;
    return st::SUCCESS;
}

NTSTATUS device_query_ioctl(Call& c, const std::shared_ptr<File>& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len) {
    auto query = std::static_pointer_cast<DeviceQuery>(f->state);
    if (code == kBeginQuery ? !!query : !query || code != kNextResults) {
        PN_REFUSED("[pnp] request 0x%x for device queries not supported", code);
        return st::INVALID_DEVICE_REQUEST;
    }
    if (out_len < kQueryHead) return st::BUFFER_TOO_SMALL;
    if (!query) {
        query = std::make_shared<DeviceQuery>();
        if (NTSTATUS s = begin_query(*query, in, in_len); !nt_success(s)) return s;
        if (query->updates && query->has_store()) watch_changes();
        query->look();
        if (!query->results.empty()) PN_INFO("[pnp] a query with %zu conditions finds %zu", query->conditions.size(), query->results.size());
        Writer w;  // that this is all there is for now
        for (u32 v : {0x20000u, kStateChange, kStateChange, kEnumerated}) w.number(v);
        query->results.push_back(w.finish());
        f->state = query;
    }
    return submit_io(c, f, 0, [query, out, out_len](NTSTATUS& s, u64& info, NTSTATUS end) {
        s = end;
        if (end) return true;
        std::lock_guard lk(query->mu);
        if (query->results.empty() && query->updates) query->look();
        return query->fetch(out, out_len, info);
    });
}

// ---- who wants to hear of devices ---------------------------------------------------------------
//
// \Device\DeviceApi\CMNotify, behind CM_Register_Notification: 0x470800 with {the module's name, 0x208 bytes, and
// CM_NOTIFY_FILTER} is answered with the name of a state (nt/wnf.cpp), to which cfgmgr32 subscribes. When something
// comes or goes the state says how many bytes of notices wait, and it fetches them with 0x470804. 0x47080C ends it.

struct Listener {
    u64 id = 0;
    ~Listener() { if (id) unsubscribe(id); }
};

NTSTATUS cm_notify_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    constexpr u32 kRegister = 0x470800, kFetch = 0x470804, kEnd = 0x47080C, kFilterAt = 0x208, kFilterSize = 0x1A0;
    auto me = std::static_pointer_cast<Listener>(f.state);
    if (code == kRegister && !me) {
        if (in_len < kFilterAt + kFilterSize || out_len < 8) return st::INVALID_PARAMETER;
        u8 raw[kFilterSize];
        std::memcpy(raw, gp<void>(in + kFilterAt), sizeof raw);
        Filter filter;
        std::memcpy(&filter.flags, raw + 4, 4), std::memcpy(&filter.type, raw + 8, 4);
        if (filter.type == 0) std::memcpy(filter.cls.b, raw + 0x10, 16);
        if (filter.type >= 2) {
            std::u16string id((kFilterSize - 0x10) / 2, 0);
            std::memcpy(id.data(), raw + 0x10, id.size() * 2);
            filter.device = id.substr(0, id.find(u'\0'));
        }
        u64 state = 0;
        me = std::make_shared<Listener>();
        me->id = subscribe(filter, state);
        if (!me->id) return st::INSUFFICIENT_RESOURCES;
        PN_TRACE("    wants to hear of %s", filter.type == 0 ? to_text(filter.cls).c_str() : narrow(filter.device).c_str());
        f.state = me;
        std::memcpy(gp<void>(out), &state, 8);
        info = 8;
        return st::SUCCESS;
    }
    if (code == kFetch && me) {
        if (out_len < 4) return st::BUFFER_TOO_SMALL;
        std::vector<u8> notices;
        if (!take_notices(me->id, out_len, notices)) return st::BUFFER_TOO_SMALL;
        std::memcpy(gp<void>(out), notices.data(), notices.size());
        info = notices.size();
        return st::SUCCESS;
    }
    if (code == kEnd && me) {
        f.state.reset();
        return st::SUCCESS;
    }
    PN_REFUSED("[pnp] request 0x%x for news of devices not supported", code);
    return st::INVALID_DEVICE_REQUEST;
}

}  // namespace pn
