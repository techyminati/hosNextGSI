// What there is of devices: those that programs make themselves (SwDeviceCreate) and the session's own, such as sound, with
// their interfaces and properties, who wants to hear of them, and what matches a query. nt/pnp.cpp has the requests.
//
// The store is in the session's memory: a device is gone when the session ends, and most when their maker does.
#pragma once
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "../nt.hpp"
#include "../win32k/session.hpp"

namespace pn::devices {

using win32k::sstring;
using win32k::svector;

struct Guid {
    u8 b[16] = {};
    bool operator==(const Guid&) const = default;
};
consteval Guid guid(const char (&text)[37]) {  // as it is written, "a45c254e-df1c-…"
    constexpr int kPlace[16] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    Guid g;
    int n = 0;
    for (const char* p = text; *p; ++p) {
        if (*p == '-') continue;
        const int digit = *p <= '9' ? *p - '0' : *p - 'a' + 10;
        g.b[kPlace[n / 2]] |= static_cast<u8>(digit << (n & 1 ? 0 : 4));
        ++n;
    }
    if (n != 32) throw "not a GUID";
    return g;
}
struct Key {  // DEVPROPKEY
    Guid set;
    u32 id = 0;
    bool operator==(const Key&) const = default;
};

// DEVPROPTYPE
constexpr u32 kTypeUint32 = 7, kTypeGuid = 0xD, kTypeBoolean = 0x11, kTypeString = 0x12, kTypeStringList = 0x2012;

// A property as it travels; without a type it is one to remove.
struct Property {
    Key key;
    u32 type = 0;
    std::vector<u8> data;
};

enum class Kind : u32 { Interface = 1, Device = 3 };  // DEV_OBJECT_TYPE

// A query's condition (DEVPROP_FILTER_EXPRESSION); see matches().
struct Condition {
    u32 op = 0;
    Property with;
};

// What a query gets to know of an object.
struct Found {
    std::u16string id;
    u64 change = 0;  // counts up with every change of the object
    std::vector<Property> properties;
};

void host_init();  // forgets what belonged to a process that has died
// A device of the session itself, with one interface (`reference`: what its path has after the class). It stays until the
// session ends. Those who listen hear of it now, or with `late` each at the time when it asks. For the host.
void announce(const std::u16string& id, const std::vector<Property>& of_device, const Guid& cls, const std::u16string& reference,
              const std::vector<Property>& of_interface, bool late = false);

// Who may make devices, change what is known of them, or reach the memory for sound: not the user, and nobody whose
// token only says who somebody is. Administrators and the services' accounts may. `what` is for the log.
bool may_change_devices(const char* what);

// Software devices. `owner` is a number for the handle that made one, from new_owner().
u64 new_owner();
NTSTATUS create(u64 owner, const std::u16string& id, const std::u16string& parent, std::vector<Property> properties);
NTSTATUS set_lifetime(u64 owner, u32 lifetime);
u32 lifetime(u64 owner);
void drop(u64 owner);  // the handle is closed
NTSTATUS register_interface(u64 owner, const Guid& cls, const std::u16string& reference, bool enabled, std::vector<Property> properties, std::u16string& path);
NTSTATUS enable_interface(u64 owner, const std::u16string& path, bool on);
NTSTATUS set_interface_properties(u64 owner, const std::u16string& path, const std::vector<Property>& p);
NTSTATUS set_device_properties(u64 owner, const std::vector<Property>& p);

// For anyone. Names are compared without regard to case.
bool exists(Kind kind, const std::u16string& id);
std::u16string interfaces(const Guid& cls, const std::u16string& device, bool present);  // each with its zero
std::optional<Property> property(Kind kind, const std::u16string& id, const Key& key);
std::vector<Key> keys(Kind kind, const std::u16string& id);
bool set_property(Kind kind, const std::u16string& id, const Property& p);  // false: there is no such object
// `wanted` empty with `all`: every property. The session waits while this looks: whoever calls it limits how much is asked.
constexpr size_t kMaxAsked = 128, kMaxNames = 256;  // conditions and keys, each; objects by name
std::vector<Found> find(Kind kind, const std::vector<std::u16string>& ids, const std::vector<Condition>& conditions, const std::vector<Key>& wanted, bool all);
u64 changes();                // counts up when anything changes
void watch_changes();         // from now on this process' waiting requests are tried again when it does

// Who hears of arrivals and removals (CM_Register_Notification).
struct Filter {
    enum : u32 { AllInterfaces = 1, AllDevices = 2 };
    u32 flags = 0;
    u32 type = 0;  // 0 interfaces of a class, 1 a handle, 2 a device
    Guid cls;
    std::u16string device;
};
u64 subscribe(const Filter& f, u64& state_name);  // a number for it; 0: there are too many, or this process has too many
void unsubscribe(u64 id);
// Whole notices that fit, as cfgmgr32 reads them. False: there are some, but not even one fits.
bool take_notices(u64 id, u32 room, std::vector<u8>& out);

std::string to_text(const Guid& g);

}  // namespace pn::devices
