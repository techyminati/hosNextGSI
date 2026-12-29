// \Device\WMIDataDevice: where programs hear of the events of drivers (wmiclnt.dll, WmiNotificationRegistration). They
// open a \WmiGuid\{...} for each, and one request waits for the events of a list of them.
#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>

#include "../boot.hpp"
#include "../file.hpp"
#include "../ke.hpp"
#include "../object.hpp"
#include "../log.hpp"
#include "../phone.hpp"
#include "../syscall.hpp"
#include "afd.hpp"
#include "nsi.hpp"
#include "wmi.hpp"

namespace pn {

namespace {

constexpr std::u16string_view kDir = u"\\WMIGUID\\";

// F917B663-845E-4D3D-B6D4-15EB27AF81C5, GUID_NDIS_STATUS_OPER_STATUS: an adapter got or lost its network. Wcmsvc knows
// from this, and from nothing else, that the connection with a cable came or went.
constexpr std::u16string_view kState = u"F917B663-845E-4D3D-B6D4-15EB27AF81C5";
constexpr u8 kStateId[16] = {0x63, 0xB6, 0x17, 0xF9, 0x5E, 0x84, 0x3D, 0x4D, 0xB6, 0xD4, 0x15, 0xEB, 0x27, 0xAF, 0x81, 0xC5};

// Two more without that end, which stand beside the others in ndis.sys and for which only WlanSvc registers.
constexpr std::u16string_view kOthers[] = {u"0B6D3C89-5917-43CA-B578-D01A7967C41C", u"1F177CD9-5955-4721-9F6A-78EBDFAEF889"};

// The other events of NDIS ({XXXXXXXX-B1F3-11D0-8DD7-00C04FC3358C}, ndisguid.h) exist here, but they never come: adapters
// do not come and go, and the NSI service tells of the network. NlaSvc, Wcmsvc and WlanSvc end when they do not exist.
bool ndis_event(std::u16string_view name) {
    static constexpr const char16_t* kFirst[] = {u"981F2D7D", u"981F2D7E",   // media connect, disconnect
                                                 u"981F2D80", u"981F2D81",   // adapter removal, arrival
                                                 u"981F2D84",                 // media specific indication
                                                 u"5413531C", u"6E3CE1EC"};  // bind, unbind
    constexpr std::u16string_view rest = u"-B1F3-11D0-8DD7-00C04FC3358C";
    return name == kState || name == kOthers[0] || name == kOthers[1] || (name.size() == 8 + rest.size() && name.ends_with(rest) &&
                              std::any_of(std::begin(kFirst), std::end(kFirst), [&](auto* f) { return name.starts_with(f); }));
}

// One \WmiGuid\{...} that a program has open, with what it was told of each adapter: the first news is what changed since
// it was opened, so that nothing is lost between the program's look at the adapters and its next request.
constexpr char kEvents[] = "a source of events";
struct EventSource : Object {
    EventSource() : Object(ObjType::Other) { kind = kEvents; }
    std::map<std::u16string, bool> told;  // the adapter's GUID: connected
    std::mutex mu;
};

std::map<std::u16string, bool> connected() {
    std::map<std::u16string, bool> now;
    for (const Interface& i : interfaces())
        if (i.type != 24) now[i.guid] = i.up;
    return now;
}

// WNODE_SINGLE_INSTANCE with {u32, NDIS_WMI_EVENT_HEADER, NDIS_OPER_STATE, the adapter's name}
std::string state_event(const std::u16string& guid, bool up) {
    const std::u16string name = u"\\DEVICE\\" + guid;
    const u32 bytes = static_cast<u32>(name.size() * 2);
    constexpr u32 kData = 0x48, kEvent = kData + 4, kName = 0x34;  // the name's place is counted from the event's header
    std::string n(kEvent + kName + bytes, '\0');
    auto put = [&](u32 at, u32 v) { std::memcpy(&n[at], &v, 4); };
    const u64 now = system_time_100ns();
    std::memcpy(&n[0x10], &now, 8);
    std::memcpy(&n[0x18], kStateId, 16);
    put(0x2C, 0x2 | 0x8);          // WNODE_FLAG_SINGLE_INSTANCE, EVENT_ITEM
    put(0x30, 0x40);               // the instance's name: none, a counted text of no bytes
    put(0x38, kData);
    put(0x3C, static_cast<u32>(n.size()) - kData);
    put(kData, static_cast<u32>(n.size()) - kEvent);
    put(kEvent, 0x28 << 16 | 1 << 8 | 0x80);  // NDIS_OBJECT_HEADER {type, revision, size}
    put(kEvent + 0x1C, bytes);
    put(kEvent + 0x20, kName);
    put(kEvent + 0x28, 0xC << 16 | 1 << 8 | 0x80);
    put(kEvent + 0x2C, up ? 1 : 2);  // NET_IF_OPER_STATUS_UP, DOWN
    std::memcpy(&n[kEvent + kName], name.data(), bytes);
    n.resize((n.size() + 7) & ~7ull);
    put(0, static_cast<u32>(n.size()));
    return n;
}

}  // namespace

NTSTATUS wmi_ioctl(Call& c, const std::shared_ptr<File>& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len) {
    if (code == 0x224140 && in_len >= 0x18 && out_len >= 0x18) {  // open for events: {-> ObjectAttributes, access, the handle}
        std::u16string path;
        if (NTSTATUS s = object_path(*gp<u64>(in), path); !nt_success(s)) return s;
        const std::u16string name = upcase(path);
        if (!name.starts_with(kDir) || !ndis_event(std::u16string_view(name).substr(kDir.size()))) {
            PN_REFUSED("[wmi] no driver has the events %s", narrow(path).c_str());
            return 0xC0000295;  // STATUS_WMI_GUID_NOT_FOUND
        }
        std::shared_ptr<Object> guid;
        if (name.ends_with(kState)) {
            auto source = std::make_shared<EventSource>();
            source->told = connected();
            guid = source;
        } else guid = std::make_shared<Generic>(ObjType::Other);
        guid->name = path;
        const u32 access = *gp<u32>(in + 8);
        *gp<u64>(out + 0x10) = handles().insert(guid, access);
        complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, 0x18);
        return st::SUCCESS;
    }
    if (code == 0x228144 && in_len >= 8 && out_len >= 0x38) {  // wait for events: {how many, their handles}
        PN_TRACE("    waits for %u kinds of events", *gp<u32>(in));
        std::vector<std::shared_ptr<EventSource>> sources;
        for (u32 i = 0; i < *gp<u32>(in) && 8 + 8 * u64{i} + 8 <= in_len; ++i) {
            auto o = handles().get(gp<u64>(in)[1 + i]);
            if (o && o->kind == kEvents) sources.push_back(std::static_pointer_cast<EventSource>(o));
        }
        if (sources.empty()) return submit_io(c, f, 0, [](NTSTATUS& s, u64&, NTSTATUS end) { return end && (s = end, true); });
        retry_with_network();
        return submit_io(c, f, 0, [=, seen = ~0u](NTSTATUS& s, u64& info, NTSTATUS end) mutable {
            if (end) return s = end, true;
            if (seen == phone().network) return false;
            seen = phone().network;
            const auto now = connected();
            std::string all;
            u32 last = 0;
            for (auto& source : sources) {
                std::lock_guard lk(source->mu);
                for (auto& [guid, up] : now) {
                    auto& told = source->told[guid];
                    if (told == up) continue;
                    const std::string e = state_event(guid, up);
                    if (all.size() + e.size() > out_len) {  // WNODE_TOO_SMALL {header, bytes needed}: it asks again with more
                        if (!all.empty()) break;
                        *gp<u32>(out) = 0x38, *gp<u32>(out + 0x2C) = 0x20, *gp<u32>(out + 0x30) = 0x1000;
                        return s = st::SUCCESS, info = 0x38, true;
                    }
                    if (!all.empty()) {  // Linkage: how far to the next one
                        const u32 far = static_cast<u32>(all.size()) - last;
                        std::memcpy(&all[last + 0xC], &far, 4);
                        last = static_cast<u32>(all.size());
                    }
                    all += e;
                    told = up;
                    PN_INFO("[wmi] adapter %s is %s", narrow(guid).c_str(), up ? "connected" : "disconnected");
                }
            }
            if (all.empty()) return false;
            std::memcpy(gp<void>(out), all.data(), all.size());
            return s = st::SUCCESS, info = all.size(), true;
        });
    }
    PN_REFUSED("[wmi] request %x (%u bytes) not supported", code, in_len);
    return st::NOT_SUPPORTED;
}

}  // namespace pn
