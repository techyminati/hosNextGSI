// \Device\Ndis, and the device of each network adapter, \Device\{its GUID}: what services ask NDIS about adapters. Wcmsvc
// and WlanSvc list the adapters here, and tell a Wi-Fi adapter from others by its medium. The requests are read from
// ndis.sys of 15254: ndisHandlePnPRequest and ndisDeviceControlHandler.
#include "ndis.hpp"

#include <algorithm>
#include <cstring>

#include "../log.hpp"
#include "../object.hpp"
#include "../registry.hpp"
#include "afd.hpp"
#include "devices.hpp"
#include "nsi.hpp"

namespace pn {

namespace {

// \Device\Ndis
constexpr u32 kEnumerate = 0x170010;       // -> {u32 written, all, bytes for all, 0; {name, description}...}
constexpr u32 kAcquireActive = 0x170088, kReleaseActive = 0x17008C;  // an adapter must not sleep; Android decides that
constexpr u32 kAcquireActive2 = 0x1700A0, kReleaseActive2 = 0x1700A4;
// \Device\{GUID}
constexpr u32 kQueryGlobal = 0x170002;     // u32 OID -> its value
constexpr u32 kQueryAll = 0x17000E;        // the same, for programs with fewer rights
constexpr u32 kQuerySelected = 0x17003E;   // u32 OIDs... -> {u32 OID, length, value}... of those that are known

constexpr NTSTATUS kInvalidOid = 0xC0010017;  // STATUS_NDIS_INVALID_OID

std::vector<Interface> adapters() {
    std::vector<Interface> all = interfaces();
    std::erase_if(all, [](const Interface& i) { return i.type == 24; });
    return all;
}

NTSTATUS enumerate(u64 out, u32 out_len, u64& info) {
    if (out_len < 0x30) return st::BUFFER_TOO_SMALL;
    std::memset(gp<void>(out), 0, out_len);
    u32 *head = gp<u32>(out), room = out_len - 0x30;
    u64 at = out + 0x10, end = out + out_len;
    for (const Interface& i : adapters()) {
        const std::u16string texts[2] = {u"\\DEVICE\\" + i.guid, i.type == 71 ? u"Android's Wi-Fi" : u"Android's network"};
        const u32 size = 0x20 + static_cast<u32>(texts[0].size() + texts[1].size()) * 2;
        ++head[1];
        head[2] += size;
        if (room < size) continue;
        room -= size;
        ++head[0];
        for (const std::u16string& t : texts) {  // {USHORT bytes, bytes; at 8: where from the start of the answer}
            const u16 n = static_cast<u16>(t.size() * 2);
            end -= n;
            std::memcpy(gp<void>(end), t.data(), n);
            gp<u16>(at)[0] = gp<u16>(at)[1] = n;
            *gp<u64>(at + 8) = end - out;
            at += 0x10;
        }
    }
    info = out_len;
    return head[2] > out_len - 0x30 ? st::BUFFER_OVERFLOW : st::SUCCESS;
}

template <class T>
std::string bytes(T v) { return std::string(reinterpret_cast<const char*>(&v), sizeof v); }

// The value of an OID, empty if it is not known here.
std::string query(const Interface& i, u32 oid) {
    switch (oid >> 24 == 0x80 ? oid & 0x7FFFFFFF : oid) {  // that bit: the driver need not be woken up for it
        case 0x00010104:                                             // OID_GEN_MEDIA_IN_USE
        case 0x00010103: return bytes<u32>(0);                       // OID_GEN_MEDIA_SUPPORTED: 802.3, as Windows shows Wi-Fi
        case 0x00010202: return bytes<u32>(i.type == 71 ? 9 : 0);    // OID_GEN_PHYSICAL_MEDIUM: native 802.11; 802.3 is 0 here
        case 0x00010107: return bytes<u32>(static_cast<u32>(link_speed(i) / 100));  // OID_GEN_LINK_SPEED
        case 0x00010206: return bytes(link_speed(i)) + bytes(link_speed(i));        // OID_GEN_MAX_LINK_SPEED: out, in
        case 0x00010114: return bytes<u32>(i.up ? 0 : 1);            // OID_GEN_MEDIA_CONNECT_STATUS
        case 0x00010106: return bytes<u32>(i.mtu);                   // OID_GEN_MAXIMUM_FRAME_SIZE
        case 0x00020101: case 0x00020102: return bytes<u64>(0);      // OID_GEN_XMIT_OK, RCV_OK
        case 0x01010101: case 0x01010102:                            // OID_802_3_PERMANENT_ADDRESS, CURRENT_ADDRESS
            return std::string(reinterpret_cast<const char*>(kHiddenMac), 6);
    }
    return {};
}

}  // namespace

std::shared_ptr<File> ndis_open(const std::u16string& device) {
    if (device == u"NDIS") return make_fd_file(-1, false, Device::Ndis);
    for (const Interface& i : adapters())
        if (device == i.guid) {
            auto f = make_fd_file(-1, false, Device::Ndis);
            f->state = std::make_shared<u32>(i.type);
            return f;
        }
    return nullptr;
}

NTSTATUS ndis_ioctl(const File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    info = 0;
    if (!f.state) {
        switch (code) {
            case kEnumerate: return enumerate(out, out_len, info);
            case kAcquireActive: case kReleaseActive: case kAcquireActive2: case kReleaseActive2: return st::SUCCESS;
        }
        PN_REFUSED("[ndis] request %x (%u bytes) not supported", code, in_len);
        return st::INVALID_DEVICE_REQUEST;
    }
    const u32 type = *std::static_pointer_cast<u32>(f.state);
    const std::vector<Interface> all = adapters();
    auto i = std::find_if(all.begin(), all.end(), [&](const Interface& x) { return x.type == type; });
    if (i == all.end()) return 0xC000000E;  // STATUS_NO_SUCH_DEVICE
    if ((code != kQueryGlobal && code != kQueryAll && code != kQuerySelected) || in_len < 4) {
        PN_REFUSED("[ndis] adapter request %x (%u bytes) not supported", code, in_len);
        return st::INVALID_DEVICE_REQUEST;
    }
    std::string answer;
    for (u32 k = 0; k < (code == kQuerySelected ? in_len / 4 : 1); ++k) {
        const u32 oid = gp<u32>(in)[k];
        std::string v = query(*i, oid);
        if (v.empty()) {
            PN_REFUSED("[ndis] OID %x is not known", oid);
            if (code == kQuerySelected) continue;
            return kInvalidOid;
        }
        if (code == kQuerySelected) answer += bytes(oid) + bytes(static_cast<u32>(v.size()));
        answer += v;
    }
    info = std::min<u64>(answer.size(), out_len);
    std::memcpy(gp<void>(out), answer.data(), info);
    return answer.size() > out_len ? st::BUFFER_TOO_SMALL : st::SUCCESS;
}

// ---- the adapters as devices ------------------------------------------------------------------

// WlanSvc wants to know whether the manufacturer has something to add to a Wi-Fi driver. It looks for the device of the
// class Net whose driver key names the adapter, and without one it does not take the adapter.
static constexpr char16_t kNetClass[] = u"{4d36e972-e325-11ce-bfc1-08002be10318}";

static std::u16string driver_of(const Interface& i) { return std::u16string(kNetClass) + (i.type == 71 ? u"\\0000" : u"\\0001"); }

void announce_adapters() {
    using namespace devices;
    constexpr Guid kSet = guid("a45c254e-df1c-4efd-8020-67d146a850e0");
    constexpr Guid kNet = guid("4d36e972-e325-11ce-bfc1-08002be10318"), kInterface = guid("cac88484-7515-4c03-82e6-71a87abac361");
    const auto text = [&](u32 id, const std::u16string& s) {
        const u8* p = reinterpret_cast<const u8*>(s.c_str());
        return Property{{kSet, id}, kTypeString, {p, p + s.size() * 2 + 2}};
    };
    for (const Interface& i : adapters()) {
        const std::u16string name = i.type == 71 ? u"Android's Wi-Fi" : u"Android's network";
        Property hardware = text(3, i.type == 71 ? u"ROOT\\PNTWLAN" : u"ROOT\\PNTNET");
        hardware.type = kTypeStringList, hardware.data.resize(hardware.data.size() + 2);  // one, and the list's own zero
        announce(i.type == 71 ? u"ROOT\\NET\\0000" : u"ROOT\\NET\\0001",
                 {text(2, name), hardware, text(9, u"Net"), {{kSet, 10}, kTypeGuid, {kNet.b, kNet.b + 16}}, text(11, driver_of(i))}, kInterface, i.guid, {});
    }
}

std::shared_ptr<Object> adapter_key(const std::u16string& driver) {
    for (const Interface& i : adapters()) {
        if (driver != driver_of(i)) continue;
        const std::u16string path = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\" + driver;
        std::shared_ptr<RegNode> key;
        bool made = false;
        if (!nt_success(reg_create(path, reg::OPTION_VOLATILE, u"", key, made))) return nullptr;
        if (made) {
            const std::u16string name = i.type == 71 ? u"Android's Wi-Fi" : u"Android's network";
            for (auto& [value, data] : {std::pair{u"NetCfgInstanceId", i.guid}, std::pair{u"DriverDesc", name}})
                reg_set_value(*key, value, 1, reinterpret_cast<const u8*>(data.c_str()), data.size() * 2 + 2);
        }
        return open_key_path(path);
    }
    return nullptr;
}

}  // namespace pn
