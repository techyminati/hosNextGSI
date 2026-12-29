#include "nsi.hpp"
#include "wifi.hpp"
#include "widen.hpp"

#include "afd.hpp"
#include "alpc.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <thread>

#include "../boot.hpp"
#include "../log.hpp"
#include "../phone.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"

namespace pn {

namespace {

// The gateway of the default route. An app may ask for the way to one address (nlmsg_read in Android's policy), but not for
// the neighbours. If the gateway stays unknown, NlaSvc comes to the same result (tried with Ethernet only).
void find_gateway(std::vector<Interface>& all) {
    // Which interface traffic to the outside uses: connecting a UDP socket sends nothing.
    int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(53);
    a.sin_addr.s_addr = htonl(0x08080808);
    socklen_t len = sizeof a;
    bool ok = ::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0 &&
              getsockname(s, reinterpret_cast<sockaddr*>(&a), &len) == 0;
    ::close(s);
    if (!ok) return;
    Interface* out = nullptr;
    for (auto& i : all)
        for (auto& x : i.addresses)
            if (x.a.sin6_family == AF_INET && reinterpret_cast<sockaddr_in&>(x.a).sin_addr.s_addr == a.sin_addr.s_addr) out = &i;
    if (!out) return;
    out->gateway = true;
    int nl = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (nl < 0) return;
    struct {
        nlmsghdr h;
        rtmsg r;
        char attrs[64];
    } req{};
    req.h.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
    req.h.nlmsg_type = RTM_GETROUTE;
    req.h.nlmsg_flags = NLM_F_REQUEST;
    req.r.rtm_family = AF_INET;
    req.r.rtm_dst_len = 32;
    auto* ra = reinterpret_cast<rtattr*>(reinterpret_cast<char*>(&req) + NLMSG_ALIGN(req.h.nlmsg_len));
    ra->rta_type = RTA_DST;
    ra->rta_len = RTA_LENGTH(4);
    u32 dst = htonl(0x08080808);
    std::memcpy(RTA_DATA(ra), &dst, 4);
    req.h.nlmsg_len = NLMSG_ALIGN(req.h.nlmsg_len) + RTA_LENGTH(4);
    timeval tv{0, 200000};
    setsockopt(nl, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char buf[4096];
    if (::send(nl, &req, req.h.nlmsg_len, 0) > 0) {
        ssize_t n = ::recv(nl, buf, sizeof buf, 0);
        auto* h = reinterpret_cast<nlmsghdr*>(buf);
        if (n > 0 && h->nlmsg_type == RTM_NEWROUTE) {
            int left = static_cast<int>(RTM_PAYLOAD(h));
            for (rtattr* t = RTM_RTA(NLMSG_DATA(h)); RTA_OK(t, left); t = RTA_NEXT(t, left))
                if (t->rta_type == RTA_GATEWAY) std::memcpy(&out->gateway4, RTA_DATA(t), 4);
        }
    }
    ::close(nl);
}

u8 prefix_of(const sockaddr* mask) {
    if (!mask) return 0;
    const u8* p;
    int n;
    if (mask->sa_family == AF_INET6) p = reinterpret_cast<const sockaddr_in6*>(mask)->sin6_addr.s6_addr, n = 16;
    else p = reinterpret_cast<const u8*>(&reinterpret_cast<const sockaddr_in*>(mask)->sin_addr), n = 4;
    int bits = 0;
    for (int i = 0; i < n; ++i) bits += __builtin_popcount(p[i]);
    return static_cast<u8>(bits);
}

std::vector<Interface> host_interfaces() {
    std::vector<Interface> all;
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0) return all;
    int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    for (ifaddrs* i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || (i->ifa_addr->sa_family != AF_INET && i->ifa_addr->sa_family != AF_INET6)) continue;
        if (!(i->ifa_flags & IFF_UP) || std::strncmp(i->ifa_name, "dummy", 5) == 0) continue;
        auto it = std::find_if(all.begin(), all.end(), [&](auto& x) { return x.name == i->ifa_name; });
        if (it == all.end()) {
            Interface n;
            n.name = i->ifa_name;
            n.index = if_nametoindex(i->ifa_name);
            n.up = i->ifa_flags & IFF_RUNNING;
            n.type = i->ifa_flags & IFF_LOOPBACK ? 24 : n.name.starts_with("wlan") ? 71 : n.name.starts_with("rmnet") ? 243
                     : n.name.starts_with("tun") ? 53 : 6;
            ifreq r{};
            std::strncpy(r.ifr_name, i->ifa_name, IFNAMSIZ - 1);
            if (ioctl(s, SIOCGIFMTU, &r) == 0) n.mtu = static_cast<u32>(r.ifr_mtu);
            // {504E5400-0000-4000-8000-<index>}: the same every time
            u8 g[16] = {0x00, 0x54, 0x4E, 0x50, 0, 0, 0, 0x40, 0x80, 0, 0, 0, 0, 0, 0, 0};
            g[14] = static_cast<u8>(n.index >> 8), g[15] = static_cast<u8>(n.index);
            std::memcpy(n.guid_bytes, g, 16);
            char t[48];
            std::snprintf(t, sizeof t, "{504E5400-0000-4000-8000-%012X}", n.index);
            n.guid = widen(t);
            all.push_back(std::move(n));
            it = all.end() - 1;
        }
        Interface::Address a{};
        std::memcpy(&a.a, i->ifa_addr, i->ifa_addr->sa_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in));
        a.prefix = prefix_of(i->ifa_netmask);
        (a.a.sin6_family == AF_INET6 ? it->v6 : it->v4) = true;
        it->addresses.push_back(a);
    }
    if (s >= 0) ::close(s);
    freeifaddrs(list);
    return all;
}

// What a phone has, whatever Android's network is at the moment: a Wi-Fi adapter (nt/wifi.cpp) and one with a cable, both
// always there and always with the same GUID, by which Windows keeps its Wi-Fi networks. Programs on Android use its
// default network and no other. It is behind the one if it is Wi-Fi, and else, mobile data too, behind the other: Wcmsvc
// takes a connection over mobile data only from WwanSvc, which wants a modem. The adapter without it is disconnected.
// Without Windows' services for Wi-Fi (has_wifi_adapter) there is the one with the cable alone, and everything behind it.
constexpr u32 kNoHostIndex = 0x7F00;  // the index of an adapter that nothing of Android's is behind

void phone_adapters(std::vector<Interface>& all, const std::string& kind, const std::string& name, bool wifi) {
    Interface wlan, cable;
    auto make = [](Interface& i, u32 type, const char* tag) {
        i.type = type, i.fixed = type, i.v4 = i.v6 = true;
        i.index = kNoHostIndex + type;
        // {504E5400-0000-4000-8000-0000<tag>}
        const u8 g[16] = {0x00, 0x54, 0x4E, 0x50, 0, 0, 0, 0x40, 0x80, 0, 0, 0, static_cast<u8>(tag[0]), static_cast<u8>(tag[1]), static_cast<u8>(tag[2]), static_cast<u8>(tag[3])};
        std::memcpy(i.guid_bytes, g, 16);
        char t[48];
        std::snprintf(t, sizeof t, "{504E5400-0000-4000-8000-0000%02X%02X%02X%02X}", g[12], g[13], g[14], g[15]);
        i.guid = widen(t);
    };
    make(wlan, 71, "WLAN");
    make(cable, 6, "WIRE");
    std::vector<Interface> now;
    for (Interface& i : all) {
        if (i.type == 24) {
            now.push_back(std::move(i));
            continue;
        }
        // Where IPv4 goes over a network with IPv6 only, it has an interface of its own, which the default route shows.
        const bool used = kind == "none" ? false : !name.empty() ? i.name == name || i.name == "v4-" + name || i.gateway : i.gateway;
        if (!used) {
            // Its index says where the adapter will be when it is connected: programs keep it.
            if (i.name == "wlan0" && wlan.name.empty()) wlan.index = i.index;
            continue;
        }
        Interface& a = wifi && (kind.empty() ? i.type == 71 : kind == "wifi") ? wlan : cable;
        if (!a.up || i.name == name) a.name = i.name, a.index = i.index, a.mtu = i.mtu;
        a.up |= i.up;
        if (i.gateway) a.gateway = true, a.gateway4 = i.gateway4;
        a.addresses.insert(a.addresses.end(), i.addresses.begin(), i.addresses.end());
    }
    if (wlan.name.empty() && wlan.index >= kNoHostIndex)
        if (const u32 n = if_nametoindex("wlan0")) wlan.index = n;  // it is down
    if (wifi) now.push_back(std::move(wlan));
    now.push_back(std::move(cable));
    all = std::move(now);
}

}  // namespace

std::vector<Interface> interfaces(bool every) {
    std::vector<Interface> all = host_interfaces();
    char kind[16] = {}, name[64] = {};
    int validated = 1;
    {
        win32k::UserGuard g;
        std::sscanf(phone().network_line, "%15s %*d %d %63s", kind, &validated, name);
    }
    const bool none = std::strcmp(kind, "none") == 0;
    if (!none) find_gateway(all);
    if (windows_mobile()) phone_adapters(all, kind, std::strcmp(name, "-") == 0 ? "" : name, every || has_wifi_adapter());
    // Without a network an interface can still be up and have addresses (the operator's, for calls), but nothing that
    // Windows sends goes out there: as if the cable were out.
    else if (none)
        for (Interface& i : all)
            if (i.type != 24) i.up = false, i.addresses.clear();
    for (Interface& i : all) i.internet = validated != 0;
    return all;
}

u64 link_speed(const Interface& i) { return i.type == 24 ? 1073741824ull : 1000000000ull; }

// ---- tables -------------------------------------------------------------------------------

namespace {

struct Row {
    std::string part[4];  // key, read-write, dynamic, static
};

template <typename T>
void put(std::string& s, size_t at, T v) {
    if (s.size() < at + sizeof v) s.resize(at + sizeof v);
    std::memcpy(s.data() + at, &v, sizeof v);
}
void put_bytes(std::string& s, size_t at, const void* p, size_t n) {
    if (s.size() < at + n) s.resize(at + n);
    std::memcpy(s.data() + at, p, n);
}
void put_counted(std::string& s, size_t at, const std::u16string& t) {  // {USHORT bytes; WCHAR[257]}
    put<u16>(s, at, static_cast<u16>(t.size() * 2));
    put_bytes(s, at + 2, t.data(), t.size() * 2);
}

std::u16string shown_name(const Interface& i) {
    switch (i.type) {
        case 24: return u"Loopback";
        case 71: return u"Wi-Fi";
        case 6: if (i.fixed) return u"Ethernet"; break;
        case 243: return u"Cellular (" + widen(i.name) + u")";
        case 53: return u"VPN";
    }
    return u"Ethernet (" + widen(i.name) + u")";
}
std::u16string description(const Interface& i) {
    if (i.type == 24) return u"Software Loopback Interface 1";
    if (i.fixed) return i.type == 71 ? u"Android's Wi-Fi" : u"Android's network";
    return u"PocketNT network interface (" + widen(i.name) + u")";
}

void interface_row(const Interface& i, Row& r) {
    put(r.part[0], 0, i.luid());
    std::string& rw = r.part[1];
    rw.resize(0x444);
    put<u32>(rw, 16, 1);  // up, as the administrator has it
    put_counted(rw, 20, shown_name(i));
    std::string& dy = r.part[2];
    dy.resize(0xD8);
    put<u32>(dy, 0, i.up ? 1 : 2);
    put<u32>(dy, 8, i.up ? 1 : 2);  // media connected
    put<u32>(dy, 16, i.mtu);
    u64 speed = link_speed(i);
    put(dy, 24, speed);
    put(dy, 32, speed);
    put<u32>(dy, 0xD0, 1);  // the compartment
    std::string& st = r.part[3];
    st.resize(0x258);
    put<u32>(st, 0, i.index);
    put_counted(st, 4, description(i));
    put<u32>(st, 520, i.type);
    put<u32>(st, 524, i.type == 24 ? 1 : 2);  // access: loopback, broadcast
    put<u32>(st, 532, 1);                      // a dedicated connection
    put_bytes(st, 536, i.guid_bytes, 16);
    put<u16>(st, 552, i.type != 24);
    put<u32>(st, 588, i.type != 24);
    put<u32>(st, 592, 0);
    if (i.type == 71) put<u32>(st, 596, 9);  // NdisPhysicalMediumNative802_11
}

void adapter_row(const Interface& i, Row& r) {  // the same interface for GetAdaptersAddresses
    put(r.part[0], 0, i.luid());
    std::string& dy = r.part[2];
    dy.resize(0x290);
    put<u32>(dy, 0, 1);  // the compartment
    put_counted(dy, 0x14, shown_name(i));
    put<u32>(dy, 0x218, i.up ? 1 : 2);
    put<u32>(dy, 0x220, i.mtu);
    u64 speed = link_speed(i);
    put<u32>(dy, 0x268, 1);  // up, as the administrator has it
    put(dy, 0x270, speed);
    put(dy, 0x278, speed);
    put<u32>(dy, 0x284, i.up ? 1 : 2);  // media connected
    std::string& st = r.part[3];
    st.resize(0x238);
    put<u32>(st, 0, i.index);
    put_counted(st, 4, description(i));
    put<u16>(st, 0x208, static_cast<u16>(i.type));
    put<u32>(st, 0x20C, i.type == 24 ? 1 : 2);
    put<u32>(st, 0x214, 1);  // a dedicated connection
    put_bytes(st, 0x218, i.guid_bytes, 16);
    put<u8>(st, 0x228, i.type != 24);   // a connector is present
    put<u32>(st, 0x22C, i.type != 24);  // hardware
    if (i.type == 71) put<u32>(st, 0x234, 9);  // NdisPhysicalMediumNative802_11
}

void address_row(const Interface& i, const Interface::Address& a, bool v6, Row& r) {
    std::string& k = r.part[0];
    put(k, 0, i.luid());
    if (v6) put_bytes(k, 8, &a.a.sin6_addr, 16);
    else put_bytes(k, 8, &reinterpret_cast<const sockaddr_in&>(a.a).sin_addr, 4), k.resize(16);
    std::string& rw = r.part[1];
    rw.resize(0x1C);
    put<u32>(rw, 0, 0xFFFFFFFF);  // preferred and valid for ever
    put<u32>(rw, 4, 0xFFFFFFFF);
    put<u32>(rw, 8, i.type == 24 ? 1 : 3);  // prefix from DHCP
    put<u32>(rw, 12, i.type == 24 ? 1 : 3);
    put<u32>(rw, 16, a.prefix);
    put<u32>(r.part[2], 0, v6 ? a.a.sin6_scope_id : 0);
    put<u32>(r.part[2], 4, 4);  // the address is in use
    r.part[3].resize(8);
}

void route_row(const Interface& i, bool v6, const void* prefix, u8 len, const void* hop, Row& r) {
    size_t n = v6 ? 16 : 4;
    std::string& k = r.part[0];
    k.resize(v6 ? 0x48 : 0x30);
    put<u32>(k, 0, 1);  // the compartment
    put_bytes(k, 4, prefix, n);
    put<u8>(k, 4 + n, len);
    size_t at = v6 ? 40 : 24;
    put(k, at, i.luid());
    if (hop) put_bytes(k, at + 16, hop, n);
    std::string& rw = r.part[1];
    rw.resize(0x20);
    put<u32>(rw, 4, 0xFFFFFFFF);
    put<u32>(rw, 8, 0xFFFFFFFF);
    put<u32>(rw, 12, len ? 256 : 0);  // metric
    put<u32>(rw, 16, len ? 2 : 3);    // local, by management
    put<u8>(rw, 20, i.type == 24);
    put<u8>(rw, 23, 1);
    r.part[2].resize(0x14);
    put<u32>(r.part[3], 0, 0);
    put<u32>(r.part[3], 4, i.index);
}

enum : u32 { MOD_IPV4 = 0xEB004A00, MOD_IPV6 = 0xEB004A01, MOD_UDP = 0xEB004A02, MOD_TCP = 0xEB004A03, MOD_NDIS = 0xEB004A11 };

// Linux' tables of sockets, as TCP's and UDP's.
void socket_rows(const char* file, bool tcp, bool v6, std::vector<Row>& rows) {
    FILE* f = std::fopen(file, "re");  // apps may not read these: then there are none
    if (!f) return;
    char line[512];
    (void)std::fgets(line, sizeof line, f);
    while (std::fgets(line, sizeof line, f)) {
        char la[40], ra[40];
        unsigned lp, rp, state;
        if (std::sscanf(line, " %*d: %39[0-9A-F]:%X %39[0-9A-F]:%X %X", la, &lp, ra, &rp, &state) != 5) continue;
        auto address = [&](const char* t, unsigned port) {
            std::string a(28, '\0');
            put<u16>(a, 0, v6 ? 23 : 2);
            put<u16>(a, 2, htons(static_cast<u16>(port)));
            for (int w = 0; w < (v6 ? 4 : 1); ++w) {
                unsigned v = 0;
                std::sscanf(t + 8 * w, "%8X", &v);
                put<u32>(a, (v6 ? 8 : 4) + 4 * static_cast<size_t>(w), v);
            }
            return a;
        };
        static const u8 states[] = {0, 5, 3, 4, 6, 7, 11, 1, 8, 9, 2, 10, 4};  // TCP_* -> MIB_TCP_STATE_*
        Row r;
        r.part[0] = address(la, lp);
        if (tcp) {
            r.part[0] += address(ra, rp);
            r.part[2].resize(0x10);
            put<u32>(r.part[2], 0, state < 13 ? states[state] : 1);
        }
        rows.push_back(std::move(r));
    }
    std::fclose(f);
}

// See watch_network().
void saw_neighbours() {
    Phone& p = phone();
    static std::atomic<u32> saw{0};  // for this network
    if (const u32 now = p.network + 1; saw.exchange(now) != now) ++p.neighbours, p.changed.notify_all();
}

bool table_rows(u32 module, u32 table, std::vector<Row>& rows) {
    if (module == MOD_NDIS && table == 8) {  // the compartment everything is in
        Row r;
        put<u32>(r.part[1], 0, 1);
        put<u32>(r.part[1], 4, 0);
        rows.push_back(r);
        return true;
    }
    if (module == MOD_NDIS && table == 7) {
        Row r;
        put<u32>(r.part[0], 0, 1);
        r.part[1].resize(0x664);
        rows.push_back(r);
        return true;
    }
    if (module == MOD_NDIS && table == 11) {  // the default compartment of a server silo, by its GUID
        Row r;
        r.part[0].resize(16);
        put<u32>(r.part[3], 0, 1);
        rows.push_back(r);
        return true;
    }
    if (module == MOD_TCP || module == MOD_UDP) {
        bool tcp = module == MOD_TCP;
        if (table != (tcp ? 3u : 1u) && table != 4 && table != 5) return false;
        if (tcp && table != 3) return true;
        socket_rows(tcp ? "/proc/net/tcp" : "/proc/net/udp", tcp, false, rows);
        socket_rows(tcp ? "/proc/net/tcp6" : "/proc/net/udp6", tcp, true, rows);
        return true;
    }
    auto all = interfaces();
    if (module == MOD_NDIS) {
        for (auto& i : all) {
            Row r;
            if (table == 0) interface_row(i, r);
            else if (table == 2) put<u32>(r.part[0], 0, i.index), put(r.part[3], 0, i.luid());  // index to LUID
            else if (table == 1) adapter_row(i, r);
            // Which interface is above which: {above, below}. None is, and as in RFC 2863 a row with 0 says so. Without any
            // row GetIfStackTable fails, and Wcmsvc gives up on an adapter.
            else if (table == 14) put<u32>(r.part[0], 0, i.index), put<u32>(r.part[0], 4, 0);
            else return false;
            rows.push_back(std::move(r));
        }
        return true;
    }
    if (module != MOD_IPV4 && module != MOD_IPV6) return false;
    bool v6 = module == MOD_IPV6;
    switch (table) {
        case 7:  // IP's view of the interfaces
            for (auto& i : all) {
                if (!(v6 ? i.v6 : i.v4)) continue;
                Row r;
                put(r.part[0], 0, i.luid());
                r.part[1].resize(0xF0);
                r.part[2].resize(0x58);
                r.part[3].resize(0x20);
                put<u32>(r.part[1], 0x00, 1);
                put<u8>(r.part[1], 0x02, 1);  // the metric is automatic
                put<u32>(r.part[1], 0x1C, i.type == 24 ? 75 : i.gateway ? 25 : 50);  // metric
                put<u32>(r.part[1], 0x20, 30000);                                      // reachable for, ms
                put<u32>(r.part[1], 0x24, 1000);
                put<u32>(r.part[1], 0x78, i.mtu);
                put<u32>(r.part[1], 0x7C, v6 ? 64 : 0);
                put<u32>(r.part[2], 0x00, i.up);
                put<u32>(r.part[2], 0x04, 1);  // the compartment
                put<u32>(r.part[2], 0x0C, 30000);
                put<u32>(r.part[2], 0x10, i.up);  // connected
                rows.push_back(std::move(r));
            }
            return true;
        case 10:
            for (auto& i : all)
                for (auto& a : i.addresses)
                    if ((a.a.sin6_family == AF_INET6) == v6) {
                        Row r;
                        address_row(i, a, v6, r);
                        rows.push_back(std::move(r));
                    }
            return true;
        case 16:
            for (auto& i : all) {
                u8 none[16] = {};
                if (!v6 && i.gateway) {
                    Row r;
                    route_row(i, v6, none, 0, &i.gateway4, r);
                    rows.push_back(std::move(r));
                }
                for (auto& a : i.addresses) {
                    if ((a.a.sin6_family == AF_INET6) != v6) continue;
                    u8 p[16];
                    std::memcpy(p, v6 ? reinterpret_cast<const void*>(&a.a.sin6_addr)
                                      : reinterpret_cast<const void*>(&reinterpret_cast<const sockaddr_in&>(a.a).sin_addr), v6 ? 16 : 4);
                    for (int b = a.prefix; b < (v6 ? 128 : 32); ++b) p[b / 8] &= static_cast<u8>(~(0x80 >> (b % 8)));
                    Row r;
                    route_row(i, v6, p, a.prefix, nullptr, r);
                    rows.push_back(std::move(r));
                }
            }
            return true;
        // The neighbours. The status of the network waits until the gateway's hardware address is known, and tells networks
        // apart by it. Android does not let apps see it, so it is made up from the gateway's address. Two networks with the
        // same gateway address are therefore the same one to Windows.
        case 20:
            saw_neighbours();
            for (auto& i : all) {
                if (v6 || !i.gateway || !i.gateway4 || (i.type != 6 && i.type != 71)) continue;
                Row r;
                put(r.part[0], 0, i.luid());
                put(r.part[0], 8, i.luid());
                put_bytes(r.part[0], 16, &i.gateway4, 4);
                r.part[0].resize(0x18);
                r.part[1].resize(0x20);
                put<u8>(r.part[1], 0, 2);  // administered locally
                put_bytes(r.part[1], 2, &i.gateway4, 4);
                r.part[2].resize(0x10);
                put<u32>(r.part[2], 0, 5);   // reachable
                put<u16>(r.part[2], 10, 6);  // so long is its hardware address
                r.part[3].resize(8);
                put<u32>(r.part[3], 0, i.index);
                rows.push_back(std::move(r));
            }
            return true;
        // What each interface has received and sent, and how many routers away the farthest sender of that is. By them ncsi.dll
        // finds out for Windows whether there is the internet when it is not to ask servers of Microsoft's (the image sets
        // EnableActiveProbing to 0): something has come in since it looked last, over at least 8 routers. Android shows an app
        // neither, but has asked servers of its own, and knows the answer also behind a proxy that has an address of its own
        // for every name, where Windows' question fails. So the count goes on while there is a network, and the distance is
        // what Android has found.
        case 18:
        case 24:
            for (auto& i : all) {
                if (i.type == 24 || !i.up || !(v6 ? i.v6 : i.v4)) continue;
                Row r;
                put(r.part[0], 0, i.luid());
                if (table == 18) {
                    r.part[0].resize(0x10);
                    r.part[2].resize(0x40);
                    put<u64>(r.part[2], 0x18, win32k::now_ms());
                    put<u64>(r.part[2], 0x20, win32k::now_ms());
                } else {
                    put<u8>(r.part[2], 0, i.internet ? 16 : 1);
                }
                rows.push_back(std::move(r));
            }
            return true;
        case 33: return true;  // name servers the network announced: ours come from the registry
        case 8: case 9: case 11: return true;  // anycast, multicast, neighbours: none to tell of
        default: return false;
    }
}

// Table 0 of IP finds the route to an address. Its "dynamic" part is that route's row (key,
// settings, state, facts) followed by the index and the address to send from.
bool best_route(bool v6, u64 key, u32 key_size, Row& out) {
    size_t n = v6 ? 16 : 4, luid_at = v6 ? 0x28 : 0x18;
    if (key_size < (v6 ? 0x38u : 0x20u)) return false;
    const u8* to = gp<u8>(key + 4);
    u64 via = *gp<u64>(key + (v6 ? 0x30 : 0x18));
    std::vector<Row> routes;
    table_rows(v6 ? MOD_IPV6 : MOD_IPV4, 16, routes);
    const Row* best = nullptr;
    int best_len = -1;
    for (auto& r : routes) {
        u64 luid;
        std::memcpy(&luid, r.part[0].data() + luid_at, 8);
        if (via && luid != via) continue;
        const u8* p = reinterpret_cast<const u8*>(r.part[0].data()) + 4;
        int len = p[n];
        if (std::memcmp(p, to, len / 8) != 0) continue;
        if (len % 8 && (p[len / 8] ^ to[len / 8]) & (0xFF00 >> (len % 8)) & 0xFF) continue;
        if (len > best_len) best = &r, best_len = len;
    }
    if (!best) return false;
    u64 luid;
    std::memcpy(&luid, best->part[0].data() + luid_at, 8);
    const std::vector<Interface> all = interfaces();
    // Whoever asks for the way out through a certain adapter wants to know whether it leads anywhere: ncsi.dll takes the
    // internet back when there is none. Without an adapter named the route is told, so that programs go on trying, as the
    // page to sign in to a network needs.
    if (via && !best_len)
        for (auto& i : all)
            if (i.luid() == via && !i.internet) return false;
    std::string& d = out.part[2];
    d = best->part[0];
    d.resize(v6 ? 0x48 : 0x30);
    d += best->part[1].substr(0, 0x1C);
    // Where the facts begin. In 10.0.15254 the settings and the state before them are longer (iphlpapi.dll,
    // GetBestInterfaceEx: the index is at 0x68, or 0x8C).
    const u32 facts = (v6 ? 0x78 : 0x54) + (windows_mobile() ? 0x10 : 0);
    d.resize(facts);
    d += best->part[3].substr(0, 8);
    d.resize(facts + (v6 ? 0x20 : 0x14));
    for (auto& i : all) {
        if (i.luid() != luid) continue;
        put<u32>(d, facts + 8, v6 ? 0 : i.index);
        for (auto& a : i.addresses) {
            if ((a.a.sin6_family == AF_INET6) != v6) continue;
            put_bytes(d, facts + 12, v6 ? reinterpret_cast<const void*>(&a.a.sin6_addr)
                                              : reinterpret_cast<const void*>(&reinterpret_cast<const sockaddr_in&>(a.a).sin_addr), n);
            break;
        }
    }
    return true;
}

// All rows of IP's tables of interfaces, addresses and routes.
struct Table {
    bool v6;
    u32 number;
    std::vector<Row> rows;
};
std::vector<Table> ip_tables() {
    std::vector<Table> all;
    for (bool v6 : {false, true})
        for (u32 number : {7u, 10u, 16u}) {
            all.push_back({v6, number, {}});
            table_rows(v6 ? MOD_IPV6 : MOD_IPV4, number, all.back().rows);
        }
    return all;
}

// In the process of the NSI service, for as long as it lives: when Android says that the network is another one, tells the
// service of every row that is new, gone or different.
//
// And of the default route again some time after a process has seen the gateway's hardware address. ncsi.dll, which finds out
// whether there is the internet, looks at the network as it starts and lets a thread ask for that address. It wants to look
// again when that thread is done, but says so to it only at the end of its start, some 60 ms later. Here the answer is there
// in one. Without anything new it would never look again, and Windows would have a network without the internet.
//
// The default route is told, too, when only Android's opinion of the internet behind the same network has changed.
void watch_network() {
    auto is_default = [](const Table& t, const Row& r) { return t.number == 16 && !r.part[0][t.v6 ? 20 : 8]; };  // no prefix
    Phone& p = phone();
    auto internet = [] {
        for (const Interface& i : interfaces())
            if (i.gateway) return i.internet;
        return false;
    };
    std::vector<Table> before = ip_tables();
    bool was_internet = internet();
    u64 again = 0;  // when to tell of the default route again
    for (u32 seen = p.network, asked = p.neighbours;;) {
        const u32 seq = p.changed.seq;
        const u64 now_ms = win32k::now_ms();
        if (const u32 n = p.neighbours; n != asked) asked = n, again = now_ms + 3000;
        const bool once_more = again && now_ms >= again;
        if (once_more) again = 0;
        if (const u32 n = p.network; n != seen) seen = n;
        else if (!once_more) {
            p.changed.wait(seq, again ? static_cast<u32>(again - now_ms) : 3'600'000);
            continue;
        }
        std::vector<Table> after = ip_tables();
        const bool now_internet = internet(), other = now_internet != was_internet;
        was_internet = now_internet;
        u32 told = 0, failed = 0;
        for (size_t t = 0; t < after.size(); ++t) {
            auto find = [](const std::vector<Row>& in, const Row& r) {
                return std::find_if(in.begin(), in.end(), [&](const Row& x) { return x.part[0] == r.part[0]; });
            };
            auto tell = [&](const Row& r, NsiChange what) {
                ++told;
                if (!nsi_tell(after[t].v6, after[t].number, r.part[0].data(), static_cast<u32>(r.part[0].size()), nullptr, 0, what)) ++failed;
            };
            const auto &old = before[t].rows, &now = after[t].rows;
            for (const Row& r : old)
                if (find(now, r) == now.end()) tell(r, NsiChange::Gone);
            for (const Row& r : now) {
                auto was = find(old, r);
                if (was == old.end()) tell(r, NsiChange::Added);
                else if (!std::equal(was->part + 1, was->part + 4, r.part + 1) || ((once_more || other) && is_default(after[t], r))) tell(r, NsiChange::Value);
            }
        }
        before = std::move(after);
        PN_INFO("[nsi] %s: %u changes%s", once_more ? "the way out once more" : "another network", told, failed ? ", not all of them taken by the service" : "");
    }
}

template <class T>
void add(std::vector<u8>& v, T x) {
    while (v.size() % sizeof(T)) v.push_back(0);
    auto* p = reinterpret_cast<u8*>(&x);
    v.insert(v.end(), p, p + sizeof(T));
}
void add_array(std::vector<u8>& v, const void* p, u32 n) {
    add<u32>(v, n);
    v.insert(v.end(), static_cast<const u8*>(p), static_cast<const u8*>(p) + n);
}

void copy_part(const std::string& s, u64 to, u32 n) {
    std::memset(gp<void>(to), 0, n);
    std::memcpy(gp<void>(to), s.data(), std::min<size_t>(n, s.size()));
}

}  // namespace

bool nsi_tell(bool v6, u32 table, const void* key, u32 key_size, const void* data, u32 data_size, NsiChange what) {
    // NPI_MODULEID of IPv4 or IPv6
    u8 guid[16] = {0x00, 0x4A, 0x00, 0xEB, 0x1A, 0x9B, 0xD4, 0x11, 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC};
    guid[0] = v6;

    std::vector<u8> n;
    add<u32>(n, 0);  // object: {flags, -> module, table}
    add<u32>(n, 0x20000);
    add<u32>(n, table);
    add<u16>(n, 0x18);
    add<u16>(n, 1);
    add<u32>(n, 1);
    n.insert(n.end(), guid, guid + 16);
    add<u32>(n, 0x20004);  // key: {-> bytes, size}
    add<u32>(n, key_size);
    add_array(n, key, key_size);
    add<u16>(n, 0);  // data: {kind, -> bytes, size, offset}
    add<u32>(n, data ? 0x20008 : 0);
    add<u32>(n, data_size);
    add<u32>(n, 0);
    if (data) add_array(n, data, data_size);
    add<u32>(n, 0);  // whom it concerns: everybody
    add<u16>(n, static_cast<u16>(what));
    return alpc_nsi_notify(n);
}

void retry_with_network() {
    static std::once_flag once;
    std::call_once(once, [] {
        std::thread([] {
            Phone& p = phone();
            for (u32 seq = p.changed.seq;;) {
                p.changed.wait(seq, 3'600'000);
                seq = p.changed.seq;
                retry_io();
            }
        }).detach();
    });
}

// Which table is asked for does not matter: what changes here is Android's network, and with it those of both protocols.
// Whoever waits reads the table again.
NTSTATUS nsi_await_change(Call& c, const std::shared_ptr<File>& f) {
    retry_with_network();
    return submit_io(c, f, 0, [seen = phone().network.load()](NTSTATUS& s, u64&, NTSTATUS end) {
        s = end;
        return end || phone().network != seen;
    });
}

static NTSTATUS nsi_request(u32 code, u64 in, u32 in_len, u32 out_len, u64& info, bool narrow) {
    if (code == 0x12001F && in_len >= 0x48) {  // register for changes: {.., +0x40: where a handle goes}
        static std::atomic<u64> next{1};
        static std::once_flag once;
        if (u64 to = *gp<u64>(in + 0x40)) write_word(to, next++, narrow);
        alpc_nsi_service();
        std::call_once(once, [] { std::thread(watch_network).detach(); });
        return st::SUCCESS;
    }
    if (code == 0x120023) return st::SUCCESS;  // the end of that
    // Set a row {.., +0x24 action, +0x28 key, size, +0x38 data, size}. For the table of echo requests
    // that sends one (6), and forgets it (7).
    if (code == 0x120013 && in_len >= 0x48 && *gp<u64>(in + 0x10) && *gp<u32>(in + 0x18) == 4) {
        u32 module = *gp<u32>(*gp<u64>(in + 0x10) + 8), action = *gp<u32>(in + 0x24);
        bool v6 = module == MOD_IPV6;
        if ((v6 || module == MOD_IPV4) && action == 7) return st::SUCCESS;
        if ((v6 || module == MOD_IPV4) && action == 6 && *gp<u32>(in + 0x30) >= 0x20 && *gp<u32>(in + 0x40) >= (v6 ? 0x58 : 0x48))
            return icmp_echo(v6, *gp<u64>(in + 0x28), *gp<u64>(in + 0x38));
    }
    if (code != 0x120007 && code != 0x12000F && code != 0x12001B) {
        PN_REFUSED("[nsi] request %x (%u bytes) not supported", code, in_len);
        for (u32 i = 0; i + 8 <= in_len; i += 8) PN_TRACE("    +%02x: %016llx", i, (unsigned long long)*gp<u64>(in + i));
        return st::NOT_SUPPORTED;
    }
    if (in_len < 0x50) return st::INVALID_PARAMETER;
    u64 id = *gp<u64>(in + 0x10);
    if (!id) return st::INVALID_PARAMETER;
    u32 module = *gp<u32>(id + 8), table = *gp<u32>(in + 0x18);
    std::vector<Row> rows;
    if (table == 0 && (module == MOD_IPV4 || module == MOD_IPV6) && (code == 0x120007 || code == 0x12000F)) {
        Row r;
        u64 key = *gp<u64>(in + 0x28);
        u32 size = *gp<u32>(in + 0x30);
        if (!key || !best_route(module == MOD_IPV6, key, size, r)) return 0xC000023C;  // STATUS_NETWORK_UNREACHABLE
        r.part[0].assign(gp<char>(key), size);  // so that it is found below
        rows.push_back(std::move(r));
    } else if (!table_rows(module, table, rows)) {
        PN_REFUSED("[nsi] %x: module %x table %u not supported", code, module, table);
        return st::NOT_SUPPORTED;
    }
    PN_TRACE("    nsi %x: module %x table %u, %zu rows", code, module, table, rows.size());
    auto find = [&](u64 key, u32 size) -> Row* {
        for (auto& r : rows)
            if (!size || (r.part[0].size() >= size && std::memcmp(r.part[0].data(), gp<void>(key), size) == 0)) return &r;
        return nullptr;
    };
    u64 key = *gp<u64>(in + 0x28);
    u32 key_size = *gp<u32>(in + 0x30);
    switch (code) {
        case 0x120007: {  // one field: {..., kind of part, data, size, offset}
            Row* r = find(key, key ? key_size : 0);
            if (!r) return st::NOT_FOUND;
            const std::string& p = r->part[1 + std::min<u32>(*gp<u32>(in + 0x38), 2)];
            u64 to = *gp<u64>(in + 0x40);
            u32 n = *gp<u32>(in + 0x48), at = *gp<u32>(in + 0x4C);
            copy_part(at < p.size() ? p.substr(at) : std::string(), to, n);
            info = out_len;
            return st::SUCCESS;
        }
        case 0x12000F: {  // all of a row
            Row* r = find(key, key ? key_size : 0);
            if (!r) return st::NOT_FOUND;
            for (int k = 1; k < 4; ++k)
                if (u64 to = *gp<u64>(in + 0x28 + 16ull * k)) copy_part(r->part[k], to, *gp<u32>(in + 0x30 + 16ull * k));
            info = out_len;
            return st::SUCCESS;
        }
        case 0x12001B: {  // the whole table
            if (in_len < 0x70) return st::INVALID_PARAMETER;
            u64 room = *gp<u64>(in + 0x68);
            bool any = false;
            for (int k = 0; k < 4; ++k) {
                u64 to = *gp<u64>(in + 0x28 + 16ull * k);
                u32 n = *gp<u32>(in + 0x30 + 16ull * k);
                if (!to || !n) continue;
                any = true;
                for (u64 i = 0; i < rows.size() && i < room; ++i) copy_part(rows[i].part[k], to + n * i, n);
            }
            *gp<u64>(in + 0x68) = any ? std::min<u64>(room, rows.size()) : rows.size();
            info = out_len;
            return any && rows.size() > room ? 0x80000005 : st::SUCCESS;
        }
    }
    return st::NOT_SUPPORTED;
}

// {two addresses, -> module, table, store, action, key and its size, then one or more of an address and a size}, as the
// 32-bit nsi.dll makes them.
static const char* fields_of(u32 code) {
    switch (code) {
        case 0x120007: return "pppu|uupu|upuu";
        case 0x12000F: return "pppu|uupu|pu|pu|pu|";
        case 0x120013: return "pppu|uupu|pu|";
        case 0x12001B: return "pppu|uupu|pu|pu|pu|p";  // the last: how many rows
        case 0x12001F: return "pppu|uupppp";
        default: return nullptr;
    }
}

NTSTATUS nsi_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    info = 0;
    const bool narrow = wow::active();
    if (const char* fields = narrow ? fields_of(code) : nullptr) {
        const Widened wide(in, in_len, fields);
        if (!wide) return st::INVALID_PARAMETER;
        const NTSTATUS s = nsi_request(code, wide.at(), wide.size(), out_len, info, narrow);
        if (code == 0x12001B) *gp<u32>(in + 0x38) = *gp<u32>(wide.at() + 0x68);
        return s;
    }
    return nsi_request(code, in, in_len, out_len, info, narrow);
}

}  // namespace pn
