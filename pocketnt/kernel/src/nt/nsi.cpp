#include "nsi.hpp"

#include "alpc.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstring>

#include "../boot.hpp"
#include "../log.hpp"
#include "../vm.hpp"
#include "volume.hpp"

namespace pn {

namespace {

// The gateway of the default route, where the host lets one ask (an app may not).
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

// What went through an interface, as Android's kernel counted it: all that the phone sent and received, as it is the phone's network
// that Windows uses. An app cannot read /proc/net/dev or list the links, but it may ask for the counters of one. Zeros where not.
rtnl_link_stats64 traffic(u32 index) {
    rtnl_link_stats64 all{};
    int nl = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (nl < 0) return all;
    struct {
        nlmsghdr h;
        if_stats_msg m;
    } req{};
    req.h.nlmsg_len = NLMSG_LENGTH(sizeof(if_stats_msg));
    req.h.nlmsg_type = RTM_GETSTATS;
    req.h.nlmsg_flags = NLM_F_REQUEST;
    req.m.ifindex = index;
    req.m.filter_mask = IFLA_STATS_FILTER_BIT(IFLA_STATS_LINK_64);
    timeval tv{0, 200000};
    setsockopt(nl, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    alignas(nlmsghdr) char buf[4096];
    if (::send(nl, &req, req.h.nlmsg_len, 0) > 0) {
        ssize_t n = ::recv(nl, buf, sizeof buf, 0);
        auto* h = reinterpret_cast<nlmsghdr*>(buf);
        if (n > 0 && h->nlmsg_type == RTM_NEWSTATS) {
            int left = static_cast<int>(NLMSG_PAYLOAD(h, sizeof(if_stats_msg)));
            auto* t = reinterpret_cast<rtattr*>(static_cast<char*>(NLMSG_DATA(h)) + NLMSG_ALIGN(sizeof(if_stats_msg)));
            for (; RTA_OK(t, left); t = RTA_NEXT(t, left))
                if (t->rta_type == IFLA_STATS_LINK_64) std::memcpy(&all, RTA_DATA(t), std::min<size_t>(sizeof all, RTA_PAYLOAD(t)));
        }
    }
    ::close(nl);
    return all;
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

}  // namespace

// An adapter's hardware address. Android keeps the real ones from apps, but on Windows each network card and modem has one, and
// programs tell cards or computers apart by it. So it is made up of the disk's serial number: another for each adapter and each
// installed Windows, and the same every time. Its first byte says so: 2 is of an address that no manufacturer gave.
static void hardware_address(Interface& n) {
    if (n.type != 6 && n.type != 71 && n.type != 243) return;
    static const std::string serial = disk_serial();
    u64 h = 0xCBF29CE484222325ull;  // FNV-1a
    for (const char c : serial + n.name) h = (h ^ static_cast<u8>(c)) * 0x100000001B3ull;
    std::memcpy(n.address, &h, sizeof n.address);
    n.address[0] = static_cast<u8>((n.address[0] & 0xFC) | 2);
    n.address_length = sizeof n.address;
}

std::vector<Interface> interfaces() {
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
            hardware_address(n);
            all.push_back(std::move(n));
            it = all.end() - 1;
        }
        Interface::Address a{};
        std::memcpy(&a.a, i->ifa_addr, i->ifa_addr->sa_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in));
        a.prefix = prefix_of(i->ifa_netmask);
        it->addresses.push_back(a);
    }
    if (s >= 0) ::close(s);
    freeifaddrs(list);
    find_gateway(all);
    return all;
}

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
        case 243: return u"Cellular (" + widen(i.name) + u")";
        case 53: return u"VPN";
        default: return u"Ethernet (" + widen(i.name) + u")";
    }
}

void put_hardware_address(std::string& s, size_t at, const Interface& i) {  // {USHORT bytes; UCHAR[32]}
    put<u16>(s, at, i.address_length);
    put_bytes(s, at + 2, i.address, i.address_length);
}

void interface_row(const Interface& i, Row& r) {
    put(r.part[0], 0, i.luid());
    std::string& rw = r.part[1];
    rw.resize(0x444);
    put<u32>(rw, 16, 1);  // up, as the administrator has it
    put_counted(rw, 20, shown_name(i));
    put_hardware_address(rw, 0x218, i);
    std::string& dy = r.part[2];
    dy.resize(0xD8);
    put<u32>(dy, 0, i.up ? 1 : 2);
    put<u32>(dy, 8, i.up ? 1 : 2);  // media connected
    put<u32>(dy, 16, i.mtu);
    u64 speed = i.type == 24 ? 1073741824ull : 1000000000ull;
    put(dy, 24, speed);
    put(dy, 32, speed);
    // The counters. wininet takes an interface that no packet ever went through for one without a network, and programs that ask it
    // whether they are online then do not even try. Linux does not tell a broadcast from other packets, nor the bytes of each kind.
    const rtnl_link_stats64 t = traffic(i.index);
    const u64 many = std::min<u64>(t.multicast, t.rx_packets);
    put<u64>(dy, 0x40, t.rx_dropped);
    put<u64>(dy, 0x48, t.rx_errors);
    put<u64>(dy, 0x50, t.rx_bytes);
    put<u64>(dy, 0x58, t.rx_packets - many);
    put<u64>(dy, 0x60, many);  // to more than one
    put<u64>(dy, 0x70, t.tx_bytes);
    put<u64>(dy, 0x78, t.tx_packets);
    put<u64>(dy, 0x90, t.tx_errors);
    put<u64>(dy, 0x98, t.tx_dropped);
    put<u64>(dy, 0xA0, t.rx_bytes);  // of packets to one
    put<u64>(dy, 0xB8, t.tx_bytes);
    put<u32>(dy, 0xD0, 1);  // the compartment
    std::string& st = r.part[3];
    st.resize(0x258);
    put<u32>(st, 0, i.index);
    put_counted(st, 4, i.type == 24 ? u"Software Loopback Interface 1" : u"PocketNT network interface (" + widen(i.name) + u")");
    put<u32>(st, 520, i.type);
    put<u32>(st, 524, i.type == 24 ? 1 : 2);  // access: loopback, broadcast
    put<u32>(st, 532, 1);                      // a dedicated connection
    put_bytes(st, 536, i.guid_bytes, 16);
    put<u16>(st, 552, i.type != 24);
    put_hardware_address(st, 0x22A, i);  // the one it was made with
    put<u32>(st, 588, i.type != 24);
    put<u32>(st, 592, 0);
    if (i.type == 71) put<u32>(st, 596, 9);  // NdisPhysicalMediumNative802_11
}

// The same interface for GetAdaptersAddresses, and for GetIfEntry2Ex when it is asked for all but the counters.
void adapter_row(const Interface& i, Row& r) {
    put(r.part[0], 0, i.luid());
    std::string& dy = r.part[2];
    dy.resize(0x290);
    put<u32>(dy, 0, 1);  // the compartment
    put_counted(dy, 0x14, shown_name(i));
    put<u32>(dy, 0x218, i.up ? 1 : 2);
    put<u32>(dy, 0x220, i.mtu);
    put_hardware_address(dy, 0x224, i);
    put_hardware_address(dy, 0x246, i);  // the one it was made with
    u64 speed = i.type == 24 ? 1073741824ull : 1000000000ull;
    put<u32>(dy, 0x268, 1);  // up, as the administrator has it
    put(dy, 0x270, speed);
    put(dy, 0x278, speed);
    put<u32>(dy, 0x284, i.up ? 1 : 2);  // media connected
    std::string& st = r.part[3];
    st.resize(0x238);
    put<u32>(st, 0, i.index);
    put_counted(st, 4, i.type == 24 ? u"Software Loopback Interface 1" : u"PocketNT network interface (" + widen(i.name) + u")");
    put<u16>(st, 0x208, static_cast<u16>(i.type));
    put<u32>(st, 0x20C, i.type == 24 ? 1 : 2);
    put<u32>(st, 0x214, 1);  // a dedicated connection
    put_bytes(st, 0x218, i.guid_bytes, 16);
    put<u32>(st, 0x228, i.type != 24);  // has a connector
    put<u32>(st, 0x22C, i.type != 24);  // is hardware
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

// TCP's and UDP's sockets. Of TCP's there are three tables: of all, of the connections, and of those that listen.
void socket_rows(bool tcp, u32 table, std::vector<Row>& rows) {
    for (const ListedSocket& l : listed_sockets()) {
        if (l.tcp != tcp || (tcp && table == (l.listening ? 4 : 5))) continue;
        auto address = [](const sockaddr_in6& a) {
            std::string k(28, '\0');
            const bool v6 = a.sin6_family == AF_INET6;
            put<u16>(k, 0, v6 ? 23 : 2);
            put<u16>(k, 2, a.sin6_port);
            if (v6) put_bytes(k, 8, &a.sin6_addr, 16), put<u32>(k, 24, a.sin6_scope_id);
            else put_bytes(k, 4, &reinterpret_cast<const sockaddr_in&>(a).sin_addr, 4);
            return k;
        };
        Row r;
        r.part[0] = address(l.local);
        if (tcp) {
            r.part[0] += address(l.remote);
            r.part[2].resize(0x10);
            put<u32>(r.part[2], 0, l.listening ? 2 : 5);  // MIB_TCP_STATE_LISTEN, _ESTAB
        }
        r.part[3].resize(0x20);
        put<u32>(r.part[3], 12, static_cast<u32>(l.pid));
        rows.push_back(std::move(r));
    }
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
        socket_rows(tcp, table, rows);
        return true;
    }
    auto all = interfaces();
    if (module == MOD_NDIS) {
        for (auto& i : all) {
            Row r;
            if (table == 0) interface_row(i, r);
            else if (table == 2) put<u32>(r.part[0], 0, i.index), put(r.part[3], 0, i.luid());  // index to LUID
            else if (table == 1) adapter_row(i, r);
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
                if (std::none_of(i.addresses.begin(), i.addresses.end(), [&](auto& a) { return (a.a.sin6_family == AF_INET6) == v6; }))
                    continue;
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
                // The zone it is in of each scope: interface, link and subnet have the interface's number, wider ones are all one.
                for (u32 scope = 1; scope < 16; ++scope) put<u32>(r.part[1], 0x38 + 4 * scope, scope < 4 ? i.index : 1);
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
    std::string& d = out.part[2];
    d = best->part[0];
    d.resize(v6 ? 0x48 : 0x30);
    d += best->part[1].substr(0, 0x1C);
    d.resize(v6 ? 0x78 : 0x54);
    d += best->part[3].substr(0, 8);
    d.resize(v6 ? 0x98 : 0x68);
    for (auto& i : interfaces()) {
        if (i.luid() != luid) continue;
        put<u32>(d, v6 ? 0x80 : 0x5C, v6 ? 0 : i.index);
        for (auto& a : i.addresses) {
            if ((a.a.sin6_family == AF_INET6) != v6) continue;
            put_bytes(d, v6 ? 0x84 : 0x60, v6 ? reinterpret_cast<const void*>(&a.a.sin6_addr)
                                              : reinterpret_cast<const void*>(&reinterpret_cast<const sockaddr_in&>(a.a).sin_addr), n);
            break;
        }
    }
    return true;
}

// What a request says. A 32-bit program's has pointers and sizes of 32 bits: {two, module, table, two numbers}, then what is asked
// for, as pairs of an address and a size.
struct Asked {
    u64 in;
    u32 len;
    static u32 off(u32 o) { return o >= 0x28 ? 0x18 + (o - 0x28) / 2 : o == 0x24 ? 0x14 : o / 2; }
    u32 number(u32 o) const { return *gp<u32>(in + (g_wow ? off(o) : o)); }
    u64 word(u32 o) const { return g_wow ? number(o) : *gp<u64>(in + o); }
    bool has(u32 n) const { return len >= (g_wow ? off(n) : n); }
};

void copy_part(const std::string& s, u64 to, u32 n) {
    std::memset(gp<void>(to), 0, n);
    std::memcpy(gp<void>(to), s.data(), std::min<size_t>(n, s.size()));
}

}  // namespace

NTSTATUS nsi_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    info = 0;
    const Asked q{in, in_len};
    if (code == 0x12001F && q.has(0x48)) {  // register for changes: {.., +0x40: where a handle goes}
        static std::atomic<u64> next{1};
        if (u64 to = q.word(0x40)) put_word(to, next++);
        alpc_nsi_service();
        return st::SUCCESS;
    }
    if (code == 0x120023) return st::SUCCESS;  // the end of that
    // Set a row {.., +0x24 action, +0x28 key, size, +0x38 data, size}. For the table of echo requests
    // that sends one (6), and forgets it (7).
    if (code == 0x120013 && q.has(0x48) && q.word(0x10) && q.number(0x18) == 4) {
        u32 module = *gp<u32>(q.word(0x10) + 8), action = q.number(0x24);
        bool v6 = module == MOD_IPV6;
        if ((v6 || module == MOD_IPV4) && action == 7) return st::SUCCESS;
        if ((v6 || module == MOD_IPV4) && action == 6 && q.number(0x30) >= 0x20 && q.number(0x40) >= (v6 ? 0x58 : 0x48))
            return icmp_echo(v6, q.word(0x28), q.word(0x38));
    }
    if (code != 0x120007 && code != 0x12000F && code != 0x12001B) {
        PN_INFO("[nsi] request %x (%u bytes) not supported", code, in_len);
        for (u32 i = 0; i + 8 <= in_len; i += 8) PN_TRACE("    +%02x: %016llx", i, (unsigned long long)*gp<u64>(in + i));
        return st::NOT_SUPPORTED;
    }
    if (!q.has(0x48)) return st::INVALID_PARAMETER;
    u64 id = q.word(0x10);
    if (!id) return st::INVALID_PARAMETER;
    u32 module = *gp<u32>(id + 8), table = q.number(0x18);
    std::vector<Row> rows;
    if (table == 0 && (module == MOD_IPV4 || module == MOD_IPV6) && (code == 0x120007 || code == 0x12000F)) {
        Row r;
        u64 key = q.word(0x28);
        u32 size = q.number(0x30);
        if (!key || !best_route(module == MOD_IPV6, key, size, r)) return 0xC000023C;  // STATUS_NETWORK_UNREACHABLE
        r.part[0].assign(gp<char>(key), size);  // so that it is found below
        rows.push_back(std::move(r));
    } else if (!table_rows(module, table, rows)) {
        PN_INFO("[nsi] %x: module %x table %u not supported", code, module, table);
        return st::NOT_SUPPORTED;
    }
    PN_TRACE("    nsi %x: module %x table %u, %zu rows", code, module, table, rows.size());
    auto find = [&](u64 key, u32 size) -> Row* {
        for (auto& r : rows)
            if (!size || (r.part[0].size() >= size && std::memcmp(r.part[0].data(), gp<void>(key), size) == 0)) return &r;
        return nullptr;
    };
    u64 key = q.word(0x28);
    u32 key_size = q.number(0x30);
    switch (code) {
        case 0x120007: {  // one field: {..., kind of part, data, size, offset}
            Row* r = find(key, key ? key_size : 0);
            if (!r) return st::NOT_FOUND;
            const std::string& p = r->part[1 + std::min<u32>(q.number(0x38), 2)];
            u64 to = q.word(0x40);
            u32 n = q.number(0x48), at = *gp<u32>(in + (g_wow ? 0x2C : 0x4C));
            copy_part(at < p.size() ? p.substr(at) : std::string(), to, n);
            info = out_len;
            return st::SUCCESS;
        }
        case 0x12000F: {  // all of a row
            Row* r = find(key, key ? key_size : 0);
            if (!r) return st::NOT_FOUND;
            for (int k = 1; k < 4; ++k)
                if (u64 to = q.word(0x28 + 16 * k)) copy_part(r->part[k], to, q.number(0x30 + 16 * k));
            info = out_len;
            return st::SUCCESS;
        }
        case 0x12001B: {  // the whole table
            if (!q.has(0x70)) return st::INVALID_PARAMETER;
            u64 room = q.word(0x68);
            bool any = false;
            for (int k = 0; k < 4; ++k) {
                u64 to = q.word(0x28 + 16 * k);
                u32 n = q.number(0x30 + 16 * k);
                if (!to || !n) continue;
                any = true;
                for (u64 i = 0; i < rows.size() && i < room; ++i) copy_part(rows[i].part[k], to + n * i, n);
            }
            put_word(in + (g_wow ? 0x38 : 0x68), any ? std::min<u64>(room, rows.size()) : rows.size());
            info = out_len;
            return any && rows.size() > room ? 0x80000005 : st::SUCCESS;
        }
    }
    return st::NOT_SUPPORTED;
}

}  // namespace pn
