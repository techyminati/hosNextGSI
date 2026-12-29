// \Device\Nsi: the network store, where iphlpapi and dnsapi read interfaces, addresses, routes and
// connections. And the name server the interfaces point to.
#pragma once
#include <netinet/in.h>

#include <string>
#include <vector>

#include "../nt.hpp"

namespace pn {

NTSTATUS nsi_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);

// Sends an echo request (nt/icmp.cpp). `key` and `data` are the row's; the answer comes as a change of it.
NTSTATUS icmp_echo(bool v6, u64 key, u64 data);

// A socket of a program in this session (nt/afd.cpp).
struct ListedSocket {
    u64 pid = 0;
    bool tcp = false, listening = false;
    sockaddr_in6 local{}, remote{};  // or sockaddr_in
};
std::vector<ListedSocket> listed_sockets();

struct Interface {
    std::string name;   // the host's
    u32 index = 0;
    u32 type = 6;       // IF_TYPE_*
    u32 mtu = 1500;
    bool up = false;
    std::u16string guid;  // with braces
    u8 guid_bytes[16] = {};
    u8 address[6] = {};         // of the hardware, as programs see it
    u16 address_length = 0;     // 0: it has none
    struct Address {
        sockaddr_in6 a;  // or a sockaddr_in
        u8 prefix;
    };
    std::vector<Address> addresses;
    bool gateway = false;       // the default route goes here
    u32 gateway4 = 0;           // 0 with `gateway`: unknown
    u64 luid() const { return static_cast<u64>(type) << 48 | static_cast<u64>(index) << 24; }
};
std::vector<Interface> interfaces();

// The virtual name server (dns.cpp): programs see kNameServer:53; its socket is on a port of the
// loopback interface, which the socket layer puts in place of it.
constexpr u32 kNameServer = 0xC0000235;  // 192.0.2.53, an address nobody has (RFC 5737)
u16 name_server_port();                  // starts it; host order

}  // namespace pn
