// \Device\Nsi: the network store, where iphlpapi and dnsapi read interfaces, addresses, routes and
// connections. And the name server the interfaces point to.
#pragma once
#include <netinet/in.h>

#include <string>
#include <vector>

#include "../file.hpp"
#include "../nt.hpp"
#include "../syscall.hpp"

namespace pn {

NTSTATUS nsi_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
// NsiRequestChangeNotification: a request that is done when a table changes.
constexpr u32 NSI_AWAIT_CHANGE = 0x12003F, NSI_CANCEL_AWAIT = 0x120040;
void retry_with_network();  // retry_io() from now on whenever the app tells something of the phone
NTSTATUS nsi_await_change(Call& c, const std::shared_ptr<File>& f);

// Sends an echo request (nt/icmp.cpp). `key` and `data` are the row's; the answer comes as a change of it.
NTSTATUS icmp_echo(bool v6, u64 key, u64 data);

// Tells the NSI service that a row of one of IP's tables is another now; from there programs hear of it. `data` is the
// part of the row that changed, if it is known.
enum class NsiChange : u16 { Value, Added, Gone };
bool nsi_tell(bool v6, u32 table, const void* key, u32 key_size, const void* data, u32 data_size, NsiChange what);

struct Interface {
    std::string name;   // the host's
    u32 index = 0;
    u32 type = 6;       // IF_TYPE_*
    u32 mtu = 1500;
    bool up = false;
    std::u16string guid;  // with braces
    u8 guid_bytes[16] = {};
    struct Address {
        sockaddr_in6 a;  // or a sockaddr_in
        u8 prefix;
    };
    std::vector<Address> addresses;
    bool gateway = false;       // the default route goes here
    bool internet = true;       // Android has found the internet behind it, or has said nothing
    bool v4 = false, v6 = false;  // which protocols it has, also when the addresses are gone
    u32 gateway4 = 0;           // 0 with `gateway`: unknown
    u32 fixed = 0;              // one of the phone's two adapters: the number in its LUID, whatever the index is now
    u64 luid() const { return static_cast<u64>(type) << 48 | static_cast<u64>(fixed ? fixed : index) << 24; }
};
// `every`: with the phone's Wi-Fi adapter also where Windows does not get it.
std::vector<Interface> interfaces(bool every = false);
u64 link_speed(const Interface& i);  // bits a second

// The virtual name server (dns.cpp): programs see kNameServer:53; its socket is on a port of the
// loopback interface, which the socket layer puts in place of it.
constexpr u32 kNameServer = 0xC0000235;  // 192.0.2.53, an address nobody has (RFC 5737)
u16 name_server_port();                  // starts it; host order

}  // namespace pn
