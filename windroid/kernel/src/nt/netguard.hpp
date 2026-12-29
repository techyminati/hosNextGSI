// Which datagrams and connections from outside this device a socket gets. Windows has its firewall for that; here its
// rules are kept but reach no socket, and the services would be open to every network that the phone is in. So:
//   a listening socket takes connections over the loopback interface only, as if it were bound to 127.0.0.1;
//   a datagram socket gets what comes from this device, and answers from those it has sent something to.
// The program notices nothing: the address of its socket stays the one it asked for. The host's kernel does the work,
// so to others such a port does not exist. POCKETNT_NET_OPEN=1 leaves all of it out.
#pragma once
#include <netinet/in.h>
#include <sys/socket.h>

#include <string>
#include <vector>

#include "../nt.hpp"

namespace pn {

// The IPv4 address in it, which may be inside an IPv6 one (::ffff:a.b.c.d), or null.
in_addr* v4_of(sockaddr_storage& a);

struct Peer {
    enum Kind : u8 { V4, V6, Group };  // Group: a multicast or broadcast address; anyone may answer, from its port
    Kind kind = V4;
    u8 address[16] = {};
    u16 port = 0;
    bool operator==(const Peer& o) const = default;
};

// Before listen(). False if the host does not do it: Linux before 5.7 asks for a right to hold a socket to an interface.
// Then the port is visible, and who connects has to be looked at with from_this_device().
bool guard_listener(int fd);
bool from_this_device(int connection, sockaddr_storage peer);

// POCKETNT_OFFLINE=1, for trying programs one does not know: nothing is sent to another device, no name is asked for,
// and each attempt is in the log. True if `to` (or null: a name server) is out of reach therefore; errno says so, too.
bool offline(const sockaddr_storage* to);

// Of one datagram socket. It goes with the socket to another process (encode); from then on each process adds its own.
class Peers {
public:
    bool guard(int fd) const;  // as they are now; for a new socket: nobody. False, with errno
    void sends_to(int fd, sockaddr_storage to);
    std::string encode() const;
    size_t decode(const std::string& s);  // how much of it that was

private:
    static constexpr size_t kMost = 64;  // the one that was not used for the longest time makes room
    std::vector<Peer> peers;
};

}  // namespace pn
