// The order in which to try the addresses of a host.
#pragma once

#include <sys/socket.h>

#include <vector>

namespace pn {

// Indices into the list, best first, by the rules of RFC 6724 (destination address selection). IPv4 addresses may
// come as they are or mapped into IPv6.
std::vector<unsigned> address_order(const std::vector<sockaddr_storage>& list);

}  // namespace pn
