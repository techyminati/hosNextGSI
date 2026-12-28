// The host's trusted certificate authorities.
#pragma once
#include <string>
#include <vector>

#include "nt.hpp"

namespace pn {

struct Root {
    std::string name;      // SHA-1 of the certificate, as the registry names it
    std::vector<u8> blob;  // the value that holds it
};
std::vector<Root> host_roots();

}  // namespace pn
