#pragma once
#include <vector>

#include "nt.hpp"

namespace pn {

// For debugging: POCKETNT_APISET="set=host.dll;set=host.dll" gives API sets another host than apisetschema.dll
// does, in the copy of the schema that programs read. Without it nothing changes.
void redirect_api_sets(std::vector<u8>& schema);

}  // namespace pn
