// SPDX-License-Identifier: AGPL-3.0-only
// The firmware's C library, rewritten for the runtime. From Droidmony's Firmware.kt.
#pragma once

#include <cstdint>
#include <set>
#include <string>

namespace hosnext {

// The C library as the firmware has it, out of one that was changed.
std::string pristine(std::string d);

// Every system call whose answer has to be msh's becomes a jump to a stub; the runtime maps the
// stubs behind the library. Changes d and gives the stubs.
std::string library(std::string& d, uint64_t entry, const std::set<int>& ours);

}  // namespace hosnext
