// SPDX-License-Identifier: AGPL-3.0-only
// The secrets of a new device's security chip. From Droidmony's Chip.kt.
#pragma once

#include <string>

namespace hosnext {

// Makes them in dir (root/dev/msh_tee). Once per device, never replaced and never taken from
// another one. Refuses if there is anything already.
void provision(const std::string& dir);

}  // namespace hosnext
