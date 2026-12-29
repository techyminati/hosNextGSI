// SPDX-License-Identifier: GPL-3.0-or-later
// What would stop HarmonyOS on this device.
#pragma once

#include <string>
#include <vector>

#include "../setup/systems.h"

namespace hosnext {

enum class Level { kOk, kWarn, kFail };

struct Check {
    std::string name, result;
    Level level;
    std::string details;  // lines: what the phone lacks
};

// The processor, kernel, page size, memory, GPU and storage for `system`: quick enough for every
// boot. `data` is /data/hosnext.
std::vector<Check> phoneChecks(const std::string& data, const System& system);
// What an install has to itself: the free storage, and what is downloaded already.
long long availableFor(const std::string& data);

}  // namespace hosnext
