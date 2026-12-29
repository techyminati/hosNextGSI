// SPDX-License-Identifier: AGPL-3.0-only
// The two HarmonyOS that can be installed: Huawei's own update packages, from its own server.
// From Droidmony's Firmware.kt.
#pragma once

#include <stdint.h>
#include <string.h>

namespace hosnext {

struct System {
    const char* kind;     // as in persist.hosnext.system, and its folder in /data/hosnext
    const char* name;
    const char* machine;  // whose firmware it is
    const char* version;
    const char* models;   // the package's own deviceModel is one of these
    const char* url;
    uint64_t size;        // of the package
    uint64_t room;        // free space needed while it is installed
    uint64_t kept;        // and what it takes afterwards
};

#define HOSNEXT_HOTA "https://update.dbankcdn.com/download/data/pub_13/HWHOTA_hota_900_9"
constexpr System kSystems[] = {
        {"phone", "HarmonyOS 7", "Pura 70 Pro+", "7.0.0.107 SP8", "HBN-AL00;HBN-AL10;HBN-AL80",
         HOSNEXT_HOTA "/6e/v3/v8JuxUb2TBejup8P2vgrrQ/full/update_full_base.zip", 7050120690,
         13000000000, 11500000000},
        {"pc", "HarmonyOS 7 Desktop", "MateBook Pro", "7.0.0.105 SP10", "HAD-W24",
         HOSNEXT_HOTA "/b3/v3/1T3Rl5lJSrmu4ysms3HOZw/full/update_full_base.zip", 11960779168,
         21500000000, 12500000000},
};
#undef HOSNEXT_HOTA

inline const System* systemOf(const char* kind) {
    for (const System& s : kSystems)
        if (!strcmp(s.kind, kind)) return &s;
    return nullptr;
}

}  // namespace hosnext
