// SPDX-License-Identifier: GPL-3.0-or-later
// hosnext-guest: what HarmonyOS is told about the phone.
#pragma once

#include <sys/system_properties.h>

#include <string>

#include "state.h"

namespace hosnext {

// The folders of one installed HarmonyOS.
struct Container {
    std::string base;  // /data/hosnext/KIND
    std::string root;  // HarmonyOS' "/"
    std::string run;   // what the runtime reads
    std::string msh;   // root/dev/msh, what the drivers read
    bool pc = false;
};

inline Container containerOf(const std::string& kind) {
    const std::string base = "/data/hosnext/" + kind;
    return {base, base + "/root", base + "/run", base + "/root/dev/msh", kind == "pc"};
}

inline std::string property(const char* name, const std::string& otherwise) {
    char value[PROP_VALUE_MAX] = {};
    return __system_property_get(name, value) > 0 ? value : otherwise;
}

inline std::string timeZone() { return property("persist.sys.timezone", "GMT"); }

// network.cpp: the connection of the moment and the Wi-Fi network in it.
Connection connection(const Container& c, Wifi* wifi, std::string* iface);
// run/net, dev/msh/{net,wifi,sim,sim1} and the network HarmonyOS joins by itself.
void tellNetwork(const Container& c, const Connection& now, const Wifi& wifi);

// follow.cpp
void tellBattery(const Container& c);
void tellZone(const Container& c);
void tellBrightness(const Container& c);
int follow(const Container& c);

// prepare.cpp
int prepare(const Container& c, const std::string& kind);

}  // namespace hosnext
