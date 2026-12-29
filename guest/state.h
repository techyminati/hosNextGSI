// SPDX-License-Identifier: AGPL-3.0-only
// Network, traffic, battery and brightness in the words HarmonyOS' drivers read.
// From Droidmony's Net.java, Main.java, Link.kt and Glow.kt.
#pragma once

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <cctype>
#include <string>
#include <utility>
#include <vector>

namespace hosnext {

// run/net's kinds of connection.
enum Kind { kOff = 0, kCable = 1, kWifi = 2, kMobile = 3 };

// The Wi-Fi network in use; empty ssid when there is none HarmonyOS could be shown.
struct Wifi {
    std::string ssid, bssid;
    int rssi = -50, freq = 2412, speed = 72;
    int security = 0;  // Android's numbers: 0 open, 2 WPA2, 4 SAE, 6 OWE
};

// Addresses as they lie in memory (in_addr.s_addr).
struct Connection {
    uint32_t ip = 0, gateway = 0, dns = 0;
    int prefix = 24;
    Kind kind = kOff;
};

inline std::string netLine(const Connection& c) {
    return std::to_string(c.ip) + " " + std::to_string(c.prefix) + " " + std::to_string(c.gateway) +
           " " + std::to_string(c.dns) + " " + std::to_string(c.kind) + "\n";
}

inline std::string dotted(uint32_t a) {
    return std::to_string(a & 255) + "." + std::to_string(a >> 8 & 255) + "." +
           std::to_string(a >> 16 & 255) + "." + std::to_string(a >> 24);
}

inline std::string netmask(int prefix) {
    const uint32_t m = prefix <= 0 ? 0 : ~0u << (32 - std::min(prefix, 32));
    return std::to_string(m >> 24) + "." + std::to_string(m >> 16 & 255) + "." +
           std::to_string(m >> 8 & 255) + "." + std::to_string(m & 255);
}

inline std::string wifiText(const Wifi& w) {
    if (w.ssid.empty()) return "";
    std::string name = w.ssid;
    std::replace(name.begin(), name.end(), '\n', ' ');
    return "ssid=" + name + "\nbssid=" + w.bssid + "\nrssi=" + std::to_string(w.rssi) +
           "\nfreq=" + std::to_string(w.freq) + "\nspeed=" + std::to_string(w.speed) +
           "\nsecurity=" + std::to_string(w.security) + "\n";
}

// hosnext-wifi's word for a kind of lock as Android's number; -1: HarmonyOS could not show it.
inline int securityNumber(const std::string& s) {
    return s == "open" ? 0 : s == "psk" ? 2 : s == "sae" ? 4 : s == "owe" ? 6 : -1;
}

inline std::vector<std::string> fields(const std::string& s, char by) {
    std::vector<std::string> out(1);
    for (char c : s) {
        if (c == '\n') break;
        if (c == by) {
            out.emplace_back();
        } else {
            out.back() += c;
        }
    }
    return out;
}

// HarmonyOS' file of known networks with this one added, as if its password had been typed there,
// so that it joins by itself. The password is made up: drivers/wifi needs none.
inline std::string knownNetworks(const std::string& old, const Wifi& w) {
    const char* key = w.security == 0   ? "NONE"
                      : w.security == 2 ? "WPA-PSK"
                      : w.security == 4 ? "SAE"
                      : w.security == 6 ? "OWE"
                                        : nullptr;
    if (w.ssid.empty() || !key) return old;
    std::string hex;
    for (unsigned char c : w.ssid) {
        char two[3];
        snprintf(two, sizeof(two), "%02x", c);
        hex += two;
    }
    std::string lower = old;
    for (char& c : lower) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
    if (lower.find("hexssid=" + hex + "\n") != std::string::npos) return old;
    int n = 1;
    const std::string head = "[WifiDeviceConfig_";
    for (size_t at = 0; (at = old.find(head, at)) != std::string::npos; at += head.size()) n++;
    std::string name = w.ssid;
    for (char& c : name) {
        if (c == ';' || c == '#' || c == '\n') c = '_';
    }
    const bool open = w.security == 0 || w.security == 6;
    const std::string e = "    ";
    return old + head + std::to_string(n) + "] {\n" + e + "<WifiDeviceConfig>\n" + e +
           "version=-1\n" + e + "instanceId=0\n" + e + "uid=1000\n" + e + "bssid=" + w.bssid +
           "\n" + e + "userSelectBssid=\n" + e + "ssid=" + name + "\n" + e + "HexSsid=" + hex +
           "\n" + e + "hiddenSSID=0\n" + e + "keyMgmt=" + key + "\n" + e +
           "isAllowAutoConnect=1\n" + e + "preSharedKey=" + (open ? "" : "msh-no-password") + "\n" +
           e + "wepTxKeyIndex=0\n" + e + "</WifiDeviceConfig>\n\n}\n";
}

// One interface's counters, in the order HarmonyOS' table has them.
struct Traffic {
    uint64_t rxPackets = 0, rxBytes = 0, txPackets = 0, txBytes = 0;
};

// Reads an interface's line of /proc/net/dev.
inline bool deviceTraffic(const std::string& table, const std::string& iface, Traffic* out) {
    for (size_t at = 0; at < table.size();) {
        size_t end = table.find('\n', at);
        if (end == std::string::npos) end = table.size();
        const std::string line = table.substr(at, end - at);
        at = end + 1;
        const size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        const size_t from = line.find_first_not_of(' ');
        if (line.substr(from, colon - from) != iface) continue;
        const char* p = line.c_str() + colon + 1;
        uint64_t v[10];
        for (uint64_t& n : v) {
            char* next;
            n = strtoull(p, &next, 10);
            if (next == p) return false;
            p = next;
        }
        *out = {v[1], v[0], v[9], v[8]};
        return true;
    }
    return false;
}

// HarmonyOS' brightness, 1 to 255, from the setting of 1 to 100.
inline int brightness(int percent) {
    const float level = static_cast<float>(std::clamp(percent, 1, 100)) / 100;
    return std::clamp(static_cast<int>(level * 255 + .5f), 1, 255);
}

struct Battery {
    bool present = true;
    std::string status = "Unknown", health = "Unknown", technology = "Li-ion";
    int capacity = 50, temp = 250;
    long long voltage = 4000000, current = 0, charge = 0;  // uV, uA, uAh
    std::string charger = "USB";                           // Mains, Wireless or USB
    bool plugged = false;
};

// The files of /sys/class/power_supply/battery, as name and value.
inline std::vector<std::pair<std::string, std::string>> batteryFiles(const Battery& b) {
    const long long uah = b.charge > 0 ? b.charge : b.capacity * 40000LL;
    const std::string current = std::to_string(b.current);
    return {{"type", "Battery"},
            {"present", b.present ? "1" : "0"},
            {"status", b.status},
            {"health", b.health},
            {"technology", b.technology},
            {"temp", std::to_string(b.temp)},
            {"voltage_now", std::to_string(b.voltage)},
            {"current_now", current},
            {"current_avg", current},
            {"charge_counter", std::to_string(uah)},
            {"charge_now", std::to_string(uah)},
            {"charge_full", std::to_string(b.capacity > 0 ? uah * 100 / b.capacity : 4000000)},
            {"capacity", std::to_string(b.capacity)}};
}

// The kernel's news of a change, as the runtime hands it to HarmonyOS.
inline std::string batteryEvent(const Battery& b) {
    std::string s =
            "change@/devices/platform/msh_battery/power_supply/battery\nACTION=change\n"
            "DEVPATH=/devices/platform/msh_battery/power_supply/battery\n"
            "SUBSYSTEM=power_supply\nPOWER_SUPPLY_NAME=battery\n";
    for (auto [name, value] : batteryFiles(b)) {
        for (char& c : name) c = static_cast<char>(toupper(static_cast<unsigned char>(c)));
        s += "POWER_SUPPLY_" + name + "=" + value + "\n";
    }
    return s;
}

}  // namespace hosnext
