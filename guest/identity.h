// SPDX-License-Identifier: AGPL-3.0-only
// The machine HarmonyOS thinks it runs on, and the numbers of its screen.
// From Droidmony's Identity.kt, Panel.kt and Mouse.kt.
#pragma once

#include <math.h>
#include <stdint.h>
#include <stdio.h>

#include <algorithm>
#include <map>
#include <random>
#include <string>
#include <vector>

#include "text.h"

namespace hosnext {

// "DRMY" and twelve random signs, so that the number belongs to no real device.
inline std::string newSerial() {
    static const char signs[] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    std::random_device random;
    std::uniform_int_distribution<int> pick(0, sizeof(signs) - 2);
    std::string s = "DRMY";
    for (int i = 0; i < 12; i++) s += signs[pick(random)];
    return s;
}

inline bool validSerial(const std::string& s) {
    return s.size() >= 6 && s.size() <= 32 &&
           s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == std::string::npos;
}

inline uint64_t mixSerial(const std::string& serial, int salt) {
    uint64_t h = 14695981039346656037ull;
    for (unsigned char c : serial) h = (h ^ c) * 1099511628211ull;
    return (h ^ static_cast<uint64_t>(salt)) * 1099511628211ull;
}

// Fifteen digits, the last one a check digit.
inline std::string imei(const std::string& serial, int slot) {
    uint64_t h = mixSerial(serial, slot);
    std::string digits = "86";
    for (int i = 0; i < 12; i++) {
        h = h * 6364136223846793005ull + 1442695040888963407ull;
        digits += static_cast<char>('0' + (h >> 32) % 10);
    }
    int sum = 0;
    for (size_t i = 0; i < digits.size(); i++) {
        const int v = digits[i] - '0';
        sum += i % 2 == 0 ? v : v * 2 / 10 + v * 2 % 10;
    }
    return digits + static_cast<char>('0' + (10 - sum % 10) % 10);
}

inline std::string meid(const std::string& serial, int slot) {
    const uint64_t h = mixSerial(serial, slot + 2);
    char s[16];
    snprintf(s, sizeof(s), "A00000%08X", static_cast<uint32_t>(h ^ (h >> 32)));
    return s;
}

// What drivers/sim reads about the modem.
inline std::string modemText(const std::string& serial, const std::string& baseband) {
    std::string s = "baseband=" + baseband + "\n";
    for (int i = 0; i < 2; i++) {
        const std::string n = std::to_string(i);
        s += "imei" + n + "=" + imei(serial, i) + "\nmeid" + n + "=" + meid(serial, i) + "\n";
    }
    return s;
}

inline std::string trim(const std::string& s) {
    size_t from = 0, to = s.size();
    while (from < to && isSpace(s[from])) from++;
    while (to > from && isSpace(s[to - 1])) to--;
    return s.substr(from, to - from);
}

// The value of "key=value" among the lines of a parameter file, without quotes.
inline std::string parameter(const std::string& file, const std::string& key) {
    for (size_t at = 0; at < file.size();) {
        size_t end = file.find('\n', at);
        if (end == std::string::npos) end = file.size();
        const std::string line = file.substr(at, end - at);
        const size_t equals = line.find('=');
        if (equals != std::string::npos && trim(line.substr(0, equals)) == key) {
            std::string v = trim(line.substr(equals + 1));
            while (!v.empty() && v.front() == '"') v.erase(0, 1);
            while (!v.empty() && v.back() == '"') v.pop_back();
            return v;
        }
        at = end + 1;
    }
    return "";
}

// The file init reads before the firmware's own (/proc/dsmm/dsl). With no settings of a user
// there is one thing to say: draw glass as richly as the firmware can.
inline std::string firstParameters(const std::string& firmware) {
    const std::string glass = "const.hds.immersive_material_level";
    for (size_t at = 0; (at = firmware.find(glass, at)) != std::string::npos; at++) {
        const size_t line = at == 0 ? 0 : firmware.rfind('\n', at - 1) + 1;
        const size_t after = skipSpace(firmware, at + glass.size());
        if (trim(firmware.substr(line, at - line)).empty() &&
            (after >= firmware.size() || firmware[after] == '=' || firmware[at + glass.size()] == '\n')) {
            return glass + "=0\n";
        }
    }
    return "";
}

// Which of the firmware's models to be: the one of the machine the package was made for, else the
// first. `all` has each model's parameters by its number ("HBN-AL10").
inline std::string variantOf(const std::map<std::string, std::string>& all,
                             const std::string& machine) {
    auto bare = [](const std::string& s) { return s.rfind("HUAWEI ", 0) == 0 ? s.substr(7) : s; };
    for (const auto& [model, file] : all) {
        std::string name = parameter(file, "const.product.name");
        if (name.empty()) name = parameter(file, "const.product.marketname");
        if (bare(name) == bare(machine)) return model;
    }
    return all.empty() ? "" : all.begin()->first;
}

// The kernel's command line, where init finds what a Huawei boot loader tells it. The last word is
// one nobody reads: init takes the end of the line for a part of the last value and refuses it.
inline std::string cmdline(const std::string& original, const std::string& serial,
                           const std::string& zone, const std::string& variant,
                           const std::string& country) {
    static const char* const ours[] = {"devmodel",     "certifiedModel",      "vendorcountry",
                                       "oemSn",        "ohos.boot.sn",        "ohos.boot.msh_zone",
                                       "quiet"};
    std::string out;
    auto add = [&](const std::string& word) { out += out.empty() ? word : " " + word; };
    for (size_t at = skipSpace(original, 0); at < original.size();) {
        size_t end = at;
        while (end < original.size() && !isSpace(original[end])) end++;
        const std::string word = original.substr(at, end - at);
        const std::string key = word.substr(0, word.find('='));
        if (std::none_of(std::begin(ours), std::end(ours), [&](const char* k) { return key == k; })) {
            add(word);
        }
        at = skipSpace(original, end);
    }
    if (!variant.empty()) {
        add("devmodel=" + variant);
        add("certifiedModel=" + variant);
    }
    if (!country.empty()) add("vendorcountry=" + country);
    if (!serial.empty()) add("oemSn=" + serial);
    if (!zone.empty()) add("ohos.boot.msh_zone=" + zone);
    add("ohos.boot.sn=" + (serial.empty() ? "0" : serial));
    add("quiet");
    return out + "\n";
}

// The density for a phone: 360 dp across the short side.
inline int phoneDpi(int shortPx) {
    return std::clamp(static_cast<int>(lround(shortPx * 160.0 / 360)), 80, 640);
}

// The computer's desktop: 600 dp high at least, about 160 dp an inch on large screens.
inline int pcDpi(int shortPx, int ppi) {
    const int physical = shortPx > 0 && ppi >= 100 && ppi <= 800
                                 ? static_cast<int>(lround(shortPx * 160.0 / ppi))
                                 : 600;
    const int size = std::max(600, (physical + 10) / 20 * 20);
    return std::clamp(static_cast<int>(lround(shortPx * 160.0 / size)), 80, 640);
}

// The "standard_ppi" with which one step of the mouse is one dot on HarmonyOS' screen.
inline double standardMousePpi(int width, int height, int dots) {
    // Whole millimetres, as drivers/display tells HarmonyOS.
    const double w = width * 254 / (dots * 10), h = height * 254 / (dots * 10);
    const double inches = hypot(w, h) / 25.4;
    const int whole = static_cast<int>(inches);
    const double factor = whole <= 0   ? 1.0
                          : whole < 8  ? 0.7
                          : whole < 18 ? 1.0
                          : whole < 27 ? 1.2
                          : whole < 55 ? 1.6
                                       : 2.4;
    return hypot(width, height) / inches * factor;
}

}  // namespace hosnext
