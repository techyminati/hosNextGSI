// SPDX-License-Identifier: AGPL-3.0-only
// The changes made to HarmonyOS' own configuration files before it starts, as text in, text out.
// From Droidmony's Main.java.
#pragma once

#include <string>

namespace hosnext {

inline bool isSpace(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }

inline size_t skipSpace(const std::string& s, size_t at) {
    while (at < s.size() && isSpace(s[at])) at++;
    return at;
}

// Where `word` ends if it stands at `at` after any white space, else npos.
inline size_t expect(const std::string& s, size_t at, const std::string& word) {
    at = skipSpace(s, at);
    return s.compare(at, word.size(), word) == 0 ? at + word.size() : std::string::npos;
}

inline std::string replaceAll(std::string s, const std::string& from, const std::string& to) {
    for (size_t at = 0; (at = s.find(from, at)) != std::string::npos; at += to.size()) {
        s.replace(at, from.size(), to);
    }
    return s;
}

// Puts `value` between the first `open` and the "<" after it.
inline std::string setElement(std::string s, const std::string& open, const std::string& value) {
    const size_t at = s.find(open);
    if (at == std::string::npos) return s;
    const size_t from = at + open.size(), to = s.find('<', from);
    if (to != std::string::npos) s.replace(from, to - from, value);
    return s;
}

// The display's density and, as no camera hole is known of, none.
inline std::string displayConfig(std::string s, int dpi) {
    s = setElement(s, "<dpi>", std::to_string(dpi));
    s = setElement(s, "<cutoutArea>", "0 0 0 0");
    return setElement(s, "<defaultDisplayCutoutPath>", "");
}

inline std::string standardPpi(std::string s, const std::string& value) {
    const std::string key = "\"standard_ppi\": ";
    for (size_t at = 0; (at = s.find(key, at)) != std::string::npos;) {
        at += key.size();
        size_t end = at;
        while (end < s.size() && (s[end] == '.' || (s[end] >= '0' && s[end] <= '9'))) end++;
        if (end > at) s.replace(at, end - at, value);
    }
    return s;
}

// No suspend to disk: both settings off in the firmware's table of start values, and the second
// one added where only the first is there.
inline std::string noHibernate(std::string s) {
    const std::string first = "\"settings.power.enable_hibernate\"";
    for (const char* name : {"enable_hibernate\"", "hibernate_flag\""}) {
        const std::string key = std::string("\"settings.power.") + name;
        for (size_t at = 0; (at = s.find(key, at)) != std::string::npos; at += key.size()) {
            size_t p = expect(s, at + key.size(), ",");
            if (p != std::string::npos) p = expect(s, p, "\"value\"");
            if (p != std::string::npos) p = expect(s, p, ":");
            if (p != std::string::npos) p = expect(s, p, "\"");
            if (p != std::string::npos && p < s.size() && s[p] == '1') s[p] = '0';
        }
    }
    if (s.find("hibernate_flag") != std::string::npos) return s;
    for (size_t at = 0; (at = s.find('{', at)) != std::string::npos; at++) {
        if (expect(s, at + 1, "\"name\": " + first) == std::string::npos) continue;
        s.insert(at, "{ \"name\": \"settings.power.hibernate_flag\", \"value\": \"0\" },\n    ");
        break;
    }
    return s;
}

// The boot picture's sound, where the firmware names none.
inline std::string bootSound(std::string s, const std::string& path) {
    const std::string key = "\"cust.bootanimation.sounds\"";
    for (size_t at = 0; (at = s.find(key, at)) != std::string::npos; at += key.size()) {
        size_t p = expect(s, at + key.size(), ":");
        if (p != std::string::npos) p = expect(s, p, "\"");
        if (p != std::string::npos && p < s.size() && s[p] == '"') s.insert(p, path);
    }
    return s;
}

// Without the treatment for the microphones of Huawei's own machines.
inline std::string plainMicrophone(std::string s) {
    for (const char* chain : {"RECORD", "TRANS", "VOICE_MESSAGE"}) {
        const std::string line = std::string("<devicePort type=\"DEVICE_TYPE_MIC\" ") +
                                 "effectChain=\"EFFECTCHAIN_" + chain + "\"/>";
        for (size_t at; (at = s.find(line)) != std::string::npos;) {
            size_t from = at;
            while (from > 0 && isSpace(s[from - 1])) from--;
            s.erase(from, at + line.size() - from);
        }
    }
    return s;
}

// Music that an earlier start set to full goes back to the firmware's value.
inline std::string musicVolume(const std::string& s, bool pc) {
    const std::string key = "type=\"MUSIC\" minidx=\"0\" maxidx=\"15\" defaultidx=\"";
    return replaceAll(s, key + "15", key + (pc ? "8" : "5"));
}

}  // namespace hosnext
