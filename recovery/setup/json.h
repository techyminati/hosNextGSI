// SPDX-License-Identifier: AGPL-3.0-only
// Just enough JSON for HarmonyOS' configuration files: objects keep their order, numbers stay as
// they were written. From Droidmony's Json.kt.
#pragma once

#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

namespace hosnext {

struct Json {
    enum Type { kWord, kString, kArray, kObject };
    Type type = kWord;
    std::string text = "null";  // of a word (number, true, false, null) or a string
    std::vector<std::pair<std::string, Json>> members;
    std::vector<Json> items;

    Json* find(const std::string& key) {
        for (auto& m : members)
            if (m.first == key) return &m.second;
        return nullptr;
    }

    static bool parse(const std::string& t, Json& out) {
        size_t i = 0;
        if (!value(t, i, out, 0)) return false;
        space(t, i);
        return i == t.size();
    }

    std::string write() const {
        std::string o;
        put(o, 0);
        return o;
    }

private:
    static void space(const std::string& t, size_t& i) {
        for (;;) {
            if (i < t.size() && std::string(" \t\r\n").find(t[i]) != std::string::npos) i++;
            else if (t.compare(i, 3, "\xef\xbb\xbf") == 0) i += 3;
            else return;
        }
    }

    static bool eat(const std::string& t, size_t& i, char c) {
        space(t, i);
        if (i >= t.size() || t[i] != c) return false;
        i++;
        return true;
    }

    static void utf8(std::string& o, unsigned c) {
        if (c < 0x80) {
            o += static_cast<char>(c);
            return;
        }
        const int more = c < 0x800 ? 1 : c < 0x10000 ? 2 : 3;
        o += static_cast<char>((0xff80 >> more) | (c >> (6 * more)));
        for (int k = more - 1; k >= 0; k--) o += static_cast<char>(0x80 | ((c >> (6 * k)) & 0x3f));
    }

    static bool string(const std::string& t, size_t& i, std::string& o) {
        if (!eat(t, i, '"')) return false;
        while (i < t.size()) {
            char c = t[i++];
            if (c == '"') return true;
            if (c != '\\') {
                o += c;
                continue;
            }
            if (i >= t.size()) return false;
            c = t[i++];
            if (c == 'n') o += '\n';
            else if (c == 't') o += '\t';
            else if (c == 'r') o += '\r';
            else if (c == 'b') o += '\b';
            else if (c == 'f') o += '\f';
            else if (c == '"' || c == '\\' || c == '/') o += c;
            else if (c == 'u' && i + 4 <= t.size()) {
                unsigned u = std::strtoul(t.substr(i, 4).c_str(), nullptr, 16);
                i += 4;
                if (u >= 0xd800 && u < 0xdc00 && t.compare(i, 2, "\\u") == 0 && i + 6 <= t.size()) {
                    u = 0x10000 + ((u - 0xd800) << 10) +
                        (std::strtoul(t.substr(i + 2, 4).c_str(), nullptr, 16) - 0xdc00);
                    i += 6;
                }
                utf8(o, u);
            } else {
                return false;
            }
        }
        return false;
    }

    static bool value(const std::string& t, size_t& i, Json& v, int deep) {
        space(t, i);
        if (deep > 60 || i >= t.size()) return false;
        v.text.clear();
        if (t[i] == '{') {
            i++;
            v.type = kObject;
            if (eat(t, i, '}')) return true;
            do {
                std::string key;
                Json member;
                if (!string(t, i, key) || !eat(t, i, ':') || !value(t, i, member, deep + 1))
                    return false;
                if (Json* old = v.find(key)) *old = std::move(member);
                else v.members.emplace_back(std::move(key), std::move(member));
            } while (eat(t, i, ','));
            return eat(t, i, '}');
        }
        if (t[i] == '[') {
            i++;
            v.type = kArray;
            if (eat(t, i, ']')) return true;
            do {
                v.items.emplace_back();
                if (!value(t, i, v.items.back(), deep + 1)) return false;
            } while (eat(t, i, ','));
            return eat(t, i, ']');
        }
        if (t[i] == '"') {
            v.type = kString;
            return string(t, i, v.text);
        }
        const size_t from = i;
        while (i < t.size() && (std::isalnum(static_cast<unsigned char>(t[i])) ||
                                t[i] == '+' || t[i] == '-' || t[i] == '.'))
            i++;
        v.type = kWord;
        v.text = t.substr(from, i - from);
        return v.text == "true" || v.text == "false" || v.text == "null" ||
               (!v.text.empty() && (v.text[0] == '-' || std::isdigit(static_cast<unsigned char>(v.text[0]))));
    }

    static void quote(std::string& o, const std::string& s) {
        o += '"';
        for (char c : s) {
            if (c == '"' || c == '\\') o += '\\', o += c;
            else if (c == '\n') o += "\\n";
            else if (static_cast<unsigned char>(c) < ' ') {
                o += "\\u00";
                o += "0123456789abcdef"[c >> 4];
                o += "0123456789abcdef"[c & 15];
            } else {
                o += c;
            }
        }
        o += '"';
    }

    void put(std::string& o, int depth) const {
        auto line = [&o](int n) { o += '\n', o.append(n, ' '); };
        if (type == kWord) {
            o += text;
        } else if (type == kString) {
            quote(o, text);
        } else if (type == kObject) {
            if (members.empty()) {
                o += "{}";
                return;
            }
            o += '{';
            for (size_t k = 0; k < members.size(); k++) {
                if (k) o += ',';
                line(depth + 1);
                quote(o, members[k].first);
                o += ": ";
                members[k].second.put(o, depth + 1);
            }
            line(depth);
            o += '}';
        } else {
            if (items.empty()) {
                o += "[]";
                return;
            }
            o += '[';
            for (size_t k = 0; k < items.size(); k++) {
                if (k) o += ',';
                line(depth + 1);
                items[k].put(o, depth + 1);
            }
            line(depth);
            o += ']';
        }
    }
};

}  // namespace hosnext
