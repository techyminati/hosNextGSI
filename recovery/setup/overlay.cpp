// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's Firmware.kt.
#include "overlay.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <vector>

#include <zlib.h>

#include "json.h"
#include "library.h"
#include "util.h"

namespace hosnext {

namespace {

struct Entry {
    std::string name, link, body;
    char kind;
    bool run;
};

}  // namespace

class Archive {
public:
    std::vector<Entry> entries;
};

const Archive& archive(const std::string& path) {
    static Archive a;
    a.entries.clear();
    gzFile z = gzopen(path.c_str(), "rb");
    if (!z) die("cannot read " + path);
    auto full = [&](std::string& to, size_t n) {
        to.resize(n);
        if (n && gzread(z, to.data(), static_cast<unsigned>(n)) != static_cast<int>(n))
            die("the archive is cut off");
    };
    for (;;) {
        std::string h(512, 0);
        const int got = gzread(z, h.data(), 512);
        if (got == 0 || (got == 512 && !h[0])) break;
        if (got != 512) die("the archive is cut off");
        auto field = [&](size_t at, size_t n) { return std::string(h.c_str() + at, strnlen(h.c_str() + at, n)); };
        const uint64_t size = strtoull(field(124, 12).c_str(), nullptr, 8);
        if (size > (1u << 29)) die("the archive is damaged");
        Entry e;
        const std::string prefix = field(345, 155);
        e.name = (prefix.empty() ? "" : prefix + "/") + field(0, 100);
        if (e.name.rfind("./", 0) == 0) e.name.erase(0, 2);
        e.kind = h[156] ? h[156] : '0';
        e.run = strtoul(field(100, 8).c_str(), nullptr, 8) & 0100;
        e.link = field(157, 100);
        full(e.body, size);
        std::string pad;
        full(pad, (512 - size % 512) % 512);
        a.entries.push_back(std::move(e));
    }
    gzclose(z);
    if (a.entries.empty()) die("the archive is empty: " + path);
    return a;
}

namespace {

// What an entry's name is below `top`, without a final slash; "" if it is not there.
std::string under(const std::string& name, const std::string& top) {
    if (name.rfind(top + "/", 0) != 0) return "";
    std::string p = name.substr(top.size() + 1);
    while (!p.empty() && p.back() == '/') p.pop_back();
    return p;
}

void layEntry(const Entry& e, const std::string& f) {
    if (e.kind == '5') makeDirs(f);
    else if (e.kind == '2') makeLink(f, e.link);
    else if (e.kind == '0') putFile(f, e.body, e.run);
}

// Takes out the kinds of sound stream that msh's sound driver does not make.
std::string sound(const std::string& s) {
    const size_t from = s.find("<adapter name=\"primary\"");
    if (from == std::string::npos) return s;
    size_t to = s.find("</adapter>", from);
    if (to == std::string::npos) return s;
    to += strlen("</adapter>");
    std::string p = s.substr(from, to - from);
    const std::string open = "<pipe name=\"", close = "</pipe>";
    std::vector<std::string> gone;
    for (size_t at = p.find(open); at != std::string::npos; at = p.find(open, at)) {
        size_t q = at + open.size();
        while (q < p.size() && (std::isalnum(static_cast<unsigned char>(p[q])) || p[q] == '_')) q++;
        const size_t end = q < p.size() && p[q] == '"' ? p.find(close, q) : std::string::npos;
        if (q == at + open.size() || end == std::string::npos) {
            at = q;
            continue;
        }
        const std::string pipe = p.substr(at, end - at);
        if (pipe.find("FLAG_FAST") != std::string::npos ||
            pipe.find("FLAG_LOWPOWER") != std::string::npos ||
            pipe.find("FLAG_VOIP") != std::string::npos)
            gone.push_back(p.substr(at + open.size(), q - at - open.size()));
        at = end + close.size();
    }
    for (const std::string& name : gone) {
        const std::string mark = open + name + "\"";
        for (size_t at = p.find(mark); at != std::string::npos; at = p.find(mark, at)) {
            const size_t end = p.find(close, at + mark.size());
            if (end == std::string::npos) break;
            while (at > 0 && std::isspace(static_cast<unsigned char>(p[at - 1]))) at--;
            p.erase(at, end + close.size() - at);
        }
    }
    const std::string list = "supportPipes=\"";
    for (size_t at = p.find(list); at != std::string::npos; at = p.find(list, at)) {
        at += list.size();
        const size_t end = p.find('"', at);
        if (end == std::string::npos) break;
        const std::string value = p.substr(at, end - at);
        std::string kept;
        bool any = false;
        for (size_t a = 0; a <= value.size();) {
            size_t b = value.find(',', a);
            if (b == std::string::npos) b = value.size();
            const std::string item = value.substr(a, b - a);
            std::string bare = item;
            bare.erase(0, bare.find_first_not_of(" \t\r\n"));
            bare.erase(bare.find_last_not_of(" \t\r\n") + 1);
            if (std::find(gone.begin(), gone.end(), bare) == gone.end()) {
                kept += (any ? "," : "") + item;
                any = true;
            }
            a = b + 1;
        }
        p.replace(at, value.size(), kept);
        at += kept.size() + 1;
    }
    return s.substr(0, from) + p + s.substr(to);
}

bool isHost(Json& service) {
    Json* path = service.find("path");
    if (!path || path->items.empty()) return false;
    const std::string& p = path->items[0].text;
    return p.size() >= 12 && p.compare(p.size() - 12, 12, "/hdf_devhost") == 0;
}

// One of the system's lists names the PIN's host again, with its program but without number and
// name. In the firmware the full entry is read after it; ours is read before, so the host was
// started without arguments and ended at once: no password could be set. Such entries go.
std::string bare(const std::string& s) {
    Json d;
    if (!Json::parse(s, d)) return s;
    Json* all = d.find("services");
    if (!all || all->type != Json::kArray) return s;
    const size_t before = all->items.size();
    std::erase_if(all->items, [](Json& x) {
        Json* path = x.find("path");
        return path && path->items.size() == 1 && isHost(x);
    });
    return all->items.size() == before ? s : d.write();
}

// The driver hosts have other numbers in every firmware.
std::string hosts(const std::string& theirs, const std::string& ours) {
    Json t, d;
    if (!Json::parse(theirs, t) || !Json::parse(ours, d) || !t.find("services") || !d.find("services"))
        die("the list of the driver hosts is damaged");
    std::map<std::string, Json> firmware;
    for (Json& s : t.find("services")->items)
        if (Json* n = s.find("name")) firmware[n->text] = s;
    std::vector<Json> out;
    for (Json& s : d.find("services")->items) {
        Json* n = s.find("name");
        const auto f = n ? firmware.find(n->text) : firmware.end();
        if (n && n->text == "vibrator_host" && f == firmware.end()) continue;
        if (f != firmware.end() && isHost(s) && f->second.find("path"))
            *s.find("path") = *f->second.find("path");
        out.push_back(s);
    }
    if (firmware.count("usb_host")) out.push_back(firmware["usb_host"]);
    d.find("services")->items = out;
    return d.write();
}

template <class T>
T get(const std::string& d, uint64_t at) {
    T v{};
    if (at <= d.size() && d.size() - at >= sizeof v) memcpy(&v, d.data() + at, sizeof v);
    return v;
}

// The computer's keyboard app is told that it runs on a tablet, so that it shows a keyboard on the
// screen. false: the app has another form than the one known here, and stays as it is.
bool keyboard(const std::string& hap) {
    std::string f = readFile(hap);
    if (f.size() < 22) return false;
    const size_t tl = std::min<size_t>(f.size(), 66000);
    size_t e = f.size() - 22;
    while (get<uint32_t>(f, e) != 0x06054b50) {
        if (e == f.size() - tl) return false;
        e--;
    }
    const uint64_t size = get<uint32_t>(f, e + 12), start = get<uint32_t>(f, e + 16);
    if (size > (1 << 24) || start > f.size() || size > f.size() - start) return false;
    uint64_t p = start;
    for (;; p += 46 + get<uint16_t>(f, p + 28) + get<uint16_t>(f, p + 30) + get<uint16_t>(f, p + 32)) {
        if (p + 46 > start + size || get<uint32_t>(f, p) != 0x02014b50) return false;
        const uint16_t nl = get<uint16_t>(f, p + 28);
        if (nl == 15 && f.compare(p + 46, nl, "ets/modules.abc") == 0) break;
    }
    if (get<uint16_t>(f, p + 10) != 0) return false;  // stored as it is
    const uint64_t at = get<uint32_t>(f, p + 42), len = get<uint32_t>(f, p + 24);
    const uint64_t body = at + 30 + get<uint16_t>(f, at + 26) + get<uint16_t>(f, at + 28);
    if (len < 16 || body > f.size() || len > f.size() - body) return false;
    std::string b = f.substr(body, len);
    if (b.rfind("PANDA", 0) != 0) return false;
    auto u = [&b](size_t i) { return static_cast<unsigned char>(b[i]); };
    // 3e ?? 7c 04 3e (name) 7c 09 3e ?? 7c 03
    std::vector<size_t> found;
    for (size_t i = 0; i + 14 <= b.size();) {
        if (u(i) == 0x3e && u(i + 3) == 0x7c && u(i + 4) == 4 && u(i + 5) == 0x3e && u(i + 8) == 0x7c &&
            u(i + 9) == 9 && u(i + 10) == 0x3e && u(i + 13) == 0x7c && i + 14 < b.size() && u(i + 14) == 3) {
            found.push_back(i);
            i += 15;
        } else {
            i++;
        }
    }
    if (found.size() != 1) return false;
    const size_t m = found[0];
    // 60 r 42 ? ?? (2d ? r) 8b 00 12
    std::vector<size_t> calls;
    for (size_t i = m; i + 11 <= std::min<size_t>(len, m + 1000);) {
        if (u(i) == 0x60 && u(i + 2) == 0x42 && u(i + 6) == 0x2d && b[i + 8] == b[i + 1] &&
            u(i + 9) == 0x8b && u(i + 10) == 0 && i + 11 < std::min<size_t>(len, m + 1000) && u(i + 11) == 0x12) {
            calls.push_back(i + 6);
            i += 12;
        } else {
            i++;
        }
    }
    if (calls.size() != 1) return false;
    const size_t o = calls[0];
    b[o] = 0x3e;
    b[o + 1] = b[m + 6];
    b[o + 2] = b[m + 7];
    const auto* bytes = reinterpret_cast<const Bytef*>(b.data());
    const uint32_t adler = adler32(adler32(0, nullptr, 0), bytes + 12, len - 12);
    memcpy(b.data() + 8, &adler, 4);
    const uint32_t crc = crc32(crc32(0, nullptr, 0), bytes, len);
    f.replace(body, len, b);
    memcpy(f.data() + at + 14, &crc, 4);
    memcpy(f.data() + p + 16, &crc, 4);
    putFile(hap, f, false);
    return true;
}

std::vector<std::string> lines(const std::string& s) {
    std::vector<std::string> out;
    for (size_t at = 0; at < s.size();) {
        size_t end = s.find('\n', at);
        if (end == std::string::npos) end = s.size();
        if (end > at) out.push_back(s.substr(at, end - at));
        at = end + 1;
    }
    return out;
}

std::set<int> calls(const std::string& header) {
    std::set<int> out;
    for (size_t at = header.find("X("); at != std::string::npos; at = header.find("X(", at + 2))
        if (std::isdigit(static_cast<unsigned char>(header[at + 2])))
            out.insert(atoi(header.c_str() + at + 2));
    return out;
}

}  // namespace

void lay(const Archive& a, const std::string& top, const std::string& root) {
    for (const Entry& e : a.entries) {
        const std::string p = under(e.name, top);
        if (p.empty()) continue;
        const std::string f = below(root, p);
        if (!f.empty()) layEntry(e, f);
    }
}

// `laid` lists our files. What they cover, and what is changed, is put aside in `original` before,
// so that a file a later version no longer brings gives its place back, and changes are always made
// to the firmware's own text. Folders that are links to another container's are left to that one.
void overlay(const std::string& dir, const std::string& kind, const Archive& mine, bool first) {
    const std::string root = dir + "/root", list = dir + "/laid", aside = dir + "/original";
    makeDirs(root);
    std::set<std::string> was;
    if (isFile(list))
        for (const std::string& l : lines(readFile(list))) was.insert(l);
    const bool sure = first || isFile(list);  // else it is not known which files are the firmware's

    auto way = [&](const std::string& p) -> std::string {
        std::string at = root;
        for (size_t a = 0, b; (b = p.find('/', a)) != std::string::npos; a = b + 1) {
            at += "/" + p.substr(a, b - a);
            if (isLink(at)) return "";
        }
        return below(root, p);
    };
    auto executable = [](const std::string& f) { return access(f.c_str(), X_OK) == 0; };
    auto away = [&](const std::string& p, bool copy) {
        const std::string o = aside + "/" + p, f = way(p);
        if (f.empty() || there(o) || !there(f)) return;
        makeDirs(parentOf(o));
        if (copy) putFile(o, readFile(f), executable(f));
        else moveFile(f, o);
    };
    auto save = [&](const std::set<std::string>& names) {
        std::string text;
        for (const std::string& n : names) text += n + "\n";
        putFile(list, text, false);
    };

    std::set<std::string> now;
    std::map<std::string, std::string> numbers;
    for (const Entry& e : mine.entries) {
        const size_t slash = e.name.find('/');
        if (slash == std::string::npos || slash + 1 == e.name.size() || e.kind == '5') continue;
        const std::string top = e.name.substr(0, slash), p = e.name.substr(slash + 1);
        if (top == "root" || top == kind) now.insert(p);
        if (top == "numbers") numbers[p] = e.body;
    }
    const std::string hostList = "vendor/etc/init.msh.cfg";
    std::string before;
    if (!sure) {
        const std::string f = way(hostList);
        if (!f.empty() && isFile(f)) before = readFile(f);
    }
    if (sure)
        for (const std::string& p : now)
            if (!was.count(p)) away(p, false);
    std::set<std::string> both = was;
    both.insert(now.begin(), now.end());
    save(both);
    for (const std::string& top : {std::string("root"), kind}) {
        for (const Entry& e : mine.entries) {
            const std::string p = under(e.name, top);
            if (p.empty()) continue;
            const std::string f = way(p);
            if (!f.empty()) layEntry(e, f);
        }
    }
    // Only the window managers' motion plugin. Other clients still get the firmware's motion agent.
    const std::string sdk = "system/lib64/platformsdk", rotation = sdk + "/libmsh_rotation.z.so";
    if (kind == "phone" && now.count(rotation)) {
        const std::string from = "/" + sdk + "/libmotion_agent.z.so" + '\0';
        const std::string to = "/" + rotation + '\0';
        if (from.size() != to.size()) die("the rotation plugin has another name");
        for (const std::string& p : {sdk + "/libscreen_session_manager.z.so",
                                     sdk + "/libscene_session_manager.z.so",
                                     std::string("system/lib64/libdms.z.so")}) {
            const std::string f = way(p);
            if (f.empty() || !isFile(f)) continue;
            const std::string o = aside + "/" + p;
            std::string b = readFile(isFile(o) ? o : f);
            const size_t at = b.find(from);
            if (at == std::string::npos) continue;
            away(p, true);
            now.insert(p);
            both.insert(p);
            save(both);
            b.replace(at, to.size(), to);
            putFile(f, b, executable(f));
        }
    }
    for (const std::string& p : was) {
        if (now.count(p)) continue;
        const std::string o = aside + "/" + p, f = way(p);
        if (f.empty()) continue;
        if (there(o)) moveFile(o, f);
        else if (there(root + "/" + p)) unlink(f.c_str());
    }

    // Changes a file of the firmware, from its own text.
    auto amend = [&](const std::string& p, std::string (*change)(const std::string&)) {
        const std::string f = way(p);
        if (f.empty() || !isFile(f)) return;
        if (sure) away(p, true);
        const std::string o = aside + "/" + p;
        putFile(f, change(readFile(isFile(o) ? o : f)), executable(f));
    };
    const std::string musl = "system/lib/ld-musl-aarch64.so.1", original = aside + "/" + musl;
    if (!isFile(original)) {
        makeDirs(parentOf(original));
        putFile(original, pristine(readFile(root + "/" + musl)), true);
    }
    std::string lib = readFile(original);
    const std::string stubs = library(lib, strtoull(numbers["entry"].c_str(), nullptr, 16),
                                      calls(numbers["calls"]));
    putFile(root + "/" + musl + ".stubs", stubs, false);
    putFile(root + "/" + musl, lib, true);
    amend("vendor/etc/audio/audio_policy_config.xml", sound);
    amend("system/etc/init/resource_schedule_service.cfg", bare);
    // the numbers of the driver hosts: in the firmware's file, which one of ours covers; a
    // container without its original has them in the list made then
    if (kind == "pc") {
        const std::string o = aside + "/chip_prod/etc/init/hdf_devhost.cfg", f = way(hostList);
        const std::string theirs = isFile(o) ? readFile(o) : before;
        if (!theirs.empty() && !f.empty() && isFile(f)) putFile(f, hosts(theirs, readFile(f)), false);
    }
    save(now);
}

void adjust(const std::string& dir, const std::string& kind, const Archive& mine) {
    const std::string root = dir + "/root";
    const char* const links[][2] = {{"bin", "system/bin"},    {"lib", "system/lib"},
                                    {"etc", "system/etc"},    {"usr", "system/usr"},
                                    {"init", "system/bin/init"}, {"chipset", "vendor"}};
    for (const auto& l : links) makeLink(root + "/" + l[0], l[1]);
    // the drivers' services of the real machine stay aside; init reads msh's own list
    for (const std::string d : {"vendor/etc/init", "chip_prod/etc/init"}) {
        if (kind == "pc" && d != "vendor/etc/init") continue;
        const std::string f = root + "/" + d, to = f + ".hw";
        if (isDir(f) && !isDir(to)) moveFile(f, to);
        if (d == "vendor/etc/init") makeDirs(f);
    }
    overlay(dir, kind, mine, true);
    const std::string hap = root + "/system/app/CeliaKeyboard/CeliaKeyboard.hap";
    if (kind == "pc" && isFile(hap) && !keyboard(hap))
        fprintf(stderr, "the keyboard app has another form and stays as it is\n");
    for (const char* d : {"data", "dev", "log", "mnt", "storage", "config", "tmp", "updater",
                          "eng_system", "eng_chipset", "module_update"})
        makeDirs(root + "/" + d);
}

}  // namespace hosnext
