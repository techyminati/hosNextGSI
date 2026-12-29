// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's Firmware.kt.
#include "package.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

#include <openssl/sha.h>
#include <zlib.h>

#include "util.h"

namespace hosnext {

namespace {

// Little endian, as both this computer and the files are. Out of bounds: the file is damaged.
template <class T>
T le(const std::string& b, uint64_t at) {
    if (at > b.size() || b.size() - at < sizeof(T)) die("a damaged zip");
    T v;
    memcpy(&v, b.data() + at, sizeof v);
    return v;
}
uint16_t u16(const std::string& b, uint64_t at) { return le<uint16_t>(b, at); }
uint32_t u32(const std::string& b, uint64_t at) { return le<uint32_t>(b, at); }
uint64_t u64(const std::string& b, uint64_t at) { return le<uint64_t>(b, at); }

std::string inflateAll(const std::string& in, int window, size_t limit) {
    z_stream z{};
    if (inflateInit2(&z, window) != Z_OK) die("zlib");
    z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
    z.avail_in = static_cast<uInt>(in.size());
    std::string out;
    std::vector<char> buf(1 << 16);
    int r = Z_OK;
    while (r == Z_OK && out.size() < limit) {
        z.next_out = reinterpret_cast<Bytef*>(buf.data());
        z.avail_out = static_cast<uInt>(buf.size());
        r = inflate(&z, Z_NO_FLUSH);
        out.append(buf.data(), buf.size() - z.avail_out);
    }
    inflateEnd(&z);
    if (r != Z_STREAM_END) die("the package is damaged");
    return out;
}

// The value of "key=value" in the package's description of itself.
std::string setting(const std::string& info, const std::string& key) {
    for (size_t at = 0; at < info.size();) {
        size_t end = info.find('\n', at);
        if (end == std::string::npos) end = info.size();
        std::string line = info.substr(at, end - at);
        at = end + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t eq = line.find('=');
        if (eq != std::string::npos && line.substr(0, eq) == key) return line.substr(eq + 1);
    }
    return "";
}

}  // namespace

Pack look(Source& s) {
    const size_t n = std::min<uint64_t>(s.size, 70000);
    const std::string t = s.bytes(s.size - n, n);
    int64_t e = static_cast<int64_t>(n) - 22;
    while (e >= 0 && !(u32(t, e) == 0x06054b50 && e + 22 + u16(t, e + 20) == static_cast<int64_t>(n)))
        e--;
    if (e < 0) die("not an update package (no zip)");
    uint64_t count = u16(t, e + 10), size = u32(t, e + 12), at = u32(t, e + 16);
    if (count == 0xffff || size == 0xffffffff || at == 0xffffffff) {
        if (e < 20 || u32(t, e - 20) != 0x07064b50) die("not an update package");
        const std::string z = s.bytes(u64(t, e - 12), 56);
        if (u32(z, 0) != 0x06064b50) die("not an update package");
        count = u64(z, 32);
        size = u64(z, 40);
        at = u64(z, 48);
    }
    if (size > (1 << 20) || count > 1000 || size > s.size || at > s.size - size)
        die("not an update package");
    const std::string d = s.bytes(at, size);
    uint64_t p = 0;
    std::string info;
    Pack out;
    for (uint64_t i = 0; i < count; i++) {
        if (u32(d, p) != 0x02014b50) die("a damaged zip");
        const int how = u16(d, p + 10);
        uint64_t packed = u32(d, p + 20), plain = u32(d, p + 24), where = u32(d, p + 42);
        const size_t nl = u16(d, p + 28), xl = u16(d, p + 30), cl = u16(d, p + 32);
        if (p + 46 + nl + xl > d.size()) die("a damaged zip");
        const std::string name = d.substr(p + 46, nl);
        for (uint64_t x = p + 46 + nl, end = x + xl; x + 4 <= end;) {
            const int id = u16(d, x), l = u16(d, x + 2);
            if (id == 1) {
                uint64_t q = x + 4;
                if (plain == 0xffffffff) plain = u64(d, q), q += 8;
                if (packed == 0xffffffff) packed = u64(d, q), q += 8;
                if (where == 0xffffffff) where = u64(d, q);
            }
            x += 4 + l;
        }
        p += 46 + nl + xl + cl;
        if (name != "update.bin" && name != "package_info" && name != "packageinfo.mbn") continue;
        const std::string h = s.bytes(where, 30);
        if (u32(h, 0) != 0x04034b50) die("a damaged zip");
        const uint64_t body = where + 30 + u16(h, 26) + u16(h, 28);
        if (body > s.size || packed > s.size - body) die("the package is cut off");
        if (name == "update.bin") {
            if (how != 8) die("update.bin is packed in a way not known here");
            out.at = body;
            out.packed = packed;
            out.size = plain;
        } else if (info.empty() && packed < 65536) {
            const std::string raw = s.bytes(body, packed);
            info = how == 0 ? raw : inflateAll(raw, -15, 65536);
        }
    }
    if (!out.packed) die("no update.bin: not a full update package");
    out.models = setting(info, "deviceModel");
    out.code = setting(info, "versionCode");
    return out;
}

std::vector<Part> parts(const std::string& head, uint64_t whole) {
    for (uint64_t p = 0; p + 4 <= head.size();) {
        const uint64_t t = u16(head, p), l = u16(head, p + 2);
        if (t == 5) {
            if (l % 87 != 0 || p + 4 + l > head.size()) break;
            std::vector<Part> r;
            uint64_t sum = 0;
            for (uint64_t k = 0; k < l / 87; k++) {
                const uint64_t o = p + 4 + k * 87;
                std::string name = head.substr(o, 32);
                name = name.substr(0, name.find('\0'));
                name.erase(0, name.find_first_not_of('/'));
                const uint64_t size = u64(head, o + 47);
                if (size > whole || sum > whole - size) die("update.bin has a form not known here");
                sum += size;
                r.push_back({name, 0, size,
                             hex(reinterpret_cast<const unsigned char*>(head.data() + o + 55), 32)});
            }
            uint64_t at = whole - sum;
            if (at < p + 4 + l || at > head.size() + 65536) break;
            for (Part& part : r) part.at = at, at += part.size;
            return r;
        }
        p += 4 + l;
    }
    die("update.bin has a form not known here");
}

// The image files that make a HarmonyOS, by the name in the package. Machines with two sets of the
// recovery's system name the first one ..._a.
static bool wanted(const std::string& n) {
    for (const char* w : {"system", "chip_prod", "sys_prod", "vendor", "cust", "updater_ramdisk",
                          "updater_ramdisk_a"})
        if (n == w) return true;
    return false;
}

void unpack(Source& s, const Pack& p, const std::string& dir,
            const std::function<void(uint64_t)>& progress,
            const std::function<void(const std::string&, const std::string&)>& take) {
    z_stream z{};
    if (inflateInit2(&z, -15) != Z_OK) die("zlib");
    std::vector<uint8_t> in(1 << 18), out(1 << 20);
    std::string head;
    std::vector<Part> plan;
    bool planned = false;
    size_t next = 0;
    uint64_t pos = 0, used = 0;
    SHA256_CTX sum;
    int f = -1;
    std::string file;

    // Puts what lies at `from` in update.bin into the files it belongs to. Places full of zeros
    // are left out and take no room.
    auto give = [&](const uint8_t* b, size_t n, uint64_t from) {
        const uint64_t end = from + n;
        while (next < plan.size() && plan[next].at < end) {
            const Part& w = plan[next];
            if (f < 0) {
                file = dir + "/" + w.name + ".image";
                unlink(file.c_str());
                f = open(file.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
                if (f < 0 || ftruncate(f, static_cast<off_t>(w.size)) != 0) die("cannot write " + file);
                SHA256_Init(&sum);
            }
            const size_t a = w.at > from ? w.at - from : 0;
            const size_t e = std::min<uint64_t>(n, w.at + w.size - from);
            SHA256_Update(&sum, b + a, e - a);
            for (size_t q = a; q < e;) {
                const uint64_t where = from + q - w.at;
                const size_t k = std::min<size_t>(65536 - (where & 65535), e - q);
                const bool zeros = !b[q] && (k == 1 || !memcmp(b + q, b + q + 1, k - 1));
                if (!zeros && pwrite(f, b + q, k, static_cast<off_t>(where)) != static_cast<ssize_t>(k))
                    die("cannot write " + file + ": is there room?");
                q += k;
            }
            if (w.at + w.size > end) return;
            if (close(f) != 0) die("cannot write " + file);
            f = -1;
            unsigned char got[32];
            SHA256_Final(got, &sum);
            if (hex(got, 32) != w.sha) die(w.name + ": damaged (its sum is wrong)");
            next++;
            take(w.name, file);
        }
    };

    auto stream = s.open(p.at);
    while (!planned || next < plan.size()) {
        if (g_stop) die("stopped");
        if (!z.avail_in) {
            const size_t k = stream->read(in.data(), std::min<uint64_t>(in.size(), p.packed - used));
            if (!k) die("the package is cut off");
            used += k;
            z.next_in = in.data();
            z.avail_in = static_cast<uInt>(k);
            progress(used);
        }
        z.next_out = out.data();
        z.avail_out = static_cast<uInt>(out.size());
        const int r = inflate(&z, Z_NO_FLUSH);
        if (r != Z_OK && r != Z_STREAM_END && r != Z_BUF_ERROR) die("the package is damaged");
        const size_t n = out.size() - z.avail_out;
        if (!n) {
            if (r == Z_STREAM_END) die("the package is cut off");
            continue;
        }
        if (!planned) {
            head.append(reinterpret_cast<char*>(out.data()), n);
            pos += n;
            if (head.size() < 65536) continue;
            const std::vector<Part> all = parts(head, p.size);
            for (const Part& part : all)
                if (wanted(part.name)) plan.push_back(part);
            for (const char* need : {"system", "vendor", "sys_prod", "chip_prod"}) {
                if (std::none_of(all.begin(), all.end(), [&](const Part& x) { return x.name == need; }))
                    die("not a full package of HarmonyOS");
            }
            planned = true;
            give(reinterpret_cast<const uint8_t*>(head.data()), head.size(), 0);
        } else {
            give(out.data(), n, pos);
            pos += n;
        }
    }
    inflateEnd(&z);
}

void ramdisk(const std::string& image, const std::string& root) {
    const std::string raw = readFile(image);
    const size_t g = raw.find(std::string("\x1f\x8b\x08", 3));
    if (g == std::string::npos) die("the recovery's archive is damaged");
    const std::string a = inflateAll(raw.substr(g), 31, size_t{1} << 30);
    size_t at = 0;
    auto take = [&](size_t n) {
        if (n > a.size() - at) die("the recovery's archive is damaged");
        const std::string s = a.substr(at, n);
        at += n;
        return s;
    };
    auto skip = [&] { at = std::min(a.size(), (at + 3) & ~size_t{3}); };
    for (;;) {
        const std::string h = take(110);
        if (h.rfind("07070", 0) != 0) die("the recovery's archive is damaged");
        auto x = [&](int k) { return strtoull(h.substr(6 + 8 * k, 8).c_str(), nullptr, 16); };
        const unsigned mode = x(1);
        const uint64_t size = x(6), nl = x(11);
        if (size > (1u << 28) || nl > 4096 || !nl) die("the recovery's archive is damaged");
        const std::string name = take(nl).substr(0, nl - 1);
        skip();
        if (name == "TRAILER!!!") return;
        const std::string body = take(size);
        skip();
        const std::string f = below(root, name);
        if (f.empty()) continue;
        if ((mode & S_IFMT) == S_IFDIR) {
            makeDirs(f);
        } else if ((mode & S_IFMT) == S_IFLNK) {
            // Links from the top are told from where they are.
            std::string to = body;
            if (!to.empty() && to[0] == '/') {
                std::string up;
                const std::string inside = f.substr(root.size() + 1);
                for (char c : inside)
                    if (c == '/') up += "../";
                to = up + to.substr(to.find_first_not_of('/') == std::string::npos ? to.size()
                                                                              : to.find_first_not_of('/'));
            }
            makeLink(f, to);
        } else if ((mode & S_IFMT) == S_IFREG) {
            putFile(f, body, mode & 0111);
        }
    }
}

}  // namespace hosnext
