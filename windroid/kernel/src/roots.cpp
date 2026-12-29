// The certificate authorities the phone trusts, as Windows' store of third-party roots:
// SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates\<SHA-1>, value Blob. Windows would
// fetch that store's content from Microsoft as it is needed; Android keeps its own up to date.
#include "roots.hpp"

#include <dirent.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>

namespace pn {

namespace {

std::string sha1_hex(const std::string& in) {
    u32 h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    std::string m = in;
    m += '\x80';
    while (m.size() % 64 != 56) m += '\0';
    u64 bits = static_cast<u64>(in.size()) * 8;
    for (int i = 7; i >= 0; --i) m += static_cast<char>(bits >> (8 * i));
    auto rol = [](u32 x, int n) { return x << n | x >> (32 - n); };
    for (size_t at = 0; at < m.size(); at += 64) {
        u32 w[80];
        for (size_t i = 0; i < 16; ++i) {
            u32 x;
            std::memcpy(&x, &m[at + 4 * i], 4);
            w[i] = __builtin_bswap32(x);
        }
        for (size_t i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (size_t i = 0; i < 80; ++i) {
            u32 f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
            u32 k = i < 20 ? 0x5A827999 : i < 40 ? 0x6ED9EBA1 : i < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
            u32 t = rol(a, 5) + f + e + k + w[i];
            e = d, d = c, c = rol(b, 30), b = a, a = t;
        }
        h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e;
    }
    char out[41];
    std::snprintf(out, sizeof out, "%08X%08X%08X%08X%08X", h[0], h[1], h[2], h[3], h[4]);
    return out;
}

// The first certificate of a PEM file.
std::string certificate_in(const std::string& pem) {
    static const char kBegin[] = "-----BEGIN CERTIFICATE-----";
    size_t at = pem.find(kBegin), end = pem.find("-----END", at);
    std::string der;
    if (at == std::string::npos || end == std::string::npos) return der;
    u32 have = 0, bits = 0;
    for (at += sizeof kBegin - 1; at < end; ++at) {
        char ch = pem[at];
        int v = ch >= 'A' && ch <= 'Z' ? ch - 'A' : ch >= 'a' && ch <= 'z' ? ch - 'a' + 26 : ch >= '0' && ch <= '9' ? ch - '0' + 52
              : ch == '+' ? 62 : ch == '/' ? 63 : -1;
        if (v < 0) continue;
        bits = bits << 6 | static_cast<u32>(v);
        if ((have += 6) >= 8) der += static_cast<char>(bits >> (have -= 8));
    }
    return der;
}

}  // namespace

std::vector<Root> host_roots() {
    std::vector<Root> roots;
    for (const char* dir : {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"}) {
        DIR* d = opendir(dir);
        if (!d) continue;
        while (dirent* e = readdir(d)) {
            if (e->d_name[0] == '.') continue;
            std::ifstream f(std::string(dir) + "/" + e->d_name);
            std::stringstream text;
            text << f.rdbuf();
            std::string der = certificate_in(text.str());
            if (der.empty()) continue;
            // A serialized store element: {property id, encoding, size, data}; 32 is the certificate
            u32 head[3] = {32, 1, static_cast<u32>(der.size())};
            Root r;
            r.name = sha1_hex(der);
            r.blob.assign(reinterpret_cast<u8*>(head), reinterpret_cast<u8*>(head) + sizeof head);
            r.blob.insert(r.blob.end(), der.begin(), der.end());
            roots.push_back(std::move(r));
        }
        closedir(d);
        if (!roots.empty()) break;
    }
    return roots;
}

}  // namespace pn
