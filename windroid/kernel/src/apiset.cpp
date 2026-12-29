#include "apiset.hpp"

#include <cstdlib>
#include <cstring>
#include <string>

#include "fs.hpp"
#include "log.hpp"

namespace pn {

namespace {
struct Header { u32 version, size, flags, count, entries, hashes, factor; };
struct Entry { u32 flags, name, name_len, hashed_len, values, value_count; };  // offsets from the start, lengths in bytes
struct Value { u32 flags, name, name_len, host, host_len; };
}  // namespace

void redirect_api_sets(std::vector<u8>& b) {
    const char* wish = std::getenv("POCKETNT_APISET");
    if (!wish || b.size() < sizeof(Header)) return;
    std::string all = wish;
    for (size_t at = 0; at < all.size();) {
        size_t end = all.find(';', at);
        if (end == std::string::npos) end = all.size();
        std::string one = all.substr(at, end - at);
        at = end + 1;
        size_t eq = one.find('=');
        if (eq == std::string::npos) continue;
        const std::u16string set = widen(one.substr(0, eq)), host = widen(one.substr(eq + 1));
        const Header h = *reinterpret_cast<const Header*>(b.data());
        bool found = false;
        for (u32 i = 0; i < h.count && !found; ++i) {
            const Entry e = *reinterpret_cast<const Entry*>(b.data() + h.entries + i * sizeof(Entry));
            std::u16string name(reinterpret_cast<const char16_t*>(b.data() + e.name), e.name_len / 2);
            if (upcase(name) != upcase(set) || !e.value_count) continue;
            found = true;
            u32 text = static_cast<u32>(align_up(b.size(), 8));
            b.resize(text + host.size() * 2);
            std::memcpy(b.data() + text, host.data(), host.size() * 2);
            for (u32 k = 0; k < e.value_count; ++k) {
                auto* v = reinterpret_cast<Value*>(b.data() + e.values + k * sizeof(Value));
                v->host = text;
                v->host_len = static_cast<u32>(host.size() * 2);
            }
        }
        reinterpret_cast<Header*>(b.data())->size = static_cast<u32>(b.size());
        PN_INFO("[boot] API set %s: %s", one.c_str(), found ? "redirected" : "not known");
    }
}

}  // namespace pn
