// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's Firmware.kt.
#include "library.h"

#include <cstring>
#include <initializer_list>
#include <vector>

#include "util.h"

namespace hosnext {

namespace {

constexpr uint32_t kSvc = 0xd4000001;

template <class T>
T get(const std::string& d, uint64_t at) {
    if (at > d.size() || d.size() - at < sizeof(T)) die("the C library is damaged");
    T v;
    memcpy(&v, d.data() + at, sizeof v);
    return v;
}

void set(std::string& d, uint64_t at, uint32_t v) {
    get<uint32_t>(d, at);
    memcpy(d.data() + at, &v, sizeof v);
}

struct Segment {
    uint32_t type, flags;
    uint64_t offset, address, filesz, memsz;
};

std::vector<Segment> segments(const std::string& d) {
    if (get<uint32_t>(d, 0) != 0x464c457f) die("the C library is not one");
    const uint64_t off = get<uint64_t>(d, 32);
    std::vector<Segment> out;
    for (int i = 0; i < get<uint16_t>(d, 56); i++) {
        const uint64_t p = off + 56 * i;
        out.push_back({get<uint32_t>(d, p), get<uint32_t>(d, p + 4), get<uint64_t>(d, p + 8),
                       get<uint64_t>(d, p + 16), get<uint64_t>(d, p + 32), get<uint64_t>(d, p + 40)});
    }
    return out;
}

// The page behind the last loaded byte, where the stubs will lie.
uint64_t endOf(const std::vector<Segment>& ph) {
    uint64_t end = 0;
    for (const Segment& p : ph)
        if (p.type == 1 && p.address + p.memsz > end) end = p.address + p.memsz;
    return (end + 4095) & ~uint64_t{4095};
}

uint32_t jump(uint32_t op, int64_t distance) {
    return op | (static_cast<uint32_t>(distance >> 2) & 0x3ffffff);
}

}  // namespace

std::string pristine(std::string d) {
    const auto ph = segments(d);
    const uint64_t end = endOf(ph);
    for (const Segment& p : ph) {
        if (p.type != 1 || !(p.flags & 1)) continue;
        for (uint64_t i = 0; i < p.filesz / 4; i++) {
            const uint32_t x = get<uint32_t>(d, p.offset + 4 * i);
            if ((x & 0xfc000000) != 0x14000000) continue;
            const int64_t words = static_cast<int32_t>(x << 6) >> 6;
            // only our jumps lead behind its end
            if (static_cast<int64_t>(p.address + 4 * i) + words * 4 >= static_cast<int64_t>(end))
                set(d, p.offset + 4 * i, kSvc);
        }
    }
    return d;
}

std::string library(std::string& d, uint64_t entry, const std::set<int>& ours) {
    const auto ph = segments(d);
    const uint64_t end = endOf(ph);
    std::string s;
    auto words = [&s](std::initializer_list<uint32_t> list) {
        for (uint32_t w : list) s.append(reinterpret_cast<const char*>(&w), 4);
    };
    s.append(reinterpret_cast<const char*>(&entry), 8);
    words({0xa9bf47f0, 0x58000010u | ((-3 & 0x7ffff) << 5), 0xd61f0200, 0xd503201f});
    for (const Segment& p : ph) {
        if (p.type != 1 || !(p.flags & 1)) continue;
        const uint64_t o = p.offset;
        for (uint64_t i = 0; i < p.filesz / 4; i++) {
            if (get<uint32_t>(d, o + 4 * i) != kSvc) continue;
            // the number of the call, if it is set shortly before
            int nr = -1;
            for (uint64_t k = 1; k <= 23 && k <= i; k++) {
                const uint32_t y = get<uint32_t>(d, o + 4 * (i - k));
                const uint32_t m = y & 0xffe0001f;
                if (m == 0xd2800008 || m == 0x52800008) {
                    nr = (y >> 5) & 0xffff;
                    break;
                }
                const uint32_t top = (y >> 24) & 0x7f;
                if ((y & 31) == 8 && (top == 0x2a || top == 0x11 || top == 0x0b)) break;
            }
            const int64_t a = s.size();
            const int64_t site = p.address + 4 * i, stub = end + a;
            if (nr == 220 && i >= 5 && get<uint32_t>(d, o + 4 * (i - 5)) == 0xd3407c40) {  // clone
                words({0x52800000 | 16, 0x72a00000u | (0x7e02 << 5) | 16, 0x8a300000, kSvc,
                       jump(0x14000000, site + 4 - (stub + 16)), 0xd503201f});
                set(d, o + 4 * i, jump(0x14000000, stub - site));
                continue;
            }
            if (nr >= 0 && !ours.count(nr)) continue;
            words({0xa9bf7bfd, jump(0x94000000, 8 - (a + 4)), 0xa8c17bfd,
                   jump(0x14000000, site + 4 - (stub + 12))});
            set(d, o + 4 * i, jump(0x14000000, stub - site));
        }
    }
    return s;
}

}  // namespace hosnext
