// Rows of pixels with alpha on top of others: B8G8R8A8, colours multiplied by alpha.
#pragma once
#include <arm_neon.h>

#include "../nt.hpp"

namespace pn::win32k {

inline u32 over_one(u32 s, u32 d) {
    u32 k = 256 - (s >> 24) - (s >> 31);
    return s + (((d & 0xFF00FF) * k >> 8 & 0xFF00FF) | ((d >> 8 & 0xFF00FF) * k & 0xFF00FF00));
}

// d = (s | solid) over d, for n pixels. The same to the bit as over_one for each.
inline void over_row(u32* d, const u32* s, i32 n, u32 solid = 0) {
    i32 x = 0;
    if (solid == 0xFF000000) {
        for (; x < n; ++x) d[x] = s[x] | solid;
        return;
    }
    for (; x + 4 <= n; x += 4) {
        uint32x4_t p = vld1q_u32(s + x), a = vshrq_n_u32(p, 24);
        if (vminvq_u32(a) == 255) {
            vst1q_u32(d + x, p);
            continue;
        }
        if (vmaxvq_u32(p) == 0) continue;
        // 256 - a - a / 128, for each of the four channels
        uint32x4_t k = vsubq_u32(vsubq_u32(vdupq_n_u32(256), a), vshrq_n_u32(a, 7));
        k = vorrq_u32(k, vshlq_n_u32(k, 16));
        uint32x4_t q = vld1q_u32(d + x), low = vdupq_n_u32(0xFF00FF);
        uint16x8_t rb = vmulq_u16(vreinterpretq_u16_u32(vandq_u32(q, low)), vreinterpretq_u16_u32(k));
        uint16x8_t ag = vmulq_u16(vreinterpretq_u16_u32(vandq_u32(vshrq_n_u32(q, 8), low)), vreinterpretq_u16_u32(k));
        uint32x4_t r = vorrq_u32(vreinterpretq_u32_u16(vshrq_n_u16(rb, 8)), vandq_u32(vreinterpretq_u32_u16(ag), vdupq_n_u32(0xFF00FF00)));
        vst1q_u32(d + x, vaddq_u32(p, r));
    }
    for (; x < n; ++x) d[x] = over_one(s[x], d[x]);
}

}  // namespace pn::win32k
