// System metrics, colours and parameters. user32 reads metrics and colours from SERVERINFO
// (GetSystemMetrics, GetSysColor, GetSysColorBrush) and asks for the rest.
#include <cstring>

#include "../boot.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "win32k.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

// Defaults of Windows 10/11 at 96 DPI (COLORREF).
constexpr u32 kColors[31] = {
    0xC8C8C8, 0x000000, 0xD1B499, 0xDBCDBF, 0xF0F0F0, 0xFFFFFF, 0x646464, 0x000000,
    0x000000, 0x000000, 0xB4B4B4, 0xFCF7F4, 0xABABAB, 0xD77800, 0xFFFFFF, 0xF0F0F0,
    0xA0A0A0, 0x6D6D6D, 0x000000, 0x000000, 0xFFFFFF, 0x696969, 0xE3E3E3, 0x000000,
    0xE1FFFF, 0xB5B5B5, 0xCC6600, 0xEAD1B9, 0xF2E4D7, 0xFF9933, 0xF0F0F0,
};

// The metrics user32 scales by DPI live in a second table, in this order.
constexpr int kDpiMetric[][2] = {
    {2, 0}, {3, 1}, {4, 2}, {9, 3}, {10, 4}, {11, 5}, {12, 6}, {13, 7}, {14, 8}, {15, 9},
    {20, 10}, {21, 11}, {30, 12}, {31, 13}, {32, 14}, {33, 15}, {34, 16}, {35, 17}, {38, 18},
    {39, 19}, {49, 20}, {50, 21}, {51, 22}, {52, 23}, {53, 24}, {54, 25}, {55, 26}, {71, 27},
    {72, 28}, {92, 29},
};

}  // namespace

i32 sys_metric(int i) {
    i32 w = screen_w(), h = screen_h();
    switch (i) {
    case 0: case 16: case 78: return w;
    case 1: case 79: return h;
    case 17: return h - 23;
    case 2: case 3: case 9: case 10: case 20: case 21: return 17;
    case 4: case 51: return 23;
    case 5: case 6: case 83: case 84: return 1;
    case 7: case 8: return 3;
    case 11: case 12: case 13: case 14: return 32;
    case 15: return 20;
    case 19: case 75: case 80: case 81: return 1;
    case 28: case 34: return 136;
    case 29: case 35: return 39;
    case 30: return 36;
    case 31: return 22;
    case 32: case 33: return 4;
    case 36: case 37: case 68: case 69: return 4;
    case 38: case 39: return 75;
    case 43: return 3;
    case 45: case 46: return 2;
    case 47: case 57: return 160;
    case 48: case 58: return 28;
    case 49: case 50: return 16;
    case 52: case 53: case 54: case 55: return 22;
    case 56: return 8;
    case 59: return w + 26;
    case 60: return h + 26;
    case 61: return w + 16;
    case 62: return h + 16;
    case 63: return 3;
    case 71: case 72: return 15;
    case 92: return 4;
    default: return 0;
    }
}

u32 sys_color(int i) { return i >= 0 && i < 31 ? kColors[i] : 0; }

// MinUser.dll has whole tables: for programs that know no DPI, one of the system's and one of each monitor's.
static void set_metric(u64 psi, int i) {
    if (!windows_mobile()) {
        *gp<i32>(psi + srv::aiSysMet + 4u * i) = sys_metric(i);
        return;
    }
    for (int table = 0; table < 3; ++table) *gp<i32>(psi + srv::minSysMet + 4u * (97 * table + i)) = sys_metric(i);
}

void fill_screen_metrics(u64 psi) {
    for (int i : {0, 1, 16, 17, 59, 60, 61, 62, 78, 79}) set_metric(psi, i);
}

void fill_server_metrics(u64 psi) {
    for (int i = 0; i < 0x60; ++i) set_metric(psi, i);
    if (windows_mobile()) return;  // MinUser.dll reads nothing else
    for (auto& m : kDpiMetric) *gp<i32>(psi + srv::aiSysMetDpi + 4u * m[1]) = sys_metric(m[0]);
    for (int i = 0; i < 31; ++i) *gp<u32>(psi + srv::argbSystem + 4u * i) = kColors[i];
    *gp<u16>(psi + srv::dpiSystem) = 96;
    *gp<u16>(psi + srv::dpiSystem2) = 96;
    for (u64 e : {psi + srv::dpiInfo, psi + srv::dpiInfo + srv::dpiInfoSize}) {
        *gp<i32>(e + srv::dpiInfo_iBorder) = 1;
        // The system font: 16 high (13 above the baseline, 3 below), 7 wide on average, 14 at most, bold.
        gp<i32>(e + srv::dpiInfo_cxSysFontChar)[0] = 8;
        gp<i32>(e + srv::dpiInfo_cxSysFontChar)[1] = 16;
        static const i32 metrics[11] = {16, 13, 3, 3, 0, 7, 14, 700, 0, 96, 96};
        std::memcpy(gp<void>(e + srv::dpiInfo_tmSysFont), metrics, sizeof metrics);
    }
    fill_message_box_strings(psi);
}

void fill_server_brushes(u64 psi, const std::function<u64(u32)>& make) {
    for (int i = 0; i < 31; ++i) *gp<u64>(psi + srv::ahbrSystem + 8u * i) = make(kColors[i]);
}

// NtUserGetSysColorBrush... are client-side. NtUserSetSysColors: accepted, not kept.
NTSYS(NtUserSetSysColors) { return 1; }

namespace {

void logfont(u64 p, i32 height, i32 weight, const char16_t* face) {
    std::memset(gp<void>(p), 0, 0x5c);
    *gp<i32>(p) = height;
    *gp<i32>(p + 0x10) = weight;
    *gp<u8>(p + 0x17) = 1;  // DEFAULT_CHARSET
    *gp<u8>(p + 0x1a) = 5;  // CLEARTYPE_QUALITY
    for (int i = 0; face[i] && i < 31; ++i) gp<char16_t>(p + 0x1c)[i] = face[i];
}

// What a phone answers about fingers and pens: the tables of its win32kmin.sys as they are. NInput takes its settings from
// them, among others whether resting a finger is a gesture at all.
struct Settings {
    u32 action, count, value[32];
};
constexpr Settings kPhoneSettings[] = {
    {0x92, 14, {0, 1, 1, 2000, 1, 50, 50, 1, 50, 50, 1 /* holding */, 1, 8000, 0}},  // TOUCH_GESTURE_SETTINGS
    {0x94, 8, {50, 20, 300, 100, 300, 2300, 1, 50}},                                 // PEN_PARAMETERS
    {0x96, 7, {0, 1, 0, 0, 0, 1, 1}},                                                // MODE_SETTINGS
    {0x98, 32, {0x58c33841, 0x48464557, 0x88bb26b8, 0x9f7145b8, 0xcefa51bc, 0x47f38e42, 0x6a8cb1ac, 0xebdfeca5,
                0x4653d974, 0x45028512, 0xf6d41aa0, 0x8090833c, 0xcefa51bc, 0x47f38e42, 0x6a8cb1ac, 0xebdfeca5,
                0xc267b8de, 0x4fa8068e, 0x3b324fab, 0x4e301ef9, 0xcefa51bc, 0x47f38e42, 0x6a8cb1ac, 0xebdfeca5,
                0x441a7051, 0x435776e6, 0xf0853d9b, 0xf7c82d37, 0xcefa51bc, 0x47f38e42, 0x6a8cb1ac, 0xebdfeca5}},  // FLICK_MAP
    {0x9C, 4, {16, 8, 8, 1}},  // SPI_GETTOUCHPREDICTIONPARAMETERS
};

}  // namespace

// NtUserSystemParametersInfo(action, uiParam, pvParam, fWinIni)
NTSYS(NtUserSystemParametersInfo) {
    u32 action = c.arg32(0), ui = c.arg32(1);
    u64 pv = c.arg(2);
    if (windows_mobile() && pv)
        for (const Settings& s : kPhoneSettings)
            if (s.action == action) {
                std::memcpy(gp<void>(pv), s.value, s.count * sizeof(u32));
                return 1;
            }
    switch (action) {
    case 0x29: {  // SPI_GETNONCLIENTMETRICS
        if (!pv) return 0;
        u32 size = *gp<u32>(pv);
        std::vector<u8> m(0x1f8, 0);
        u64 b = reinterpret_cast<u64>(m.data());
        *gp<u32>(b) = size;
        *gp<i32>(b + 0x04) = 1;   // iBorderWidth
        *gp<i32>(b + 0x08) = 17;  // iScrollWidth
        *gp<i32>(b + 0x0c) = 17;
        *gp<i32>(b + 0x10) = 36;  // iCaptionWidth
        *gp<i32>(b + 0x14) = 22;
        logfont(b + 0x18, -12, 400, u"Segoe UI");
        *gp<i32>(b + 0x74) = 22;
        *gp<i32>(b + 0x78) = 22;
        logfont(b + 0x7c, -12, 400, u"Segoe UI");
        *gp<i32>(b + 0xd8) = 19;
        *gp<i32>(b + 0xdc) = 19;
        logfont(b + 0xe0, -12, 400, u"Segoe UI");
        logfont(b + 0x13c, -12, 400, u"Segoe UI");
        logfont(b + 0x198, -12, 400, u"Segoe UI");
        *gp<i32>(b + 0x1f4) = 4;
        std::memcpy(gp<void>(pv), m.data(), std::min<u32>(size ? size : 0x1f8, 0x1f8));
        return 1;
    }
    case 0x1f:  // SPI_GETICONTITLELOGFONT
        if (pv) logfont(pv, -12, 400, u"Segoe UI");
        return 1;
    case 0x2d:  // SPI_GETICONMETRICS: cbSize, horizontal and vertical spacing, wrap, LOGFONT
        if (!pv || *gp<u32>(pv) < 0x6c) return 0;
        *gp<i32>(pv + 0x04) = 75;
        *gp<i32>(pv + 0x08) = 75;
        *gp<i32>(pv + 0x0c) = 1;
        logfont(pv + 0x10, -12, 400, u"Segoe UI");
        return 1;
    case 0x42:  // SPI_GETHIGHCONTRAST: cbSize, flags, default scheme
        if (!pv) return 0;
        *gp<u32>(pv + 0x04) = 0x7e;  // available, but not on
        *gp<u64>(pv + 0x08) = 0;
        return 1;
    case 0x30: {  // SPI_GETWORKAREA
        if (pv) *gp<Rect>(pv) = work_area();
        return 1;
    }
    case 0x2f: {  // SPI_SETWORKAREA: without a rectangle, all of the screen
        Rect all{0, 0, screen_w(), screen_h()};
        Rect r = pv ? intersect(*gp<Rect>(pv), all) : all;
        if (r.empty()) return 0;
        work_area() = r;
        if (c.arg32(3) & 2)  // SPIF_SENDCHANGE
            for (Window* w = desktop()->first_child(); w; w = w->next())
                if (!w->server_proc) post_message(w, 0x1A /*WM_SETTINGCHANGE*/, action, 0);
        return 1;
    }
    case 0x26: case 0x0d: case 0x18:  // SPI_GETICONMETRICS-ish / ICONHORIZONTALSPACING / VERTICAL
        if (pv) *gp<i32>(pv) = 75;
        return 1;
    case 0x0e:  // SPI_GETKEYBOARDSPEED
        if (pv) *gp<u32>(pv) = 31;
        return 1;
    case 0x16:  // SPI_GETKEYBOARDDELAY
        if (pv) *gp<u32>(pv) = 1;
        return 1;
    case 0x68:  // SPI_GETWHEELSCROLLLINES
    case 0x6c:  // SPI_GETWHEELSCROLLCHARS
        if (pv) *gp<u32>(pv) = 3;
        return 1;
    case 0x2006:  // SPI_GETCARETWIDTH
        if (pv) *gp<u32>(pv) = 1;
        return 1;
    case 0x200e:  // SPI_GETFOCUSBORDERWIDTH
    case 0x2010:  // SPI_GETFOCUSBORDERHEIGHT
        if (pv) *gp<u32>(pv) = 1;
        return 1;
    case 0x200c:  // SPI_GETFONTSMOOTHINGCONTRAST
        if (pv) *gp<u32>(pv) = 1200;
        return 1;
    case 0x4a:  // SPI_GETFONTSMOOTHING
        if (pv) *gp<u32>(pv) = 1;
        return 1;
    case 0x2012:  // SPI_GETFONTSMOOTHINGTYPE
        if (pv) *gp<u32>(pv) = 2;
        return 1;
    case 0x2000:  // SPI_GETFOREGROUNDLOCKTIMEOUT
        if (pv) *gp<u32>(pv) = 200000;
        return 1;
    case 0x2002:  // SPI_GETACTIVEWNDTRKTIMEOUT
    case 0x2004:  // SPI_GETFOREGROUNDFLASHCOUNT
    case 0x2016:  // SPI_GETMOUSEHOVERTIME?
        if (pv) *gp<u32>(pv) = action == 0x2004 ? 7 : 0;
        return 1;
    case 0x66: case 0x64:  // SPI_GETMOUSEHOVERWIDTH / HEIGHT
        if (pv) *gp<u32>(pv) = 4;
        return 1;
    case 0x6a:  // SPI_GETMOUSEHOVERTIME
        if (pv) *gp<u32>(pv) = 400;
        return 1;
    case 0x6e:  // SPI_GETMENUSHOWDELAY
        if (pv) *gp<u32>(pv) = 400;
        return 1;
    case 0x1b:  // SPI_GETMENUDROPALIGNMENT
    case 0x5f:  // SPI_GETSCREENREADER? (0x46)
    case 0x46:
        if (pv) *gp<u32>(pv) = 0;
        return 1;
    case 0x03:  // SPI_GETMOUSE
        if (pv) { gp<i32>(pv)[0] = 6; gp<i32>(pv)[1] = 10; gp<i32>(pv)[2] = 1; }
        return 1;
    case 0x70:  // SPI_GETMOUSESPEED
        if (pv) *gp<u32>(pv) = 10;
        return 1;
    case 0x59:  // SPI_GETDEFAULTINPUTLANG
        if (pv) *gp<u64>(pv) = 0x04090409;
        return 1;
    case 0x38: {  // SPI_GETANIMATION
        if (pv) gp<u32>(pv)[1] = 0;
        return 1;
    }
    case 0x2c: {  // SPI_GETMINIMIZEDMETRICS
        if (pv) { gp<i32>(pv)[1] = 160; gp<i32>(pv)[2] = 0; gp<i32>(pv)[3] = 0; gp<i32>(pv)[4] = 8; }
        return 1;
    }
    default:
        break;
    }
    // Other getters: BOOL ones (0x1000..0x1fff even) say FALSE; DWORD ones (0x2000..) say 0.
    if (pv && ((action >= 0x1000 && action < 0x3000 && !(action & 1)) || action < 0x100)) {
        if (action >= 0x1000 && action < 0x2000) *gp<u32>(pv) = 0;
        else if (action >= 0x2000) *gp<u32>(pv) = 0;
        PN_TRACE("[win32k] SystemParametersInfo(0x%x, %u) defaulted", action, ui);
        return 1;
    }
    // Setters are accepted and not kept.
    return 1;
}

// NtUserSystemParametersInfoForDpi(action, uiParam, pvParam, fWinIni, dpi): as at 96 DPI
NTSYS(NtUserSystemParametersInfoForDpi) { return sys_NtUserSystemParametersInfo(c); }

}  // namespace pn::win32k
