// System metrics, colours and parameters. user32 reads metrics and colours from SERVERINFO
// (GetSystemMetrics, GetSysColor, GetSysColorBrush) and asks for the rest.
#include <cstring>

#include "../boot.hpp"
#include "../log.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "keyboard.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

constexpr char16_t kDesktopKey[] = u"\\REGISTRY\\USER\\S-1-5-21-1385281523-3014575127-2380912836-1000\\Control Panel\\Desktop";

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

// A length at 96 DPI, at another.
static i32 at_dpi(i32 v, u32 dpi) { return (v * static_cast<i32>(dpi) + 48) / 96; }

i32 sys_metric(int i, u32 dpi) {
    i32 w = screen_w(), h = screen_h();
    auto s = [dpi](i32 v) { return at_dpi(v, dpi); };
    switch (i) {
    case 0: case 16: case 78: return w;
    case 1: case 79: return h;
    case 17: return h - s(23);
    case 2: case 3: case 9: case 10: case 20: case 21: return s(17);
    case 4: case 51: return s(23);
    case 5: case 6: case 83: case 84: return 1;
    case 7: case 8: return 3;
    case 11: case 12: case 13: case 14: return s(32);
    case 15: return s(20);
    case 19: case 75: case 80: case 81: return 1;
    case 28: case 34: return s(136);
    case 29: case 35: return s(39);
    case 30: return s(36);
    case 31: return s(22);
    case 32: case 33: return 3 + s(1);
    case 36: case 37: case 68: case 69: return s(4);
    case 38: case 39: return s(75);
    case 43: return 3;
    case 45: case 46: return 2;
    case 47: case 57: return s(160);
    case 48: case 58: return s(28);
    case 49: case 50: return s(16);
    case 52: case 53: case 54: case 55: return s(22);
    case 56: return s(8);
    case 59: return w + s(26);
    case 60: return h + s(26);
    case 61: return w + s(16);
    case 62: return h + s(16);
    case 63: return 3;
    case 71: case 72: return s(15);
    case 92: return s(4);
    default: return 0;
    }
}
i32 sys_metric(int i) { return sys_metric(i, system_dpi()); }

u32 sys_color(int i) { return i >= 0 && i < 31 ? kColors[i] : 0; }

void fill_screen_metrics(u64 psi) {
    for (int i : {0, 1, 16, 17, 59, 60, 61, 62, 78, 79}) *gp<i32>(psi + srv::aiSysMet + 4u * i) = sys_metric(i);
}

static u32 step_dpi(u32 k) { return k ? 96 + 24 * (k - 1) : system_dpi(); }

void fill_server_metrics(u64 psi) {
    for (int i = 0; i < 0x60; ++i) *gp<i32>(psi + srv::aiSysMet + 4u * i) = sys_metric(i);
    for (u32 k = 0; k < srv::dpiSteps; ++k)
        for (auto& m : kDpiMetric)
            *gp<i32>(psi + srv::aiSysMetDpi + u64(k) * srv::dpiMetrics * 4 + 4u * m[1]) = sys_metric(m[0], step_dpi(k));
    for (int i = 0; i < 31; ++i) *gp<u32>(psi + srv::argbSystem + 4u * i) = kColors[i];
    *gp<u16>(psi + srv::dpiSystem) = static_cast<u16>(system_dpi());
    *gp<u16>(psi + srv::dpiSystem2) = static_cast<u16>(system_dpi());
    *gp<u16>(psi + srv::bitsPixel) = 32;
    for (u32 k = 0; k < srv::dpiSteps; ++k) {
        const u64 e = psi + srv::dpiInfo + k * srv::dpiInfoSize;
        const u32 dpi = step_dpi(k);
        *gp<i32>(e + srv::dpiInfo_iBorder) = 1;
        // The system font: 16 high (13 above the baseline, 3 below), 7 wide on average, 14 at most, bold.
        gp<i32>(e + srv::dpiInfo_cxSysFontChar)[0] = at_dpi(8, dpi);
        gp<i32>(e + srv::dpiInfo_cxSysFontChar)[1] = at_dpi(16, dpi);
        const i32 up = at_dpi(13, dpi), all = at_dpi(16, dpi), inner = at_dpi(3, dpi), aspect = static_cast<i32>(system_dpi());
        const i32 metrics[11] = {all, up, all - up, inner, 0, at_dpi(7, dpi), at_dpi(14, dpi), 700, 0, aspect, aspect};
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

}  // namespace

// NtUserSystemParametersInfo(action, uiParam, pvParam, fWinIni)
// A number that Control Panel\\Desktop has as text.
static u32 desktop_number(const char16_t* name, u32 without) {
    std::shared_ptr<RegNode> key;
    const RegValue* v = nt_success(reg_open(kDesktopKey, false, key)) && key ? reg_value(*key, name) : nullptr;
    if (!v || v->data.size() < 4) return without;
    std::string text;
    for (size_t i = 0; i + 1 < v->data.size() && v->data[i]; i += 2) text += static_cast<char>(v->data[i]);
    char* end;
    const long n = std::strtol(text.c_str(), &end, 10);
    return end == text.c_str() ? without : static_cast<u32>(n);
}

static u64 parameters(Call& c, u32 dpi) {
    u32 action = c.arg32(0), ui = c.arg32(1);
    u64 pv = c.arg(2);
    auto s = [dpi](i32 v) { return at_dpi(v, dpi); };
    switch (action) {
    case 0x29: {  // SPI_GETNONCLIENTMETRICS
        if (!pv) return 0;
        u32 size = *gp<u32>(pv);
        std::vector<u8> m(0x1f8, 0);
        u64 b = reinterpret_cast<u64>(m.data());
        *gp<u32>(b) = size;
        *gp<i32>(b + 0x04) = 1;   // iBorderWidth
        *gp<i32>(b + 0x08) = s(17);  // iScrollWidth
        *gp<i32>(b + 0x0c) = s(17);
        *gp<i32>(b + 0x10) = s(36);  // iCaptionWidth
        *gp<i32>(b + 0x14) = s(22);
        logfont(b + 0x18, -s(12), 400, u"Segoe UI");
        *gp<i32>(b + 0x74) = s(22);
        *gp<i32>(b + 0x78) = s(22);
        logfont(b + 0x7c, -s(12), 400, u"Segoe UI");
        *gp<i32>(b + 0xd8) = s(19);
        *gp<i32>(b + 0xdc) = s(19);
        logfont(b + 0xe0, -s(12), 400, u"Segoe UI");
        logfont(b + 0x13c, -s(12), 400, u"Segoe UI");
        logfont(b + 0x198, -s(12), 400, u"Segoe UI");
        *gp<i32>(b + 0x1f4) = s(4);
        std::memcpy(gp<void>(pv), m.data(), std::min<u32>(size ? size : 0x1f8, 0x1f8));
        return 1;
    }
    case 0x1f:  // SPI_GETICONTITLELOGFONT
        if (pv) logfont(pv, -s(12), 400, u"Segoe UI");
        return 1;
    case 0x2d:  // SPI_GETICONMETRICS: cbSize, horizontal and vertical spacing, wrap, LOGFONT
        if (!pv || *gp<u32>(pv) < 0x6c) return 0;
        *gp<i32>(pv + 0x04) = s(75);
        *gp<i32>(pv + 0x08) = s(75);
        *gp<i32>(pv + 0x0c) = 1;
        logfont(pv + 0x10, -s(12), 400, u"Segoe UI");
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
            for (Window* w = desktop()->first_child(); w; w = w->next()) {
                if (w->server_proc) continue;
                if (w->style() & WS_MAXIMIZE) fit_later(w);
                send_notify(w, 0x1A /*WM_SETTINGCHANGE*/, action, 0);
            }
        return 1;
    }
    case 0x14: {  // SPI_SETDESKWALLPAPER: a UNICODE_STRING; none or an empty one is no picture. Our shell paints it (shell/wallpaper.cpp).
        std::shared_ptr<RegNode> key;
        if (!nt_success(reg_open(kDesktopKey, false, key)) || !key) return 0;
        std::u16string file = pv ? read_ustr(pv) : u"";
        file.push_back(0);
        reg_set_value(*key, u"WallPaper", reg::REG_SZ, reinterpret_cast<const u8*>(file.data()), file.size() * 2);
        for (Window* w = desktop()->first_child(); w; w = w->next())
            if (!w->server_proc) send_notify(w, 0x1A /*WM_SETTINGCHANGE*/, action, 0);
        return 1;
    }
    case 0x73: {  // SPI_GETDESKWALLPAPER: into a buffer of ui characters
        std::shared_ptr<RegNode> key;
        if (!pv || !ui) return 0;
        const RegValue* v = nt_success(reg_open(kDesktopKey, false, key)) && key ? reg_value(*key, u"WallPaper") : nullptr;
        const u64 n = v ? std::min<u64>(v->data.size() / 2, ui - 1) : 0;
        if (n) std::memcpy(gp<void>(pv), v->data.data(), n * 2);
        gp<char16_t>(pv)[n] = 0;
        return 1;
    }
    case 0x26: case 0x0d: case 0x18:  // SPI_GETICONMETRICS-ish / ICONHORIZONTALSPACING / VERTICAL
        if (pv) *gp<i32>(pv) = s(75);
        return 1;
    case 0x0e:  // SPI_GETKEYBOARDSPEED
        if (pv) *gp<u32>(pv) = 31;
        return 1;
    case 0x16:  // SPI_GETKEYBOARDDELAY
        if (pv) *gp<u32>(pv) = 1;
        return 1;
    case 0x68:  // SPI_GETWHEELSCROLLLINES
    case 0x6c:  // SPI_GETWHEELSCROLLCHARS
        if (pv) *gp<u32>(pv) = desktop_number(action == 0x68 ? u"WheelScrollLines" : u"WheelScrollChars", 3);
        return 1;
    case 0x69:    // SPI_SETWHEELSCROLLLINES
    case 0x6d: {  // SPI_SETWHEELSCROLLCHARS
        std::shared_ptr<RegNode> key;
        if (!nt_success(reg_open(kDesktopKey, false, key)) || !key) return 0;
        std::u16string text;
        for (char d : std::to_string(static_cast<i32>(ui))) text += static_cast<char16_t>(d);  // -1: a page
        text.push_back(0);
        reg_set_value(*key, action == 0x69 ? u"WheelScrollLines" : u"WheelScrollChars", reg::REG_SZ, reinterpret_cast<const u8*>(text.data()), text.size() * 2);
        if (c.arg32(3) & 2)  // SPIF_SENDCHANGE
            for (Window* w = desktop()->first_child(); w; w = w->next())
                if (!w->server_proc) send_notify(w, 0x1A /*WM_SETTINGCHANGE*/, action, 0);
        return 1;
    }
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
        if (pv) *gp<u64>(pv) = layout_handle();
        return 1;
    case 0x38: {  // SPI_GETANIMATION
        if (pv) gp<u32>(pv)[1] = 0;
        return 1;
    }
    case 0x2c: {  // SPI_GETMINIMIZEDMETRICS
        if (pv) { gp<i32>(pv)[1] = s(160); gp<i32>(pv)[2] = 0; gp<i32>(pv)[3] = 0; gp<i32>(pv)[4] = 8; }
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

NTSYS(NtUserSystemParametersInfo) { return parameters(c, system_dpi()); }

// NtUserSystemParametersInfoForDpi(action, uiParam, pvParam, fWinIni, dpi)
NTSYS(NtUserSystemParametersInfoForDpi) {
    const u32 dpi = c.arg32(4);
    return parameters(c, dpi >= 48 && dpi <= 960 ? dpi : system_dpi());
}

}  // namespace pn::win32k
