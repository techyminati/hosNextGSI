#include "canvas.hpp"

#include "ui.hpp"

#include <windowsx.h>

#include <cmath>
#include <cstring>
#include <initializer_list>

bool Canvas::from_right;

POINT Canvas::pointer(HWND window, LPARAM where) {
    POINT p{GET_X_LPARAM(where), GET_Y_LPARAM(where)};
    RECT r;
    if (from_right && GetClientRect(window, &r)) p.x = r.right - 1 - p.x;
    return p;
}

POINT Canvas::on_screen(HWND window, POINT p) {
    RECT r;
    if (from_right && GetClientRect(window, &r)) p.x = r.right - 1 - p.x;
    ClientToScreen(window, &p);
    return p;
}

UINT Canvas::menu(UINT flags) { return from_right ? (flags ^ TPM_RIGHTALIGN) | TPM_LAYOUTRTL : flags; }

Canvas::Canvas(int w, int h) : width(w), height(h) {
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof info.bmiHeader;
    info.bmiHeader.biWidth = w;
    info.bmiHeader.biHeight = -h;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    dc = CreateCompatibleDC(nullptr);
    bitmap_ = CreateDIBSection(dc, &info, DIB_RGB_COLORS, reinterpret_cast<void **>(&pixels_), nullptr, 0);
    old_ = SelectObject(dc, bitmap_);
    SetBkMode(dc, TRANSPARENT);
    SetStretchBltMode(dc, HALFTONE);
}

Canvas::~Canvas() {
    SelectObject(dc, old_);
    DeleteObject(bitmap_);
    DeleteDC(dc);
}

void Canvas::fill(RECT r, COLORREF color) {
    r = turned(r);
    SetDCBrushColor(dc, color);
    FillRect(dc, &r, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

float Canvas::coverage(float x, float y, const RECT &r, float radius) {
    // The distance to a rectangle with round corners, measured from the middle of the pixel.
    float hw = (r.right - r.left) / 2.f, hh = (r.bottom - r.top) / 2.f;
    float dx = std::fabs(x + .5f - r.left - hw) - hw + radius, dy = std::fabs(y + .5f - r.top - hh) - hh + radius;
    float ox = dx > 0 ? dx : 0, oy = dy > 0 ? dy : 0;
    float d = std::sqrt(ox * ox + oy * oy) + (dx > dy ? (dx < 0 ? dx : 0) : (dy < 0 ? dy : 0)) - radius;
    return d <= -.5f ? 1.f : d >= .5f ? 0.f : .5f - d;
}

static uint32_t mix(uint32_t under, uint32_t over, float k) {
    uint32_t out = 0;
    for (int shift : {0, 8, 16}) {
        float a = (under >> shift) & 0xFF, b = (over >> shift) & 0xFF;
        out |= static_cast<uint32_t>(a + (b - a) * k + .5f) << shift;
    }
    return out;
}

static uint32_t pixel(COLORREF c) { return GetRValue(c) << 16 | GetGValue(c) << 8 | GetBValue(c); }

void Canvas::round(RECT r, int radius, COLORREF color, int alpha) {
    r = turned(r);
    GdiFlush();
    RECT all{0, 0, width, height}, part;
    if (!pixels_ || !IntersectRect(&part, &r, &all)) return;
    const uint32_t over = pixel(color);
    for (int y = part.top; y < part.bottom; y++)
        for (int x = part.left; x < part.right; x++) {
            float k = coverage(x, y, r, radius) * alpha / 255.f;
            uint32_t &p = pixels_[y * width + x];
            if (k >= 1) p = over;
            else if (k > 0) p = mix(p, over, k);
        }
}

void Canvas::text(const wchar_t *text, RECT r, COLORREF color, HFONT font, UINT format) {
    SelectObject(dc, font);
    SetTextColor(dc, color);
    if (from_right) {
        r = turned(r);
        format |= DT_RTLREADING;
        if (!(format & DT_CENTER)) format ^= DT_RIGHT;
    }
    if (!(format & DT_WORDBREAK)) format |= DT_SINGLELINE | DT_VCENTER;
    DrawTextW(dc, text, -1, &r, format | DT_NOPREFIX | DT_END_ELLIPSIS);
}

void Canvas::icon(HICON icon, int x, int y, int size) {
    if (icon) DrawIconEx(dc, from_right ? width - x - size : x, y, icon, size, size, 0, nullptr, DI_NORMAL);
}

void Canvas::picture(const Canvas &from, int x, int y) {
    BitBlt(dc, from_right ? width - x - from.width : x, y, from.width, from.height, from.dc, 0, 0, SRCCOPY);
}

void Canvas::symbol(wchar_t c, RECT r, COLORREF color, int size) {
    const wchar_t s[] = {c, 0};
    r = turned(r);
    SelectObject(dc, ui::symbols(size));
    SetTextColor(dc, color);
    DrawTextW(dc, s, 1, &r, DT_SINGLELINE | DT_CENTER | DT_VCENTER | DT_NOPREFIX | DT_NOCLIP);
}

void Canvas::panel(int radius, COLORREF border) {
    GdiFlush();
    if (!pixels_) return;
    const RECT all{0, 0, width, height}, inner{1, 1, width - 1, height - 1};
    for (int y = 0; y < height; y++) {
        const bool ends = y <= radius || y >= height - 1 - radius;
        for (int x = 0; x < width; x++) {
            uint32_t &p = pixels_[y * width + x];
            if (!ends && x > 0 && x < width - 1) {
                p |= 0xFF000000;
                continue;
            }
            float out = coverage(x, y, all, radius), in = coverage(x, y, inner, radius - 1);
            uint32_t c = mix(pixel(border), p & 0xFFFFFF, in);
            p = static_cast<uint32_t>(out * 255 + .5f) << 24 | mix(0, c, out);  // multiplied by alpha
        }
    }
}

void Canvas::scroll(int rows) {
    GdiFlush();
    const int keep = height - (rows < 0 ? -rows : rows);
    if (!pixels_ || !rows || keep <= 0) return;
    uint32_t *first = pixels_, *other = pixels_ + static_cast<size_t>(rows < 0 ? -rows : rows) * width;
    memmove(rows > 0 ? first : other, rows > 0 ? other : first, static_cast<size_t>(keep) * width * 4);
}

void Canvas::insert(const Canvas &from, int x, int y) {
    GdiFlush();
    if (!pixels_ || !from.pixels_) return;
    if (from_right) x = width - x - from.width;
    for (int row = 0; row < from.height; row++) {
        const uint32_t *in = from.pixels_ + static_cast<size_t>(row) * from.width;
        uint32_t *out = pixels_ + static_cast<size_t>(y + row) * width + x;
        for (int i = 0; i < from.width; i++) out[i] = in[i] | 0xFF000000;
    }
}

void Canvas::opaque(RECT r) {
    GdiFlush();
    r = turned(r);
    if (!pixels_) return;
    for (int y = r.top; y < r.bottom; y++)
        for (int x = r.left; x < r.right; x++) pixels_[static_cast<size_t>(y) * width + x] |= 0xFF000000;
}

void Canvas::show(HWND window, int x, int y, int alpha) const {
    POINT to{from_right ? GetSystemMetrics(SM_CXSCREEN) - x - width : x, y}, from{0, 0};
    SIZE size{width, height};
    BLENDFUNCTION blend{AC_SRC_OVER, 0, static_cast<BYTE>(alpha), AC_SRC_ALPHA};
    UpdateLayeredWindow(window, nullptr, &to, &size, dc, &from, 0, &blend, ULW_ALPHA);
}
