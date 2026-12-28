#include "viewer.hpp"

#include "files.hpp"
#include "ui.hpp"

#include <objbase.h>
#include <shlwapi.h>
#include <wincodec.h>
#include <windowsx.h>

#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>

namespace viewer {

template <typename T>
struct Ref {
    T *p = nullptr;
    ~Ref() {
        if (p) p->Release();
    }
    T *operator->() const { return p; }
    T **out() { return &p; }
};

constexpr int kBack = 0x1C;  // the grey around

static std::wstring g_folder;
static std::vector<std::wstring> g_all;  // names of the folder's pictures
static size_t g_at;
static HBITMAP g_picture;
static int g_w, g_h;
static bool g_large;     // in its own size, or twice what fits
static POINT g_middle;   // of the picture, in its pixels, that is in the middle of the window
static POINT g_from, g_middle_from;
static bool g_down;

static std::wstring path() { return g_folder + g_all[g_at]; }

// How a camera was held, from what it wrote into the picture.
static WICBitmapTransformOptions turned(IWICBitmapFrameDecode *frame) {
    Ref<IWICMetadataQueryReader> about;
    if (FAILED(frame->GetMetadataQueryReader(about.out()))) return WICBitmapTransformRotate0;
    PROPVARIANT v;
    PropVariantInit(&v);
    int how = 1;
    for (const wchar_t *where : {L"/app1/ifd/{ushort=274}", L"/ifd/{ushort=274}"})
        if (how == 1 && SUCCEEDED(about->GetMetadataByName(where, &v)) && v.vt == VT_UI2) how = v.uiVal;
    PropVariantClear(&v);
    switch (how) {
    case 2: return WICBitmapTransformFlipHorizontal;
    case 3: return WICBitmapTransformRotate180;
    case 4: return WICBitmapTransformFlipVertical;
    case 6: return WICBitmapTransformRotate90;
    case 8: return WICBitmapTransformRotate270;
    default: return WICBitmapTransformRotate0;
    }
}

static bool load(const std::wstring &file) {
    Ref<IWICImagingFactory> wic;
    Ref<IWICBitmapDecoder> decoder;
    Ref<IWICBitmapFrameDecode> frame;
    Ref<IWICBitmapScaler> scaler;
    Ref<IWICFormatConverter> converter;
    Ref<IWICBitmap> whole;
    Ref<IWICBitmapFlipRotator> turn;
    UINT frames = 0, w = 0, h = 0;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_IWICImagingFactory, reinterpret_cast<void **>(wic.out()))) ||
        FAILED(wic->CreateDecoderFromFilename(file.c_str(), nullptr, GENERIC_READ, WICDecodeMetadataCacheOnDemand, decoder.out())) ||
        FAILED(decoder->GetFrameCount(&frames)) || !frames)
        return false;
    // An icon has several: the largest.
    UINT best = 0, most = 0;
    if (!lstrcmpiW(PathFindExtensionW(file.c_str()), L".ico"))
        for (UINT i = 0; i < frames; i++) {
            Ref<IWICBitmapFrameDecode> f;
            UINT fw = 0, fh = 0;
            if (SUCCEEDED(decoder->GetFrame(i, f.out())) && SUCCEEDED(f->GetSize(&fw, &fh)) && fw * fh > most) most = fw * fh, best = i;
        }
    if (FAILED(decoder->GetFrame(best, frame.out())) || FAILED(frame->GetSize(&w, &h)) || !w || !h) return false;
    IWICBitmapSource *from = frame.p;
    // A phone has no memory to spare for all pixels of a large photo.
    const UINT kMost = 3200;
    if (std::max(w, h) > kMost) {
        const UINT sw = std::max<UINT>(1, MulDiv(w, kMost, std::max(w, h))), sh = std::max<UINT>(1, MulDiv(h, kMost, std::max(w, h)));
        if (FAILED(wic->CreateBitmapScaler(scaler.out())) || FAILED(scaler->Initialize(from, sw, sh, WICBitmapInterpolationModeFant))) return false;
        from = scaler.p;
    }
    if (FAILED(wic->CreateFormatConverter(converter.out())) ||
        FAILED(converter->Initialize(from, GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr, 0, WICBitmapPaletteTypeCustom)))
        return false;
    from = converter.p;
    if (const WICBitmapTransformOptions how = turned(frame.p); how != WICBitmapTransformRotate0) {
        if (FAILED(wic->CreateBitmapFromSource(from, WICBitmapCacheOnLoad, whole.out())) || FAILED(wic->CreateBitmapFlipRotator(turn.out())) ||
            FAILED(turn->Initialize(whole.p, how)))
            return false;
        from = turn.p;
    }
    if (FAILED(from->GetSize(&w, &h))) return false;
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = static_cast<LONG>(w);
    bi.bmiHeader.biHeight = -static_cast<LONG>(h);
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    BYTE *px = nullptr;
    HBITMAP made = CreateDIBSection(nullptr, &bi, DIB_RGB_COLORS, reinterpret_cast<void **>(&px), nullptr, 0);
    if (!made) return false;
    if (FAILED(from->CopyPixels(nullptr, w * 4, w * h * 4, px))) {
        DeleteObject(made);
        return false;
    }
    for (UINT i = 0; i < w * h; i++, px += 4)  // what is transparent shows the grey
        if (const int rest = 255 - px[3])
            for (int c = 0; c < 3; c++) px[c] = static_cast<BYTE>(std::min(255, px[c] + kBack * rest / 255));
    if (g_picture) DeleteObject(g_picture);
    g_picture = made;
    g_w = static_cast<int>(w);
    g_h = static_cast<int>(h);
    g_large = false;
    return true;
}

static void show(HWND w) {
    const bool ok = load(path());
    if (!ok && g_picture) {
        DeleteObject(g_picture);
        g_picture = nullptr;
    }
    std::wstring title = g_all[g_at];
    if (g_all.size() > 1) title += L"   (" + std::to_wstring(g_at + 1) + L" / " + std::to_wstring(g_all.size()) + L")";
    SetWindowTextW(w, title.c_str());
    InvalidateRect(w, nullptr, FALSE);
}

static void step(HWND w, int by) {
    if (g_all.size() < 2) return;
    g_at = (g_at + g_all.size() + static_cast<size_t>(by + static_cast<int>(g_all.size()))) % g_all.size();
    show(w);
}

static double scale_for(const RECT &r) {
    const double fit = std::min({static_cast<double>(r.right) / g_w, static_cast<double>(r.bottom) / g_h, 1.0});
    return g_large ? std::max(1.0, fit * 2) : fit;
}

// Where the picture is. In its large size, no emptiness beside it that need not be.
static RECT place(const RECT &r) {
    const double s = scale_for(r);
    const int w = std::max(1, static_cast<int>(g_w * s)), h = std::max(1, static_cast<int>(g_h * s));
    int x = (r.right - w) / 2, y = (r.bottom - h) / 2;
    if (w > r.right) x = std::clamp(static_cast<int>(r.right / 2 - g_middle.x * s), static_cast<int>(r.right) - w, 0);
    if (h > r.bottom) y = std::clamp(static_cast<int>(r.bottom / 2 - g_middle.y * s), static_cast<int>(r.bottom) - h, 0);
    return {x, y, x + w, y + h};
}

static int side() { return ui::px(56); }

static void paint(HWND w) {
    PAINTSTRUCT ps;
    HDC to = BeginPaint(w, &ps);
    RECT r;
    GetClientRect(w, &r);
    if (r.right > 0 && r.bottom > 0) {
        Canvas c(r.right, r.bottom);
        c.fill(r, RGB(kBack, kBack, kBack));
        if (g_picture) {
            const RECT p = place(r);
            HDC from = CreateCompatibleDC(c.dc);
            HGDIOBJ old = SelectObject(from, g_picture);
            SetStretchBltMode(c.dc, HALFTONE);
            SetBrushOrgEx(c.dc, 0, 0, nullptr);
            StretchBlt(c.dc, p.left, p.top, p.right - p.left, p.bottom - p.top, from, 0, 0, g_w, g_h, SRCCOPY);
            SelectObject(from, old);
            DeleteDC(from);
        }
        if (g_all.size() > 1) {
            const int d = ui::px(40), y = (r.bottom - d) / 2, m = (side() - d) / 2;
            for (const bool next : {false, true}) {
                const int x = next ? r.right - m - d : m;
                const RECT b = {x, y, x + d, y + d};
                c.round(b, d / 2, RGB(0, 0, 0), 130);
                c.symbol(next ? L'\xE76C' : L'\xE76B', b, RGB(242, 242, 242), 16);
            }
        }
        BitBlt(to, 0, 0, r.right, r.bottom, c.dc, 0, 0, SRCCOPY);
    }
    EndPaint(w, &ps);
}

static void resize(HWND w, POINT at) {  // between fitting and large, at this point
    if (!g_picture) return;
    RECT r;
    GetClientRect(w, &r);
    const RECT p = place(r);
    const double s = scale_for(r);
    g_middle = {static_cast<LONG>((at.x - p.left) / s), static_cast<LONG>((at.y - p.top) / s)};
    g_large = !g_large;
    InvalidateRect(w, nullptr, FALSE);
}

static LRESULT CALLBACK proc(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    const POINT at = {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
    RECT r;
    GetClientRect(w, &r);
    const bool arrows = g_all.size() > 1 && (at.x < side() || at.x >= r.right - side());
    switch (msg) {
    case WM_PAINT: paint(w); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_SIZE: InvalidateRect(w, nullptr, FALSE); return 0;
    case WM_KEYDOWN:
        if (wp == VK_RIGHT || wp == VK_SPACE || wp == VK_NEXT) step(w, 1);
        else if (wp == VK_LEFT || wp == VK_BACK || wp == VK_PRIOR) step(w, -1);
        else if (wp == VK_ESCAPE) DestroyWindow(w);
        return 0;
    case WM_MOUSEWHEEL:
        if ((GET_WHEEL_DELTA_WPARAM(wp) > 0) != g_large) {
            POINT p = at;
            ScreenToClient(w, &p);
            resize(w, p);
        }
        return 0;
    case WM_LBUTTONDBLCLK:
        if (arrows) step(w, at.x < side() ? -1 : 1);
        else resize(w, at);
        return 0;
    case WM_LBUTTONDOWN:
        if (arrows) {
            step(w, at.x < side() ? -1 : 1);
            return 0;
        }
        g_down = true;
        g_from = at;
        if (g_picture) {  // where it is now, which is less than asked for at an edge
            const RECT p = place(r);
            const double s = scale_for(r);
            g_middle_from = {static_cast<LONG>((r.right / 2 - p.left) / s), static_cast<LONG>((r.bottom / 2 - p.top) / s)};
        }
        SetCapture(w);
        return 0;
    case WM_MOUSEMOVE:
        if (g_down && g_large && g_picture) {
            const double s = scale_for(r);
            g_middle = {g_middle_from.x - static_cast<LONG>((at.x - g_from.x) / s), g_middle_from.y - static_cast<LONG>((at.y - g_from.y) / s)};
            InvalidateRect(w, nullptr, FALSE);
        }
        return 0;
    case WM_LBUTTONUP:
        if (g_down) {
            g_down = false;
            ReleaseCapture();
            // A swipe over a picture that fits is to the next one.
            const int by = at.x - g_from.x;
            if (!g_large && std::abs(by) > ui::px(60) && std::abs(by) > 2 * std::abs(at.y - g_from.y)) step(w, by < 0 ? 1 : -1);
        }
        return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w, msg, wp, lp);
}

int run(const wchar_t *file) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    SetProcessDPIAware();
    ui::init();
    wchar_t full[MAX_PATH] = L"";
    GetFullPathNameW(file, MAX_PATH, full, nullptr);
    const std::wstring name = PathFindFileNameW(full);
    g_folder = std::wstring(full, PathFindFileNameW(full));
    // What no decoder of Windows reads, Android's programs may.
    if (!load(full)) return ui::to_android(L"open", full) ? 0 : 1;
    WIN32_FIND_DATAW f;
    HANDLE h = FindFirstFileW((g_folder + L"*").c_str(), &f);
    if (h != INVALID_HANDLE_VALUE) {
        do
            if (!(f.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_HIDDEN)) && files::picture(f.cFileName)) g_all.push_back(f.cFileName);
        while (FindNextFileW(h, &f));
        FindClose(h);
    }
    std::sort(g_all.begin(), g_all.end(), [](const std::wstring &a, const std::wstring &b) { return StrCmpLogicalW(a.c_str(), b.c_str()) < 0; });
    auto is = [&](const std::wstring &n) { return !lstrcmpiW(n.c_str(), name.c_str()); };
    if (std::none_of(g_all.begin(), g_all.end(), is)) g_all = {name};
    g_at = static_cast<size_t>(std::find_if(g_all.begin(), g_all.end(), is) - g_all.begin());

    WNDCLASSEXW c{};
    c.cbSize = sizeof c;
    c.style = CS_DBLCLKS;
    c.lpfnWndProc = proc;
    c.hInstance = GetModuleHandleW(nullptr);
    c.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    HMODULE icons = LoadLibraryExW(L"imageres.dll", nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    c.hIcon = icons ? LoadIconW(icons, MAKEINTRESOURCEW(72)) : nullptr;
    c.lpszClassName = L"PntPictures";
    RegisterClassExW(&c);
    const RECT area = ui::work_area();
    const int aw = area.right - area.left, ah = area.bottom - area.top, w = aw * 4 / 5, hh = ah * 9 / 10;
    HWND window = CreateWindowExW(0, c.lpszClassName, L"", WS_OVERLAPPEDWINDOW, area.left + (aw - w) / 2, area.top + (ah - hh) / 2, w, hh, nullptr, nullptr,
                                  c.hInstance, nullptr);
    if (!window) return 1;
    show(window);
    ShowWindow(window, SW_SHOWNORMAL);
    SetForegroundWindow(window);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}

}
