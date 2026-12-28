// The wallpaper: the user's picture, scaled to fill the screen, painted on the desktop window. The
// icons are a transparent layer in front of it.
#include "wallpaper.hpp"

#include <objbase.h>
#include <wincodec.h>

namespace wallpaper {

template <typename T>
struct Ref {
    T *p = nullptr;
    ~Ref() {
        if (p) p->Release();
    }
    T *operator->() const { return p; }
    T **out() { return &p; }
};

// Pixels of the file, cropped to the proportions of the screen; null if it is no picture.
static BYTE *load(const wchar_t *path, UINT width, UINT height) {
    Ref<IWICImagingFactory> wic;
    Ref<IWICBitmapDecoder> decoder;
    Ref<IWICBitmapFrameDecode> frame;
    Ref<IWICBitmapScaler> scaler;
    Ref<IWICBitmapClipper> clipper;
    Ref<IWICFormatConverter> converter;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_IWICImagingFactory,
                                reinterpret_cast<void **>(wic.out()))))
        return nullptr;
    if (FAILED(wic->CreateDecoderFromFilename(path, nullptr, GENERIC_READ, WICDecodeMetadataCacheOnDemand, decoder.out())) ||
        FAILED(decoder->GetFrame(0, frame.out())))
        return nullptr;
    UINT w = 0, h = 0;
    if (FAILED(frame->GetSize(&w, &h)) || !w || !h) return nullptr;
    WICRect part = {0, 0, static_cast<INT>(w), static_cast<INT>(h)};
    if (static_cast<ULONGLONG>(w) * height > static_cast<ULONGLONG>(h) * width) {
        part.Width = static_cast<INT>(static_cast<ULONGLONG>(h) * width / height);
        part.X = (static_cast<INT>(w) - part.Width) / 2;
    } else {
        part.Height = static_cast<INT>(static_cast<ULONGLONG>(w) * height / width);
        part.Y = (static_cast<INT>(h) - part.Height) / 2;
    }
    if (part.Width < 1 || part.Height < 1) return nullptr;
    if (FAILED(wic->CreateBitmapClipper(clipper.out())) || FAILED(clipper->Initialize(frame.p, &part)) ||
        FAILED(wic->CreateBitmapScaler(scaler.out())) ||
        FAILED(scaler->Initialize(clipper.p, width, height, WICBitmapInterpolationModeFant)) ||
        FAILED(wic->CreateFormatConverter(converter.out())) ||
        FAILED(converter->Initialize(scaler.p, GUID_WICPixelFormat32bppBGR, WICBitmapDitherTypeNone, nullptr, 0,
                                     WICBitmapPaletteTypeCustom)))
        return nullptr;
    UINT bytes = width * height * 4;
    auto *pixels = static_cast<BYTE *>(HeapAlloc(GetProcessHeap(), 0, bytes));
    if (pixels && FAILED(converter->CopyPixels(nullptr, width * 4, bytes, pixels))) {
        HeapFree(GetProcessHeap(), 0, pixels);
        pixels = nullptr;
    }
    return pixels;
}

void paint() {
    wchar_t path[MAX_PATH] = L"";
    DWORD size = sizeof path;
    RegGetValueW(HKEY_CURRENT_USER, L"Control Panel\\Desktop", L"WallPaper", RRF_RT_REG_SZ, nullptr, path, &size);
    if (!path[0]) {
        GetWindowsDirectoryW(path, MAX_PATH);
        lstrcatW(path, L"\\Web\\Wallpaper\\Windows\\img0.jpg");
    }
    int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    HDC dc = GetDC(GetDesktopWindow());
    if (BYTE *pixels = load(path, static_cast<UINT>(w), static_cast<UINT>(h))) {
        BITMAPINFO bi = {};
        bi.bmiHeader.biSize = sizeof bi.bmiHeader;
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        SetDIBitsToDevice(dc, 0, 0, static_cast<DWORD>(w), static_cast<DWORD>(h), 0, 0, 0, static_cast<UINT>(h), pixels, &bi,
                          DIB_RGB_COLORS);
        HeapFree(GetProcessHeap(), 0, pixels);
    } else {
        RECT all = {0, 0, w, h};
        FillRect(dc, &all, GetSysColorBrush(COLOR_BACKGROUND));
    }
    ReleaseDC(GetDesktopWindow(), dc);
}

}
