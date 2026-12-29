#pragma once
#ifndef UNICODE
#define UNICODE
#define _UNICODE
#endif
#include <windows.h>

#include <cstdint>

// A picture to draw into, with the few things the shell's windows are made of.
class Canvas {
public:
    Canvas(int width, int height);
    ~Canvas();
    Canvas(const Canvas &) = delete;
    Canvas &operator=(const Canvas &) = delete;

    // For a language written from the right: the shell still reckons from the left, and what it draws, where its popups are
    // and where the pointer is are turned here.
    static bool from_right;
    static POINT pointer(HWND window, LPARAM where);  // of a mouse message
    static POINT on_screen(HWND window, POINT p);     // the other way, and to the screen
    static UINT menu(UINT flags);                     // for TrackPopupMenu

    void fill(RECT r, COLORREF color);
    // With smooth corners, over what is there.
    void round(RECT r, int radius, COLORREF color, int alpha = 255);
    void text(const wchar_t *text, RECT r, COLORREF color, HFONT font, UINT format = 0);
    void icon(HICON icon, int x, int y, int size);
    void picture(const Canvas &from, int x, int y);
    // A character of Windows' symbol font, in the middle of r.
    void symbol(wchar_t c, RECT r, COLORREF color, int size);
    // Makes the picture a floating panel: round corners, a thin border, and nothing around it.
    void panel(int radius, COLORREF border);
    // Moves the picture up, or down where rows is negative. What it leaves is as it was, to be painted over.
    void scroll(int rows);
    // Another picture, over a part of a panel that has no corner in it.
    void insert(const Canvas &from, int x, int y);
    void opaque(RECT r);
    // Shows it as the content of a layered window.
    void show(HWND window, int x, int y, int alpha = 255) const;

    HDC dc = nullptr;
    int width, height;

private:
    RECT turned(const RECT &r) const { return from_right ? RECT{width - r.right, r.top, width - r.left, r.bottom} : r; }
    // How much of the pixel is inside, 0 to 1.
    static float coverage(float x, float y, const RECT &r, float radius);
    uint32_t *pixels_ = nullptr;
    HBITMAP bitmap_ = nullptr;
    HGDIOBJ old_ = nullptr;
};
