#pragma once
#include "ui.hpp"

namespace taskbar {
bool start();       // makes the taskbar on its own thread; true once its window exists
HWND window();
void set_desktop(HWND desktop);
HWND desktop();     // null until shell32 has made it
void set_edge(int edge);  // what to leave free at both sides, before start()
UINT look_message();      // to its window later on; wParam: as many pixels. The theme may be another one too
constexpr ULONG_PTR kStartProgram = 0x504E5453;  // to its window as WM_COPYDATA: the path of a program from the list

// For the shell's other windows, on the same thread.
bool on_taskbar(HWND w);  // whether it has a button
HICON icon_of(HWND w);
void bring(HWND w);       // to the front, from the taskbar too
void changed();           // draws it again
RECT tray_rect(int i);    // where an icon of the notification area is, on the screen
}
