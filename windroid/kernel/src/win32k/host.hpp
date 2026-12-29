// The session host: composes the screen, feeds input in, cleans up after dead processes.
#pragma once
#include <string>
#include <vector>

#include "../nt.hpp"

namespace pn::win32k {

// The frame buffer (kFrameFd): a header page {u32 'PNTF', width, height, stride; u64 frames}
// and 32-bit BGRX rows, top down.
constexpr u64 kFrameHeader = 4096;
constexpr i32 kScreenMost = 3840;  // pixels each way; what is not used takes no memory
constexpr u64 kFrameSize = kFrameHeader + u64(kScreenMost) * kScreenMost * 4;

// scanout.cpp: what the window manager presents to the display itself. Rows of 32-bit pixels, some parts of them new;
// rgba: red comes first; count: the program's number for it. False when it does not fit the screen.
struct Rect;
bool flip(const u8* pixels, u32 pitch, i32 w, i32 h, const std::vector<Rect>& parts, bool rgba, u32 count);
void flip_statistics(u64 at);  // for D3DKMTGetDeviceState

// Sets up the screen and the desktop's own picture (view.cpp), before anything runs.
void display_init(int w, int h);
[[noreturn]] void host_main(int liveness, int liveness_write, int w, int h, const std::string& socket,
                            const std::vector<std::string>& kernel_args);

// Has the display do something with a file or an address: "open PATH" or "share PATH".
bool tell_display(const std::string& text);
// In the session's host, before watch_deaths() (navigation.cpp).
void navigation_host_init();
// Ends every program and the session; the display learns whether to start it again. The first reason counts: true if
// this is it. A shutdown stays one, whatever ends during it.
bool end_session(bool restart);

}  // namespace pn::win32k
