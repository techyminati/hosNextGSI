// The window manager and graphics half of the NT kernel (win32k).
//
// user32 and gdi32 are thick clients: besides calling win32k's system services (the NtUser*
// and NtGdi* exports of win32u.dll), they read win32k's data in place. A process gets, when
// it connects to the user server, a SHAREDINFO block that points at the server information
// (system metrics, colours, class tables), the user handle table and the display
// information; window and class objects live in a desktop heap that is mapped into every
// GUI process. Here all of that is ordinary memory in the process, written by the kernel.
#pragma once
#include "../thread.hpp"

namespace pn::win32k {

// The CSR user server connection (server dll 3): fills USERCONNECT.
constexpr u32 kMinConnect = 0x240;  // bytes of connection information in Windows 10 Mobile
NTSTATUS user_connect(u64 info, u32 size);

// Makes the calling thread a GUI thread (before its first win32k call).
void thread_attach(Call& c);
// What the calling thread sees of composition until its next win32k call. Programs are told the
// desktop is composited, and it is, but by no DWM: DXGI has to put its frames in windows itself.
void show_composition(bool on);
bool watched_pixel_changed();  // POCKETNT_WATCH=x,y names a pixel of the screen; user lock held
u32 dwm_request(u64 data, u32 len);  // a request to the desktop window manager; an HRESULT

// Whether a service returns an NTSTATUS, for one that is not implemented (returns.cpp).
bool returns_status(const char* service);

// win32u.dll was mapped: bind its system services.
void bind(u64 win32u_base);

}  // namespace pn::win32k
