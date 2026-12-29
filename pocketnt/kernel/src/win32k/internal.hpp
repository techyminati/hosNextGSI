// win32k internals: the layouts user32 reads in place and the kernel's own bookkeeping.
//
// Offsets below were learned from how this build's user32 reads the structures (they are
// not documented and change between builds). Kernel and user addresses of win32k data are
// the same here, so every "delta" user32 applies is zero.
#pragma once
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "../thread.hpp"
#include "session.hpp"
#include "win32k.hpp"

namespace pn::win32k {

// SHAREDINFO, as user32 keeps it (gSharedInfo, 0x240 bytes on ARM64).
namespace si {
constexpr u64 psi = 0x00;            // SERVERINFO*
constexpr u64 aheList = 0x08;        // HANDLEENTRY[]
constexpr u64 HeEntrySize = 0x10;    // u32
constexpr u64 pDispInfo = 0x18;      // DISPLAYINFO*
constexpr u64 ulSharedDelta = 0x20;  // kernel address - user address of shared data
constexpr u64 awmControl = 0x28;     // WNDMSG[31] {u32 maxMsgs; u8* abMsgs}
constexpr u64 DefWindowMsgs = 0x218;      // WNDMSG: what DefWindowProc passes to the server
constexpr u64 DefWindowSpecMsgs = 0x228;  // WNDMSG: what it handles on the client
constexpr u64 Size = 0x240;
}  // namespace si

// SERVERINFO.
namespace srv {
constexpr u64 cHandleEntries = 0x08;  // u64: entries of the handle table in use
// user32's window procedures, by PFN_*: u64[24] ANSI, as many Unicode, u64[11]; and those of ntdll.dll, u64[18]. For
// wow64win.dll alone, which finds a 32-bit program's in its own table and takes what is here in the same place.
constexpr u64 apfnClientA = 0x188, apfnClientW = 0x248, apfnClientWorker = 0x308, apfnClientNtdll = 0x1d50;
constexpr u64 atomSysClass = 0x364;  // u16[25]: the controls' class atoms
constexpr u64 MBStrings = 0x3a4;      // {WCHAR[16]; u32 id; u32 string}[11]: message box buttons
constexpr u64 cOemToAnsi = 0x564;     // u8[256]: OemToCharA
constexpr u64 cAnsiToOem = 0x664;     // u8[256]: CharToOemA
constexpr u64 mpFnid_cbwndExtra = 0x148;  // u16 per control FNID from 0x29A: extra bytes it needs
constexpr u64 aiSysMet = 0x768;       // i32[0x60]: GetSystemMetrics
constexpr u64 aiSysMetDpi = 0x8ec;    // i32[30] per DPI step: the metrics that scale
constexpr u64 dpiMetrics = 30;
constexpr u64 argbSystem = 0x11d8;    // COLORREF[31]: GetSysColor
constexpr u64 ahbrSystem = 0x1258;    // HBRUSH[31]: GetSysColorBrush
constexpr u64 hbrGray = 0x1350;       // the brush WM_CTLCOLORSCROLLBAR gets by default
constexpr u64 dwLastInput = 0x1368;   // u32: GetLastInputInfo, which asks nobody
constexpr u64 dwKeyCache = 0x1b48;    // u32: a thread's copies of the keys count while theirs is the same
constexpr u64 dwAsyncKeyCache = 0x1b4c;  // u32: the same for GetAsyncKeyState
constexpr u64 cCaptures = 0x1b50;     // u32: GetCapture asks only if there are any
constexpr u64 bitsPixel = 0x1b54;     // u16: the screen's; of icons as large user32 takes the one with as many colours
constexpr u64 dpiSystem = 0x1b56;     // u16
constexpr u64 dpiSystem2 = 0x1b66;    // u16
// What scales with the DPI, an entry for each step: the first is the system's, then 96 DPI, 120 and so on to 480.
constexpr u32 dpiSteps = 18;
constexpr u64 dpiInfo = 0x13e8;
constexpr u64 dpiInfoSize = 0x68;
constexpr u64 dpiInfo_iBorder = 0x04;      // i32: the width of a sizing border
constexpr u64 dpiInfo_cxSysFontChar = 0x20;  // i32, and cySysFontChar: GetDialogBaseUnits
constexpr u64 dpiInfo_tmSysFont = 0x28;    // TEXTMETRICW of the system font
constexpr u64 ForegroundWindow = 0x1de0;  // HWND: GetForegroundWindow
constexpr u64 Size = 0x4000;
}  // namespace srv

// HANDLEENTRY: one per user object handle; a handle is index | uniq << 16.
namespace he {
constexpr u64 phead = 0x00;   // the object
constexpr u64 pOwner = 0x08;  // the owning thread's id (what TEB->Win32ThreadInfo holds here)
constexpr u64 pDesk = 0x10;   // DESKTOPINFO.pvDesktopBase of the heap the object lives in
constexpr u64 bType = 0x18;   // u8
constexpr u64 bFlags = 0x19;  // u8: 1 = being destroyed
constexpr u64 wUniq = 0x1a;   // u16
constexpr u32 Size = 0x20;
}  // namespace he

enum ObjType : u8 {
    TYPE_FREE = 0, TYPE_WINDOW = 1, TYPE_MENU = 2, TYPE_CURSOR = 3, TYPE_SETWINDOWPOS = 4,
    TYPE_HOOK = 5, TYPE_CLIPDATA = 6, TYPE_CALLPROC = 7, TYPE_ACCELTABLE = 8, TYPE_MONITOR = 12,
    TYPE_KBDLAYOUT = 13, TYPE_TIMER = 16, TYPE_INPUTCONTEXT = 17,
};

// CLIENTINFO: TEB+0x800.
namespace ci {
constexpr u64 Teb = 0x800;
constexpr u64 CI_flags = 0x00;
constexpr u64 dwExpWinVer = 0x10;     // the version of Windows the program was made for
constexpr u64 dwCompatFlags2 = 0x18;  // 1 << 29: frames have no padding
constexpr u64 dwTIFlags = 0x1c;
constexpr u64 pDeskInfo = 0x20;
constexpr u64 ulClientDelta = 0x28;
constexpr u64 phkCurrent = 0x30;   // not zero while a hook runs
constexpr u64 fsHooks = 0x38;      // u32: 1 << (type + 1) for each kind of hook the thread has
constexpr u64 hookResult = 0x68;   // for WH_CALLWNDPROCRET
constexpr u64 CallbackWnd = 0x40;  // {HWND, WND*, activation context}: the window of the message in flight
constexpr u64 dpiContext = 0xe8;   // u32: the thread's own; 0: the process's
}  // namespace ci

// DESKTOPINFO, at the start of the desktop heap.
namespace di {
constexpr u64 pvDesktopBase = 0x00;
constexpr u64 spwnd = 0x08;  // the desktop window
constexpr u64 spwndShell = 0x18, spwndTaskman = 0x20, spwndProgman = 0x28;
constexpr u64 hwndShellChangeNotify = 0x38;  // a handle, unlike the others
constexpr u64 flags = 0x40;  // u32: 1 the desktop is composited
constexpr u64 Size = 0x100;
}  // namespace di

// WND: a window as user32 sees it.
namespace wnd {
constexpr u64 h = 0x00;
constexpr u64 pSelf = 0x08;
constexpr u64 state = 0x10;       // u32 flags; byte 0x10: 0x40 caption active; byte 0x12: 1 dialog, 4 server-side proc, 8 ANSI proc
constexpr u64 ExStyle = 0x18;
constexpr u64 style = 0x1c;
constexpr u64 hModule = 0x20;
constexpr u64 fnid = 0x2a;        // u16
constexpr u64 spwndParent = 0x30;
constexpr u64 spwndChild = 0x38;
constexpr u64 spwndOwner = 0x40;
constexpr u64 spwndNext = 0x48;
constexpr u64 spwndPrev = 0x50;
constexpr u64 rcWindow = 0x58;
constexpr u64 rcClient = 0x68;
constexpr u64 lpfnWndProc = 0x78;
constexpr u64 pcls = 0x80;
constexpr u64 hrgnUpdate = 0x88;
constexpr u64 pSBInfo = 0x90;     // scroll.cpp
constexpr u64 spmenu = 0x98;
constexpr u64 cbwndExtra = 0xc8;
constexpr u64 dwUserData = 0xd8;
constexpr u64 actctx = 0xe0;      // the activation context that its procedure runs in
constexpr u64 state3 = 0xe8;
constexpr u64 band = 0xec;        // u32: 1 for ordinary windows
constexpr u64 cbwndServerExtra = 0xf8;
constexpr u64 pExtraBytes = 0x128;
constexpr u64 id = 0x140;         // child windows
constexpr u64 tid = 0x148;        // u32
constexpr u64 pid = 0x14c;        // u32
constexpr u64 Size = 0x200;
constexpr u64 dpi = 0x11c;         // u16, twice
constexpr u64 dpiContext = 0x120;  // u32: awareness | DPI << 8
}  // namespace wnd

// ---- the desktop heap and the user handle table -------------------------------------------

u64 heap_alloc(u64 size);  // zeroed
void heap_free(u64 p);
constexpr u64 kClassNameA = 0x30;  // in CLS
u64 ansi_name(const std::u16string& name);
u64 heap_base();
struct HeapBlock {  // for the time of a call
    u64 p = 0;
    HeapBlock() = default;
    void alloc(u64 size) { heap_free(p); p = heap_alloc(size); }
    explicit HeapBlock(u64 size) : p(heap_alloc(size)) {}
    ~HeapBlock() { heap_free(p); }
    HeapBlock(const HeapBlock&) = delete;
};

u64 handle_alloc(u8 type, u64 obj, u32 owner_tid);  // stores the handle at obj+0
u64 handle_object(u64 h, u8 type);                  // 0 if h is not a live object of that type
void handle_free(u64 h);
std::vector<u64> handle_objects(u8 type);           // every live one

u64 server_info();
u64 desktop_info(bool composited = true);

u64 the_monitor();  // HMONITOR

// ---- threads ------------------------------------------------------------------------------

struct W32Thread {
    u32 tid = 0;
    u64 teb = 0;
    // Window hooks (hook.cpp).
    u32 hooks = 0, hooks_seen = 0;  // the kinds there are, as of which version
    u32 hook = 0;                   // the one that runs
    u64 hook_lp = 0;                // what it was called with, if it got a converted copy
    u8 ll_key_depth = 0;            // nesting inside WH_KEYBOARD_LL callbacks
};

// The calling thread's win32k state; the thread becomes a GUI thread on its first call.
W32Thread& w32(Call& c);
void thread_attach(Call& c);

// Calls user32 (PEB->KernelCallbackTable) from a system call.
enum Callback : u32 {
    CB_fnDWORD = 2,
    CB_fnHkINDWORD = 40,
    CB_ClientGetMessageMPH = 73,
    CB_ClientLoadLibrary = 75,
    CB_ClientLoadMenu = 76,
    CB_ClientMonitorEnumProc = 87,
    CB_ClientWinEventProc = 88,
    CB_ClientThreadSetup = 84,
    CB_ClientWaitMessageExMPH = 89,
};

// System metrics and colours (sysparams.cpp).
i32 sys_metric(int index);
i32 sys_metric(int index, u32 dpi);
u32 sys_color(int index);  // COLORREF
void fill_server_metrics(u64 psi);
// SHAREDINFO's DefWindowMsgs / DefWindowSpecMsgs (defwnd.cpp).
void fill_default_message_maps(u64 shared_info);
// user32's own resources, in the installed language (resource.cpp). A menu is {id, text}, id 0 a separator.
std::u16string user32_string(u32 id);
std::vector<std::pair<u32, std::u16string>> user32_menu(u32 id);
// An icon of user32.dll, BGRA, of the size that is nearest to the one asked for.
std::vector<u32> user32_icon(u32 id, i32& size);
void fill_message_box_strings(u64 psi);
void fill_server_brushes(u64 psi, const std::function<u64(u32)>& make_brush);

// The Win32 error of the calling thread (TEB->LastErrorValue), as win32k sets it.
inline void set_last_error(Call& c, u32 e) { *gp<u32>(c.th->teb + 0x68) = e; }

}  // namespace pn::win32k
