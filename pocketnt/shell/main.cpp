// PocketNT's shell: the desktop that shell32 provides, and a taskbar. The taskbar of Windows 11 is an
// app package that needs the whole app platform, and Explorer does not start as the shell without it.
#include "files.hpp"
#include "logon.hpp"
#include "native.hpp"
#include "startup.hpp"
#include "packages.hpp"
#include "programs.hpp"
#include "taskbar.hpp"
#include "viewer.hpp"
#include "wallpaper.hpp"

#include <objbase.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>

#include <algorithm>
#include <string>

// What shell32 asks of its host, as it calls it.
struct DeskTray : IUnknown {
    virtual UINT STDMETHODCALLTYPE AppBarGetState() = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTrayWindow(HWND *window) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetDesktopWindow(HWND window) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetVar(int var, DWORD value) = 0;
};

struct Tray final : DeskTray {
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void **out) override {
        *out = IsEqualIID(iid, IID_IUnknown) ? this : nullptr;
        return *out ? S_OK : E_NOINTERFACE;
    }
    // Lives as long as the process.
    ULONG STDMETHODCALLTYPE AddRef() override { return 2; }
    ULONG STDMETHODCALLTYPE Release() override { return 1; }
    UINT STDMETHODCALLTYPE AppBarGetState() override { return 0; }
    HRESULT STDMETHODCALLTYPE GetTrayWindow(HWND *window) override {
        *window = taskbar::window();
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetDesktopWindow(HWND window) override {
        taskbar::set_desktop(window);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetVar(int, DWORD) override { return S_OK; }
};

// To the desktop window; lParam: the taskbar is ready.
static constexpr UINT kTaskbarReady = WM_USER + 75;

// Also to it: the parts in wParam may load now.
static constexpr UINT kStartParts = WM_USER + 92;
static constexpr WPARAM kIcons = 2;  // 1 is a wallpaper, which would need the desktop compositor

static Tray g_tray;

// A new profile's folders get their desktop.ini, with the name in the language of Windows and the icon.
static void set_up_folders() {
    HANDLE t = CreateThread(nullptr, 0, [](void *) -> DWORD {
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        for (const KNOWNFOLDERID &id : {FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Pictures,
                                        FOLDERID_Music, FOLDERID_Videos}) {
            wchar_t *path = nullptr;
            if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &path)) &&
                GetFileAttributesW((std::wstring(path) + L"\\desktop.ini").c_str()) == INVALID_FILE_ATTRIBUTES) {
                CoTaskMemFree(path);
                path = nullptr;
                SHGetKnownFolderPath(id, KF_FLAG_CREATE | KF_FLAG_INIT, nullptr, &path);
            }
            CoTaskMemFree(path);
        }
        CoUninitialize();
        return 0;
    }, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
}

// run PATH: opens a file that came from Android, as a double click would.
static int run(const wchar_t *path) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof info;
    info.fMask = SEE_MASK_NOASYNC;
    info.lpFile = path;
    std::wstring folder(path);
    folder.resize(std::min(folder.rfind(L'\\') + 1, folder.size()));
    info.lpDirectory = folder.c_str();
    info.nShow = SW_SHOWNORMAL;
    BOOL ok = ShellExecuteExW(&info);
    CoUninitialize();
    return ok ? 0 : 1;
}

// user PATH: a program without an administrator's rights, as Windows starts everything until it is asked for more.
static int as_user(const wchar_t *path) {
    HANDLE mine = nullptr, less = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mine) ||
        !CreateRestrictedToken(mine, LUA_TOKEN, 0, nullptr, 0, nullptr, 0, nullptr, &less))
        return 1;
    std::wstring line = L"\"" + std::wstring(path) + L"\"", folder(path);
    folder.resize(std::min(folder.rfind(L'\\') + 1, folder.size()));
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessAsUserW(less, path, line.data(), nullptr, nullptr, FALSE, CREATE_NEW_CONSOLE, nullptr, folder.empty() ? nullptr : folder.c_str(), &si, &pi)) return 1;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

// start PATH: a program of the list in Android. The desktop starts it, as it does those chosen in Start: some need more than
// to be opened (programs::start). When Windows has just been started, the desktop is still to come.
static int start(const wchar_t *path) {
    COPYDATASTRUCT what{taskbar::kStartProgram, static_cast<DWORD>(wcslen(path) * sizeof(wchar_t)), const_cast<wchar_t *>(path)};
    for (int i = 0; i < 600; i++) {
        HWND bar = FindWindowW(L"Shell_TrayWnd", nullptr);
        if (bar && SendMessageW(bar, WM_COPYDATA, 0, reinterpret_cast<LPARAM>(&what))) return 0;
        Sleep(100);
    }
    return run(path);
}

// show PATH: its folder, with it selected.
static int show(const wchar_t *path) {
    const std::wstring what = L"/select,\"" + std::wstring(path) + L"\"";
    return reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr, nullptr, L"explorer.exe", what.c_str(), nullptr, SW_SHOWNORMAL)) > 32 ? 0 : 1;
}

// The desktop's own spacing of the icons is that for 96 DPI, whatever the DPI is. The list gets the right one, and
// each time the desktop sets it again.
static LRESULT CALLBACK spacing(HWND list, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
    const LRESULT done = DefSubclassProc(list, msg, wp, lp);
    if (msg != LVM_SETICONSPACING && msg != LVM_SETIMAGELIST && msg != LVM_SETVIEW && msg != WM_SETTINGCHANGE && msg != WM_SETFONT)
        return done;
    const LRESULT now = DefSubclassProc(list, LVM_GETITEMSPACING, FALSE, 0);
    const int cx = std::max<int>(LOWORD(now), ui::px(75)), cy = std::max<int>(HIWORD(now), ui::px(98));
    if (cx != LOWORD(now) || cy != HIWORD(now)) DefSubclassProc(list, LVM_SETICONSPACING, 0, MAKELONG(cx, cy));
    return done;
}

static int icon_at(HWND list, POINT at) {
    LVHITTESTINFO hit{};
    hit.pt = at;
    return static_cast<int>(DefSubclassProc(list, LVM_HITTEST, 0, reinterpret_cast<LPARAM>(&hit)));
}

static constexpr wchar_t kIconPlaces[] = L"Software\\PocketNT\\Icons";  // the name of each, and where it is at 96 DPI

static std::wstring icon_name(HWND list, int i) {
    wchar_t name[260] = L"";
    LVITEMW item{};
    item.pszText = name;
    item.cchTextMax = 260;
    DefSubclassProc(list, LVM_GETITEMTEXTW, i, reinterpret_cast<LPARAM>(&item));
    return name;
}

static void keep_places(HWND list) {
    RegDeleteKeyW(HKEY_CURRENT_USER, kIconPlaces);
    const int count = static_cast<int>(DefSubclassProc(list, LVM_GETITEMCOUNT, 0, 0));
    for (int i = 0; i < count; i++) {
        POINT at{};
        DefSubclassProc(list, LVM_GETITEMPOSITION, i, reinterpret_cast<LPARAM>(&at));
        const LONG kept[2] = {MulDiv(at.x, 96, ui::px(96)), MulDiv(at.y, 96, ui::px(96))};
        RegSetKeyValueW(HKEY_CURRENT_USER, kIconPlaces, icon_name(list, i).c_str(), REG_BINARY, kept, sizeof kept);
    }
}

static void put_back(HWND list) {
    RECT all;
    GetClientRect(list, &all);
    const int count = static_cast<int>(DefSubclassProc(list, LVM_GETITEMCOUNT, 0, 0));
    for (int i = 0; i < count; i++) {
        LONG kept[2];
        DWORD size = sizeof kept;
        if (RegGetValueW(HKEY_CURRENT_USER, kIconPlaces, icon_name(list, i).c_str(), RRF_RT_REG_BINARY, nullptr, kept, &size) || size != sizeof kept)
            continue;
        POINT at{ui::px(kept[0]), ui::px(kept[1])};
        if (at.x >= 0 && at.y >= 0 && at.x < all.right - ui::px(48) && at.y < all.bottom - ui::px(96))
            DefSubclassProc(list, LVM_SETITEMPOSITION32, i, reinterpret_cast<LPARAM>(&at));
    }
}

static constexpr UINT_PTR kPutBack = 0x504E55;

// Icons go where they are dragged, and are there again the next time. The whole drag happens within the message that the button is down. What is dropped on the
// desktop itself the shell leaves where it was, so those that are selected are moved here; the list puts them on its grid.
static LRESULT CALLBACK dragging(HWND list, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
    if (msg == WM_TIMER && wp == kPutBack) {  // once they are all there
        static int last;
        const int count = static_cast<int>(DefSubclassProc(list, LVM_GETITEMCOUNT, 0, 0));
        if (count && count == last) {
            KillTimer(list, kPutBack);
            put_back(list);
        }
        last = count;
        return 0;
    }
    // On a tablet the desktop was seen with names alone: the list had lost its pictures. It gets those back that it had.
    if (msg == WM_PAINT) {
        static IUnknown *pictures;
        auto *now = reinterpret_cast<IUnknown *>(DefSubclassProc(list, LVM_GETIMAGELIST, LVSIL_NORMAL, 0));
        if (now && now != pictures) {
            now->AddRef();
            if (pictures) pictures->Release();
            pictures = now;
        } else if (!now && pictures) {
            PostMessageW(list, LVM_SETIMAGELIST, LVSIL_NORMAL, reinterpret_cast<LPARAM>(pictures));
        }
    }
    if (msg != WM_LBUTTONDOWN) return DefSubclassProc(list, msg, wp, lp);
    const POINT from{static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp))};
    const int item = icon_at(list, from);
    POINT before{}, after{}, to{};
    if (item >= 0) DefSubclassProc(list, LVM_GETITEMPOSITION, item, reinterpret_cast<LPARAM>(&before));
    GetAsyncKeyState(VK_ESCAPE);  // from now on
    const LRESULT done = DefSubclassProc(list, msg, wp, lp);
    if (item < 0 || !IsWindow(list) || GetAsyncKeyState(VK_ESCAPE) || !GetCursorPos(&to) || WindowFromPoint(to) != list) return done;
    ScreenToClient(list, &to);
    const int dx = to.x - from.x, dy = to.y - from.y;
    if (std::abs(dx) < GetSystemMetrics(SM_CXDRAG) * 2 && std::abs(dy) < GetSystemMetrics(SM_CYDRAG) * 2) return done;
    DefSubclassProc(list, LVM_GETITEMPOSITION, item, reinterpret_cast<LPARAM>(&after));
    const int under = icon_at(list, to);
    if (after.x != before.x || after.y != before.y || (under >= 0 && under != item)) return done;  // moved, or given to another icon
    if (GetWindowLongW(list, GWL_STYLE) & LVS_AUTOARRANGE) return done;
    for (int i = -1; (i = static_cast<int>(DefSubclassProc(list, LVM_GETNEXTITEM, i, LVNI_SELECTED))) >= 0;) {
        POINT at{};
        DefSubclassProc(list, LVM_GETITEMPOSITION, i, reinterpret_cast<LPARAM>(&at));
        at.x += dx, at.y += dy;
        DefSubclassProc(list, LVM_SETITEMPOSITION32, i, reinterpret_cast<LPARAM>(&at));
    }
    keep_places(list);
    return done;
}

static void CALLBACK space_icons(HWND progman, UINT, UINT_PTR timer, DWORD) {
    HWND view = FindWindowExW(progman, nullptr, L"SHELLDLL_DefView", nullptr);
    HWND list = view ? FindWindowExW(view, nullptr, L"SysListView32", nullptr) : nullptr;
    if (!list) return;
    KillTimer(progman, timer);
    SetWindowSubclass(list, dragging, 2, 0);
    SetTimer(list, kPutBack, 400, nullptr);
    if (ui::px(96) == 96) return;
    SetWindowSubclass(list, spacing, 1, 0);
    SendMessageW(list, WM_SETTINGCHANGE, 0, 0);
    SendMessageW(list, LVM_ARRANGE, LVA_DEFAULT, 0);
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR line, int) {
    if (!wcscmp(line, L"logon")) return log_user_on();
    if (!wcscmp(line, L"native")) return native::run(true);
    if (!wcscmp(line, L"programs")) return programs::list_for_android();
    int count = 0;
    wchar_t **args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (args && count == 4 && !wcscmp(args[1], L"android")) return ui::to_android(args[2], args[3]) ? 0 : 1;  // open|share PATH
    if (args && count == 3 && !wcscmp(args[1], L"run")) return run(args[2]);
    if (args && count == 3 && !wcscmp(args[1], L"start")) return start(args[2]);
    if (args && count == 3 && !wcscmp(args[1], L"user")) return as_user(args[2]);
    if (args && count == 3 && !wcscmp(args[1], L"show")) return show(args[2]);
    if (args && count == 3 && !wcscmp(args[1], L"open")) return files::open(args[2]);
    if (args && count == 3 && !wcscmp(args[1], L"with")) return files::open_with(args[2]);
    if (args && count == 3 && !wcscmp(args[1], L"unpack")) return files::unpack(args[2]);
    if (args && count == 3 && !wcscmp(args[1], L"mount")) return files::mount(args[2]);  // a disc image
    if (args && count >= 3 && !wcscmp(args[1], L"msi")) return packages::install(args[2]);  // msi PATH, and what msiexec.exe takes
    if (args && count == 3 && !wcscmp(args[1], L"view")) return viewer::run(args[2]);
    if (args && count == 3 && !wcscmp(args[1], L"background")) return files::background(args[2]);
    if (args && count == 3 && !wcscmp(args[1], L"settings")) return files::settings(args[2]);
    // One shell per session: a second one's desktop would lie on top of all windows. Held until this process ends.
    CreateMutexW(nullptr, TRUE, L"Local\\PocketNT.Shell");
    const bool first = GetLastError() != ERROR_ALREADY_EXISTS;
    // edge PIXELS [dark|light]: how much of the left and the right is lost to the round corners of the screen, and the colours.
    if (args && (count == 3 || count == 4) && !wcscmp(args[1], L"edge")) {
        int edge = std::max(0, _wtoi(args[2]));
        if (count == 4) ui::keep_theme(args[3]);
        // One that starts at this moment has no taskbar yet.
        for (int i = 0; !first && i < 100 && !FindWindowW(L"Shell_TrayWnd", nullptr); ++i) Sleep(100);
        if (HWND bar = FindWindowW(L"Shell_TrayWnd", nullptr)) {
            SendMessageW(bar, taskbar::look_message(), edge, 0);
            return 0;
        }
        taskbar::set_edge(edge);
    }
    if (!first || GetShellWindow()) return 1;
    SetProcessDPIAware();
    if (FAILED(OleInitialize(nullptr))) return 2;

    using CreateDesktop = HANDLE(WINAPI *)(DeskTray *);
    using DesktopMessageLoop = BOOL(WINAPI *)(HANDLE);
    HMODULE shell = LoadLibraryW(L"shell32.dll");
    auto create = reinterpret_cast<CreateDesktop>(reinterpret_cast<void *>(GetProcAddress(shell, MAKEINTRESOURCEA(200))));
    auto loop = reinterpret_cast<DesktopMessageLoop>(reinterpret_cast<void *>(GetProcAddress(shell, MAKEINTRESOURCEA(201))));
    wallpaper::paint();
    if (!create || !loop || !taskbar::start()) return 3;
    HANDLE desktop = create(&g_tray);
    if (!desktop) return 4;
    // The desktop stays hidden until the taskbar says that it is there.
    if (HWND progman = taskbar::desktop()) {
        PostMessageW(progman, kStartParts, kIcons, 0);
        ShowWindow(progman, SW_SHOW);
        PostMessageW(progman, kTaskbarReady, 0, 1);
        SetTimer(progman, 0x504E54, 50, space_icons);
    }
    set_up_folders();
    native::start();
    startup::start();
    loop(desktop);
    OleUninitialize();
    return 0;
}
