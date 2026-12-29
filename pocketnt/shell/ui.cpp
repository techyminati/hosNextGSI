#include "ui.hpp"

#include <objbase.h>

#include <shellapi.h>

#include <string>

#include "texts.hpp"

namespace ui {

static int g_dpi = 96;
static LOGFONTW g_base;

COLORREF kBar, kPanel, kBorder, kHover, kActive, kField, kText, kFaint, kAccent, kAlert;

// Programs, and Explorer's windows, have dark colours of their own for a Windows that is dark. They read it from here.
// Only a change is told to them: who sets it in the registry has it so until the app's theme is another one.
void keep_theme(const wchar_t *name) {
    static const wchar_t kThemes[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", kTold[] = L"ThemeForPrograms";
    wchar_t told[16] = L"";
    DWORD size = sizeof told;
    RegGetValueW(HKEY_CURRENT_USER, kKey, kTold, RRF_RT_REG_SZ, nullptr, told, &size);
    if (wcscmp(told, name)) {
        const DWORD light = wcscmp(name, L"dark") != 0;
        for (const wchar_t *v : {L"AppsUseLightTheme", L"SystemUsesLightTheme"}) RegSetKeyValueW(HKEY_CURRENT_USER, kThemes, v, REG_DWORD, &light, sizeof light);
        RegSetKeyValueW(HKEY_CURRENT_USER, kKey, kTold, REG_SZ, name, static_cast<DWORD>((wcslen(name) + 1) * sizeof(wchar_t)));
        SendNotifyMessageW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, reinterpret_cast<LPARAM>(L"ImmersiveColorSet"));
    }
    RegSetKeyValueW(HKEY_CURRENT_USER, kKey, L"Theme", REG_SZ, name, static_cast<DWORD>((wcslen(name) + 1) * sizeof(wchar_t)));
}

void load_theme() {
    wchar_t name[16] = L"";
    DWORD size = sizeof name;
    RegGetValueW(HKEY_CURRENT_USER, kKey, L"Theme", RRF_RT_REG_SZ, nullptr, name, &size);
    if (!wcscmp(name, L"light")) {
        kBar = RGB(243, 243, 243), kPanel = RGB(255, 255, 255), kBorder = RGB(200, 200, 200), kHover = RGB(229, 229, 229);
        kActive = RGB(212, 212, 212), kField = RGB(255, 255, 255), kText = RGB(27, 27, 27);
        kFaint = RGB(96, 96, 96), kAccent = RGB(0, 103, 192), kAlert = RGB(255, 208, 160);
    } else {
        kBar = RGB(28, 28, 28), kPanel = RGB(36, 36, 36), kBorder = RGB(66, 66, 66), kHover = RGB(56, 56, 56);
        kActive = RGB(66, 66, 66), kField = RGB(28, 28, 28), kText = RGB(242, 242, 242);
        kFaint = RGB(160, 160, 160), kAccent = RGB(76, 194, 255), kAlert = RGB(120, 66, 24);
    }
}

void init() {
    load_theme();
    g_dpi = static_cast<int>(GetDpiForSystem());
    NONCLIENTMETRICSW metrics{};
    metrics.cbSize = sizeof metrics;
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof metrics, &metrics, 0);
    g_base = metrics.lfMessageFont;
}

int px(int v) { return MulDiv(v, g_dpi, 96); }

static HFONT cached(int size, bool bold, bool symbol) {
    struct Entry { int size; bool bold, symbol; HFONT font; };
    static Entry all[16];
    static int count;
    for (int i = 0; i < count; i++)
        if (all[i].size == size && all[i].bold == bold && all[i].symbol == symbol) return all[i].font;
    LOGFONTW f = g_base;
    f.lfHeight = -px(size);
    f.lfWeight = bold ? FW_BOLD : FW_NORMAL;
    if (symbol) {
        f.lfCharSet = DEFAULT_CHARSET;
        lstrcpyW(f.lfFaceName, L"Segoe Fluent Icons");
    }
    HFONT made = CreateFontIndirectW(&f);
    if (count < 16) all[count++] = {size, bold, symbol, made};
    return made;
}

HFONT font(int size, bool bold) { return cached(size, bold, false); }
HFONT symbols(int size) { return cached(size, false, true); }

const wchar_t *word(Word w) {
    // Where Windows has the string, and what to say if it does not.
    static const struct { const wchar_t *file; UINT id; const wchar_t *fallback; } kFrom[] = {
        {L"Taskbar.dll", 578, L"Start"},
        {L"Taskbar.dll", 907, L"Type here to search"},
        {L"Taskbar.dll", 722, L"Run"},
        {L"Taskbar.dll", 6020, L"File Explorer"},
        {L"Taskbar.dll", 22001, L"Task Manager"},
        {L"Taskbar.dll", 857, L"Show desktop"},
        {L"Taskbar.dll", 868, L"Notification Center"},
        {L"Taskbar.dll", 20000, L"No new notifications"},
        {L"twinui.dll", 4602, L"Pinned"},
        {L"twinui.dll", 10207, L"Apps"},
        {L"shell32.dll", 51606, L"&Pin to Start"},
        {L"shell32.dll", 51609, L"U&npin from Start"},
        {L"shell32.dll", 13333, L"No items match your search."},
        {L"ShutdownUX.dll", 3013, L"Shut down"},
        {L"ShutdownUX.dll", 3016, L"Restart"},
        {L"Taskbar.dll", 602, L"Power"},
        {L"Taskbar.dll", 11100, L"Task Switching"},
        {L"sendmail.dll", 21, L"Desktop (create shortcut)"},
        {L"", 0, L"PocketNT menu"},
    };
    static std::wstring have[static_cast<int>(Word::Count)];
    std::wstring &s = have[static_cast<int>(w)];
    if (s.empty()) {
        const auto &from = kFrom[static_cast<int>(w)];
        wchar_t text[200];
        HMODULE m = LoadLibraryExW(from.file, nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        int n = m ? LoadStringW(m, from.id, text, 200) : 0;
        if (n > 0) CharUpperBuffW(text, 1);  // "pinned" in English
        s = n > 0 ? text : *from.file ? from.fallback : text_of(Text::Menu);
        if (m) FreeLibrary(m);
    }
    return s.c_str();
}

// The kernel tells the app, which asks Android's programs.
bool to_android(const wchar_t *verb, const wchar_t *what) {
    HANDLE h = CreateFileW(L"\\\\.\\PntAndroid", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::wstring text = std::wstring(verb) + L"\t" + what;
    DWORD got = 0;
    BOOL ok = DeviceIoControl(h, 0x222000, text.data(), static_cast<DWORD>(text.size() * sizeof(wchar_t)), nullptr, 0, &got, nullptr);
    const DWORD why = GetLastError();
    CloseHandle(h);
    SetLastError(why);
    return ok;
}

HWND popup(const wchar_t *name, WNDPROC proc, DWORD more_ex) {
    WNDCLASSEXW cls{};
    cls.cbSize = sizeof cls;
    cls.lpfnWndProc = proc;
    cls.hInstance = GetModuleHandleW(nullptr);
    cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    cls.lpszClassName = name;
    RegisterClassExW(&cls);
    return CreateWindowExW(WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST | more_ex, name, L"", WS_POPUP, 0, 0, 0, 0,
                           nullptr, nullptr, cls.hInstance, nullptr);
}

RECT work_area() {
    RECT r{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &r, 0);
    return r;
}

struct Command {
    std::wstring file, args;
};

void open(const wchar_t *file, const wchar_t *args) {
    auto *c = new Command{file, args ? args : L""};
    HANDLE t = CreateThread(nullptr, 0, [](void *p) -> DWORD {
        auto *c = static_cast<Command *>(p);
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof info;
        info.fMask = SEE_MASK_NOASYNC;
        info.lpFile = c->file.c_str();
        info.lpParameters = c->args.empty() ? nullptr : c->args.c_str();
        info.nShow = SW_SHOWNORMAL;
        ShellExecuteExW(&info);
        CoUninitialize();
        delete c;
        return 0;
    }, c, 0, nullptr);
    if (t) CloseHandle(t);
    else delete c;
}

void run_dialog(HWND owner) {
    // shell32's own dialog, which it exports without a name.
    using RunDialog = void(WINAPI *)(HWND, HICON, PCWSTR, PCWSTR, PCWSTR, UINT);
    FARPROC run = GetProcAddress(GetModuleHandleW(L"shell32.dll"), MAKEINTRESOURCEA(61));
    if (!run) return;
    HANDLE t = CreateThread(nullptr, 0, [](void *p) -> DWORD {
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        reinterpret_cast<RunDialog>(p)(nullptr, nullptr, nullptr, nullptr, nullptr, 0);
        CoUninitialize();
        return 0;
    }, reinterpret_cast<void *>(run), 0, nullptr);
    if (t) CloseHandle(t);
}

void end_session(bool restart) {
    HANDLE t = CreateThread(nullptr, 0, [](void *restart) -> DWORD {
        // A program that has something to save says no, and asks its user.
        HWND no = nullptr;
        EnumWindows([](HWND w, LPARAM p) -> BOOL {
            DWORD pid = 0;
            GetWindowThreadProcessId(w, &pid);
            if (pid == GetCurrentProcessId() || !IsWindowVisible(w)) return TRUE;
            DWORD_PTR yes = 1;
            // The answer may take as long as the user does; only a program that hangs is not waited for.
            if (!SendMessageTimeoutW(w, WM_QUERYENDSESSION, 0, 0, SMTO_ABORTIFHUNG, 24 * 3600 * 1000, &yes) || yes) return TRUE;
            *reinterpret_cast<HWND *>(p) = w;
            return FALSE;
        }, reinterpret_cast<LPARAM>(&no));
        if (no) SetForegroundWindow(no);
        EnumWindows([](HWND w, LPARAM go) -> BOOL {
            DWORD pid = 0;
            GetWindowThreadProcessId(w, &pid);
            DWORD_PTR done;
            if (pid != GetCurrentProcessId() && IsWindowVisible(w))
                SendMessageTimeoutW(w, WM_ENDSESSION, go, 0, SMTO_ABORTIFHUNG, 3000, &done);
            return TRUE;
        }, no == nullptr);
        if (no) return 0;
        using Shutdown = LONG(NTAPI *)(int);
        FARPROC end = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtShutdownSystem");
        if (end) reinterpret_cast<Shutdown>(reinterpret_cast<void *>(end))(restart ? 1 : 2);
        return 0;
    }, reinterpret_cast<void *>(static_cast<INT_PTR>(restart)), 0, nullptr);
    if (t) CloseHandle(t);
}

}