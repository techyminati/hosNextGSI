#include "programs.hpp"

#include <objbase.h>

#include <shellapi.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shlwapi.h>

#include <algorithm>

namespace programs {

static constexpr wchar_t kPins[] = L"Pinned";

// Windows has no shortcuts for these: they are apps of the Store there, or found by searching.
static const wchar_t *const kMore[] = {L"notepad.exe", L"winver.exe", L"msinfo32.exe",
                                       L"%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe"};

// These start and then fail: they need XAML windows, or services of Windows that do not run here
// (docs/roadmap.md).
static const wchar_t *const kNotYet[] = {
    L"taskschd.msc", L"wf.msc", L"printmanagement.msc",
    L"psr.exe", L"osk.exe", L"magnify.exe", L"narrator.exe", L"livecaptions.exe", L"voiceaccess.exe",
    L"recoverydrive.exe", L"dfrgui.exe",
};

static std::wstring system_file(const wchar_t *name) {
    wchar_t dir[MAX_PATH];
    if (*name == L'%') return ExpandEnvironmentStringsW(name, dir, MAX_PATH) ? dir : L"";
    GetSystemDirectoryW(dir, MAX_PATH);
    return std::wstring(dir) + L"\\" + name;
}

static bool same(const std::wstring &a, const std::wstring &b) { return lstrcmpiW(a.c_str(), b.c_str()) == 0; }

// Whether what a shortcut opens is there: the root does not have every program of Windows.
static bool leads_somewhere(const std::wstring &path, std::wstring &target, std::wstring &place) {
    IShellLinkW *link = nullptr;
    IPersistFile *file = nullptr;
    bool ok = true;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void **>(&link)))) {
        wchar_t raw[MAX_PATH] = L"", full[MAX_PATH] = L"";
        if (SUCCEEDED(link->QueryInterface(IID_IPersistFile, reinterpret_cast<void **>(&file))) &&
            SUCCEEDED(file->Load(path.c_str(), STGM_READ)) &&
            link->GetPath(raw, MAX_PATH, nullptr, SLGP_RAWPATH) == S_OK && raw[0]) {
            ExpandEnvironmentStringsW(raw, full, MAX_PATH);
            ok = GetFileAttributesW(full) != INVALID_FILE_ATTRIBUTES;
            for (const wchar_t *name : kNotYet) ok &= lstrcmpiW(PathFindFileNameW(full), name) != 0;
            target = full;
        } else if (PIDLIST_ABSOLUTE id = nullptr; SUCCEEDED(link->GetIDList(&id)) && id) {
            wchar_t *name = nullptr;
            if (SUCCEEDED(SHGetNameFromIDList(id, SIGDN_DESKTOPABSOLUTEPARSING, &name))) place = name;
            CoTaskMemFree(name);
            CoTaskMemFree(id);
        }
        // Some start a program for another processor, by way of cmd.
        wchar_t args[512] = L"";
        if (SUCCEEDED(link->GetArguments(args, ARRAYSIZE(args))) && StrStrIW(args, L"/machine ")) ok = false;
        if (file) file->Release();
        link->Release();
    }
    return ok;
}

std::wstring description(const std::wstring &path) {
    DWORD none, size = GetFileVersionInfoSizeW(path.c_str(), &none);
    std::vector<BYTE> data(size);
    if (!size || !GetFileVersionInfoW(path.c_str(), 0, size, data.data())) return {};
    struct { WORD language, page; } *t;
    UINT n;
    if (!VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<void **>(&t), &n) || n < sizeof *t) return {};
    wchar_t name[64], *text;
    wsprintfW(name, L"\\StringFileInfo\\%04x%04x\\FileDescription", t->language, t->page);
    return VerQueryValueW(data.data(), name, reinterpret_cast<void **>(&text), &n) && n ? text : L"";
}

// The name a folder's desktop.ini gives one of its files, in the language of Windows.
static std::wstring translated(const std::wstring &dir, const wchar_t *file) {
    wchar_t from[MAX_PATH], name[128];
    if (!GetPrivateProfileStringW(L"LocalizedFileNames", file, L"", from, MAX_PATH, (dir + L"\\desktop.ini").c_str())) return {};
    return SUCCEEDED(SHLoadIndirectString(from, name, 128, nullptr)) ? name : L"";
}

// Without the arrow that marks a shortcut.
static HICON icon_of(const std::wstring &path) {
    SHFILEINFOW info{};
    auto list = reinterpret_cast<HIMAGELIST>(SHGetFileInfoW(path.c_str(), 0, &info, sizeof info, SHGFI_SYSICONINDEX | SHGFI_LARGEICON));
    return list ? ImageList_GetIcon(list, info.iIcon, ILD_NORMAL) : nullptr;
}

static std::wstring stem(const std::wstring &path) {
    std::wstring name = PathFindFileNameW(path.c_str());
    return name.substr(0, name.rfind(L'.'));
}

static void add(std::vector<Program> &all, const std::wstring &path, std::wstring name, const std::wstring &target, const std::wstring &place) {
    if (name.empty()) {
        SHFILEINFOW info{};
        SHGetFileInfoW(path.c_str(), 0, &info, sizeof info, SHGFI_DISPLAYNAME);
        name = info.szDisplayName;
    }
    for (const Program &p : all)
        if (same(p.name, name)) return;
    all.push_back({name, path, icon_of(path), place, stem(path) + L" " + stem(target), target});
}

static void look_in(std::vector<Program> &all, std::vector<std::wstring> &targets, const std::wstring &dir, int depth) {
    WIN32_FIND_DATAW f;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &f);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = f.cFileName, path = dir + L"\\" + name, target, place;
        if (f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (name[0] != L'.' && depth < 4 && !same(name, L"Startup")) look_in(all, targets, path, depth + 1);
        } else if (name.size() > 4 && same(name.substr(name.size() - 4), L".lnk") && leads_somewhere(path, target, place)) {
            add(all, path, translated(dir, f.cFileName), target, place);
            targets.push_back(target);
        }
    } while (FindNextFileW(h, &f));
    FindClose(h);
}

std::vector<Program> *find() {
    auto *all = new std::vector<Program>;
    std::vector<std::wstring> targets;
    for (int folder : {CSIDL_COMMON_PROGRAMS, CSIDL_PROGRAMS}) {
        wchar_t dir[MAX_PATH];
        if (SHGetFolderPathW(nullptr, folder, nullptr, 0, dir) == S_OK) look_in(*all, targets, dir, 0);
    }
    for (const wchar_t *name : kMore) {
        std::wstring path = system_file(name);
        bool have = GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES;
        for (const std::wstring &t : targets) have |= same(t, path);
        if (!have) add(*all, path, description(path), path, L"");
    }
    std::sort(all->begin(), all->end(), [](const Program &a, const Program &b) {
        return CompareStringEx(LOCALE_NAME_USER_DEFAULT, NORM_IGNORECASE, a.name.c_str(), -1, b.name.c_str(), -1, nullptr,
                               nullptr, 0) == CSTR_LESS_THAN;
    });
    return all;
}

// Windows leaves opening these to Explorer's desktop, which does not run here. Explorer's windows do.
void start(const Program &p) {
    static const wchar_t kRun[] = L"::{2559A1F3-21D7-11D4-BDAF-00C04F60B9F0}", kControlPanel[] = L"::{26EE0668-A00A-44D7-9371-BEB064C98683}";
    if (same(p.place, kRun)) return ui::run_dialog(nullptr);
    if (same(p.place, kControlPanel)) return ui::open(L"explorer.exe", (std::wstring(L"shell:") + kControlPanel).c_str());
    if (same(stem(p.path), L"Administrative Tools")) return ui::open(L"explorer.exe", L"\"shell:Common Administrative Tools\"");
    ui::open(p.path.c_str());
}

static std::string utf8(const std::wstring &s) {
    std::string out(WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), static_cast<int>(out.size()), nullptr, nullptr);
    return out;
}

// "<size> <hex>" as the host sends a window's icon, eight digits a pixel; "0 " without one.
static std::string pixels_of(HICON icon) {
    ICONINFO info{};
    if (!icon || !GetIconInfo(icon, &info)) return "0 ";
    BITMAP b{};
    std::string out = "0 ";
    if (info.hbmColor && GetObjectW(info.hbmColor, sizeof b, &b) && b.bmWidth > 0 && b.bmWidth == b.bmHeight && b.bmWidth <= 256) {
        const int n = b.bmWidth;
        BITMAPINFO want{};
        want.bmiHeader = {sizeof want.bmiHeader, n, -n, 1, 32, BI_RGB, 0, 0, 0, 0, 0};
        std::vector<DWORD> color(size_t(n) * n), mask(size_t(n) * n);
        HDC dc = GetDC(nullptr);
        if (GetDIBits(dc, info.hbmColor, 0, n, color.data(), &want, DIB_RGB_COLORS)) {
            // Old icons have no alpha, but a mask of what is not drawn.
            if (std::none_of(color.begin(), color.end(), [](DWORD c) { return c >> 24; })) {
                if (!GetDIBits(dc, info.hbmMask, 0, n, mask.data(), &want, DIB_RGB_COLORS)) std::fill(mask.begin(), mask.end(), 0);
                for (size_t i = 0; i < color.size(); ++i) color[i] = mask[i] & 0xFFFFFF ? 0 : color[i] | 0xFF000000;
            }
            static const char kHex[] = "0123456789abcdef";
            out = std::to_string(n) + " ";
            for (DWORD c : color)
                for (int shift = 28; shift >= 0; shift -= 4) out += kHex[c >> shift & 15];
        }
        ReleaseDC(nullptr, dc);
    }
    if (info.hbmColor) DeleteObject(info.hbmColor);
    if (info.hbmMask) DeleteObject(info.hbmMask);
    return out;
}

// A line for each: what to open, the program behind it, the name, the icon, its place among the pinned ones or 0; with tabs between. Places of the shell
// are left out: they are no programs, and have no window of their own to wait for.
int list_for_android() {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    std::vector<Program> *all = find();
    const std::vector<std::wstring> pinned = pins();
    std::string text = "1\n";  // the format
    for (const Program &p : *all) {
        if (!p.place.empty() || p.target.empty()) continue;
        std::wstring name = p.name;
        std::replace_if(name.begin(), name.end(), [](wchar_t c) { return c < L' '; }, L' ');
        text += utf8(p.path) + "\t" + utf8(p.target) + "\t" + utf8(name) + "\t" + pixels_of(p.icon);
        const auto pin = std::find_if(pinned.begin(), pinned.end(), [&](const std::wstring &path) { return same(path, p.path); });
        text += "\t" + std::to_string(pin == pinned.end() ? 0 : pin - pinned.begin() + 1) + "\n";
    }
    CoUninitialize();
    wchar_t dir[MAX_PATH];
    if (!ExpandEnvironmentStringsW(L"%ProgramData%\\PocketNT", dir, MAX_PATH)) return 1;
    CreateDirectoryW(dir, nullptr);
    const std::wstring to = std::wstring(dir) + L"\\programs.txt", part = to + L".new";
    HANDLE f = CreateFileW(part.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return 1;
    DWORD done = 0;
    const bool ok = WriteFile(f, text.data(), static_cast<DWORD>(text.size()), &done, nullptr) && done == text.size();
    CloseHandle(f);
    // The app may read the old one meanwhile: it never sees half a list.
    return ok && MoveFileExW(part.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING) ? 0 : 1;
}

std::vector<std::wstring> pins() {
    std::vector<std::wstring> out;
    DWORD size = 0;
    if (RegGetValueW(HKEY_CURRENT_USER, ui::kKey, kPins, RRF_RT_REG_MULTI_SZ, nullptr, nullptr, &size) == ERROR_SUCCESS) {
        std::vector<wchar_t> data(size / 2 + 2);
        RegGetValueW(HKEY_CURRENT_USER, ui::kKey, kPins, RRF_RT_REG_MULTI_SZ, nullptr, data.data(), &size);
        for (const wchar_t *p = data.data(); *p; p += lstrlenW(p) + 1) out.push_back(p);
        return out;
    }
    // Nothing chosen yet.
    wchar_t mine[MAX_PATH] = L"", every[MAX_PATH] = L"";
    SHGetFolderPathW(nullptr, CSIDL_PROGRAMS, nullptr, 0, mine);
    SHGetFolderPathW(nullptr, CSIDL_COMMON_PROGRAMS, nullptr, 0, every);
    out.push_back(std::wstring(mine) + L"\\File Explorer.lnk");
    out.push_back(system_file(L"notepad.exe"));
    out.push_back(std::wstring(mine) + L"\\System Tools\\Command Prompt.lnk");
    out.push_back(std::wstring(every) + L"\\System Tools\\Task Manager.lnk");
    out.push_back(std::wstring(every) + L"\\Administrative Tools\\Registry Editor.lnk");
    out.push_back(std::wstring(every) + L"\\Accessories\\System Tools\\Character Map.lnk");
    return out;
}

void set_pins(const std::vector<std::wstring> &paths) {
    std::wstring all;
    for (const std::wstring &p : paths) all += p + L'\0';
    all += L'\0';
    RegSetKeyValueW(HKEY_CURRENT_USER, ui::kKey, kPins, REG_MULTI_SZ, all.data(), static_cast<DWORD>(all.size() * 2));
}

}
