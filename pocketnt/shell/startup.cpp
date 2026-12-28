#include "startup.hpp"
#include <psapi.h>
#include <shlwapi.h>
#include <string>

namespace startup {

static const wchar_t *const kExplorer = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\";

// Android ends Windows when all apps together have more than 32 processes, so what starts by itself leaves room. Right after
// the start there are more services than later.
static bool room() {
    for (int i = 0; i < 20; ++i, Sleep(2000)) {
        DWORD ids[128], bytes = 0, there = 0;
        if (!EnumProcesses(ids, sizeof ids, &bytes)) return false;
        for (DWORD k = 0; k < bytes / sizeof *ids; ++k) there += ids[k] > 64;  // below are those that only have a name here
        if (there < 18) return true;
    }
    return false;
}

// Task Manager's Startup page turns a program off with an odd number at the start of its value.
static bool turned_off(HKEY root, const wchar_t *list, const wchar_t *name) {
    BYTE v[64];
    DWORD size = sizeof v;
    return !RegGetValueW(root, (std::wstring(kExplorer) + list).c_str(), name, RRF_RT_REG_BINARY, nullptr, v, &size) && size && (v[0] & 1);
}

// What comes with Windows wants to update, install or watch what is not here.
static bool of_windows(const std::wstring &line) {
    wchar_t dir[MAX_PATH];
    GetWindowsDirectoryW(dir, MAX_PATH);
    return StrStrIW(line.c_str(), dir) || StrStrIW(line.c_str(), L"\\Microsoft\\Edge") || StrStrIW(line.c_str(), L"OneDrive");
}

static void run_list(HKEY root, REGSAM view, const wchar_t *approved) {
    HKEY key;
    if (RegOpenKeyExW(root, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_READ | view, &key)) return;
    for (DWORD i = 0;; ++i) {
        wchar_t name[256], value[2048], line[4096];
        DWORD n = 256, size = sizeof value - sizeof *value, type = 0;
        const LSTATUS s = RegEnumValueW(key, i, name, &n, nullptr, &type, reinterpret_cast<BYTE *>(value), &size);
        if (s == ERROR_MORE_DATA) continue;
        if (s) break;
        value[size / sizeof *value] = 0;
        if ((type != REG_SZ && type != REG_EXPAND_SZ) || !value[0]) continue;
        if (!ExpandEnvironmentStringsW(value, line, 4096) || of_windows(line) || turned_off(root, approved, name)) continue;
        if (!room()) break;
        STARTUPINFOW si{};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi;
        if (!CreateProcessW(nullptr, line, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) continue;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        Sleep(500);
    }
    RegCloseKey(key);
}

void start() {
    HANDLE t = CreateThread(nullptr, 0, [](void *) -> DWORD {
        Sleep(2000);  // the desktop first
        run_list(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, L"Run");
        run_list(HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, L"Run32");
        run_list(HKEY_CURRENT_USER, 0, L"Run");
        return 0;
    }, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
}

}  // namespace startup
