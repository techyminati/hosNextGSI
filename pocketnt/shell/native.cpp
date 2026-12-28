#include "native.hpp"
#include <psapi.h>
#include <algorithm>
#include <string>

namespace native {

// What PowerShell, the management console, Windows Forms and WPF load, a library after those it needs.
static const wchar_t *const kLibraries[] = {
    L"mscorlib", L"System", L"System.Core", L"System.Configuration", L"System.Xml", L"System.Numerics", L"System.Management",
    L"System.DirectoryServices", L"System.Security", L"System.Transactions", L"System.Data", L"System.Configuration.Install", L"System.Drawing",
    L"System.Dynamic", L"Microsoft.CSharp", L"System.Management.Automation", L"Microsoft.Management.Infrastructure.Native",
    L"Microsoft.Management.Infrastructure", L"Microsoft.PowerShell.Security", L"Microsoft.PowerShell.ConsoleHost",
    L"Microsoft.PowerShell.Commands.Management", L"Microsoft.PowerShell.Commands.Utility", L"Microsoft.PowerShell.Commands.Diagnostics",
    L"System.Windows.Forms", L"System.Xaml", L"WindowsBase", L"UIAutomationTypes", L"UIAutomationProvider", L"PresentationCore",
    L"PresentationFramework", L"PresentationFramework.Aero2", L"EventViewer",
};
static const wchar_t *const kKey = L"Software\\PocketNT";
static const DWORD kList = 1;  // goes up with the list

static std::wstring windows() {
    wchar_t s[MAX_PATH];
    GetWindowsDirectoryW(s, MAX_PATH);
    return s;
}
static std::wstring framework(const wchar_t *kind) { return windows() + L"\\Microsoft.NET\\" + kind + L"\\v4.0.30319"; }

// The full name of a library, from its folder: ...\GAC_MSIL\Name\v4.0_<version>_<culture>_<key>
static std::wstring full_name(const wchar_t *name) {
    for (const wchar_t *cache : {L"GAC_Arm64", L"GAC_64", L"GAC_MSIL"}) {
        WIN32_FIND_DATAW f;
        HANDLE h = FindFirstFileW((windows() + L"\\Microsoft.NET\\assembly\\" + cache + L"\\" + name + L"\\v4.0_*").c_str(), &f);
        if (h == INVALID_HANDLE_VALUE) continue;
        FindClose(h);
        const std::wstring s = f.cFileName + 5;
        const size_t a = s.find(L'_'), b = s.rfind(L'_');
        if (a == s.npos || b <= a) continue;
        return std::wstring(name) + L", Version=" + s.substr(0, a) + L", Culture=neutral, PublicKeyToken=" + s.substr(b + 1);
    }
    return {};
}

static DWORD done() {
    DWORD v = 0, size = sizeof v;
    RegGetValueW(HKEY_LOCAL_MACHINE, kKey, L"NativeImages", RRF_RT_REG_DWORD, nullptr, &v, &size);
    return v;
}

// Android ends Windows when all apps together have more than 32 processes. The compiler takes two or three, and waits while
// programs need the room.
static void wait_for_room() {
    DWORD ids[128], bytes = 0;
    while (EnumProcesses(ids, sizeof ids, &bytes) && bytes / sizeof *ids > 14) Sleep(10000);
}

int run(bool all) {
    const std::wstring net = framework(L"FrameworkArm64"), ngen = net + L"\\ngen.exe";
    if ((!all && done() >= kList) || GetFileAttributesW(ngen.c_str()) == INVALID_FILE_ATTRIBUTES) return 0;
    ULARGE_INTEGER room;
    if (!GetDiskFreeSpaceExW(windows().c_str(), &room, nullptr, nullptr) || room.QuadPart < 1ull << 30) return 1;
    // The registry has ngen's own type library where Windows keeps .NET for x64.
    const std::wstring x64 = framework(L"Framework64");
    for (const wchar_t *name : {L"\\mscoree.tlb", L"\\mscorlib.tlb"}) CopyFileW((net + name).c_str(), (x64 + name).c_str(), TRUE);
    int failed = 0;
    DWORD ready = 0, size = sizeof ready;  // a session may end before all are done
    RegGetValueW(HKEY_LOCAL_MACHINE, kKey, L"NativeImagesReady", RRF_RT_REG_DWORD, nullptr, &ready, &size);
    for (DWORD i = all ? 0 : ready; i < ARRAYSIZE(kLibraries); ++i) {
        const wchar_t *name = kLibraries[i];
        if (!all) wait_for_room();
        const std::wstring full = full_name(name);
        if (full.empty()) continue;
        std::wstring line = L"\"" + ngen + L"\" install \"" + full + L"\" /nodependencies /silent /nologo";
        STARTUPINFOW si{};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(ngen.c_str(), line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW | IDLE_PRIORITY_CLASS, nullptr, nullptr, &si, &pi)) return 1;
        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        failed += code != 0;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        const DWORD next = i + 1;
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, kKey, L"NativeImagesReady", REG_DWORD, &next, sizeof next);
    }
    // What failed now would fail again.
    RegSetKeyValueW(HKEY_LOCAL_MACHINE, kKey, L"NativeImages", REG_DWORD, &kList, sizeof kList);
    return failed;
}

void start() {
    if (done() >= kList) return;
    HANDLE t = CreateThread(nullptr, 0, [](void *) -> DWORD {
        Sleep(20000);  // the user has something in mind
        return static_cast<DWORD>(run(false));
    }, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
}

}  // namespace native
