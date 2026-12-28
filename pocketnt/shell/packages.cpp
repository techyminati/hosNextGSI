#include "packages.hpp"

#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <shlwapi.h>

#include <string>
#include <vector>

// A package can bring functions of its own, in DLLs that the Windows Installer runs in another process ("custom actions").
// Many packages for ARM64 and x64 have some in a 32-bit DLL, which cannot run without Windows' 32-bit part. Then the installer says that its service
// cannot be accessed, and gives up. With Node.js's that is a last step after everything is installed.
//
// WiX, which most such packages are made with, puts its DLL in once for each processor it uses, with the same functions. So
// the 64-bit one can do it. What only tells other programs after the installation is over is left out where there is none.
// The package stays as it is: the changes are a transform, a file with differences that the installer applies as it reads.
namespace packages {

namespace {

// The desktop is this program too, and need not load the installer.
HMODULE installer() {
    static const HMODULE m = LoadLibraryW(L"msi.dll");
    return m;
}
#define CALL(f) reinterpret_cast<decltype(&f)>(reinterpret_cast<void *>(GetProcAddress(installer(), #f)))

constexpr int kDll = 1, kKind = 0x3F;  // of a custom action's type: a function of a DLL in the package

struct Handle {
    MSIHANDLE h = 0;
    Handle() = default;
    ~Handle() { close(); }
    Handle(const Handle &) = delete;
    void close() {
        if (h) CALL(MsiCloseHandle)(h);
        h = 0;
    }
};

std::wstring text(MSIHANDLE record, UINT field) {
    DWORD n = 0;
    wchar_t none[1] = L"";
    if (CALL(MsiRecordGetStringW)(record, field, none, &n) != ERROR_MORE_DATA) return {};
    std::wstring s(++n, 0);
    if (CALL(MsiRecordGetStringW)(record, field, s.data(), &n) != ERROR_SUCCESS) return {};
    s.resize(n);
    return s;
}

bool run(MSIHANDLE db, const std::wstring &sql) {
    Handle view;
    return CALL(MsiDatabaseOpenViewW)(db, sql.c_str(), &view.h) == ERROR_SUCCESS &&
           CALL(MsiViewExecute)(view.h, 0) == ERROR_SUCCESS;
}

template <typename F>
void each(MSIHANDLE db, const wchar_t *sql, F f) {
    Handle view;
    if (CALL(MsiDatabaseOpenViewW)(db, sql, &view.h) != ERROR_SUCCESS || CALL(MsiViewExecute)(view.h, 0) != ERROR_SUCCESS) return;
    for (Handle row; CALL(MsiViewFetch)(view.h, &row.h) == ERROR_SUCCESS; row.close()) f(row.h);
}

struct Dll {
    std::wstring name;
    WORD machine = 0;  // 0: no program
};

// Its first bytes are enough to know the processor.
WORD machine_of(MSIHANDLE row, UINT field) {
    std::vector<char> b(4096);
    DWORD n = static_cast<DWORD>(b.size());
    if (CALL(MsiRecordReadStream)(row, field, b.data(), &n) != ERROR_SUCCESS || n < sizeof(IMAGE_DOS_HEADER)) return 0;
    IMAGE_DOS_HEADER dos;
    memcpy(&dos, b.data(), sizeof dos);
    DWORD sign;
    IMAGE_FILE_HEADER file;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 || dos.e_lfanew + sizeof sign + sizeof file > n) return 0;
    memcpy(&sign, b.data() + dos.e_lfanew, sizeof sign);
    memcpy(&file, b.data() + dos.e_lfanew + sizeof sign, sizeof file);
    return sign == IMAGE_NT_SIGNATURE ? file.Machine : 0;
}

struct Action {
    std::wstring name, dll;
};

// The same DLL for a processor whose programs run: WiX's names end in _X86, _X64 and _A64.
const Dll *twin(const std::vector<Dll> &dlls, const std::wstring &name) {
    if (name.size() < 5 || _wcsicmp(name.c_str() + name.size() - 4, L"_X86")) return nullptr;
    const std::wstring stem = name.substr(0, name.size() - 4);
    for (const auto &[end, machine] :
         {std::pair{L"_A64", IMAGE_FILE_MACHINE_ARM64}, std::pair{L"_X64", IMAGE_FILE_MACHINE_AMD64}})
        for (const Dll &d : dlls)
            if (d.name == stem + end && d.machine == machine) return &d;
    return nullptr;
}

// Makes the changes in db. false if there are none.
bool change(MSIHANDLE db) {
    std::vector<Dll> dlls;
    each(db, L"SELECT `Name`, `Data` FROM `Binary`", [&](MSIHANDLE row) { dlls.push_back({text(row, 1), machine_of(row, 2)}); });
    std::vector<Action> actions;
    each(db, L"SELECT `Action`, `Type`, `Source` FROM `CustomAction`", [&](MSIHANDLE row) {
        const int type = CALL(MsiRecordGetInteger)(row, 2);
        if (type == MSI_NULL_INTEGER || (type & kKind) != kDll) return;
        const std::wstring source = text(row, 3);
        for (const Dll &d : dlls)
            if (d.name == source && d.machine == IMAGE_FILE_MACHINE_I386) actions.push_back({text(row, 1), source});
    });
    int over = 0;
    each(db, L"SELECT `Sequence` FROM `InstallExecuteSequence` WHERE `Action` = 'InstallFinalize'",
         [&](MSIHANDLE row) { over = CALL(MsiRecordGetInteger)(row, 1); });
    bool any = false;
    for (const Action &a : actions) {
        if (a.name.find(L'\'') != std::wstring::npos) continue;  // SQL here has no way to write it, and no name may have it
        if (const Dll *d = twin(dlls, a.dll))
            any |= run(db, L"UPDATE `CustomAction` SET `Source` = '" + d->name + L"' WHERE `Action` = '" + a.name + L"'");
        else if (over > 0) {
            int at = 0;
            const std::wstring where = L"FROM `InstallExecuteSequence` WHERE `Action` = '" + a.name + L"'";
            each(db, (L"SELECT `Sequence` " + where).c_str(), [&](MSIHANDLE row) { at = CALL(MsiRecordGetInteger)(row, 1); });
            if (at > over) any |= run(db, L"DELETE " + where);
        }
    }
    return any;
}

// The path of the transform, empty if the package needs none or it cannot be made: then the installer has its own say.
std::wstring transform(const wchar_t *msi) {
    wchar_t folder[MAX_PATH], copy[MAX_PATH], out[MAX_PATH];
    ExpandEnvironmentStringsW(L"%SystemRoot%\\SysWOW64\\ntdll.dll", folder, MAX_PATH);
    if (PathFileExistsW(folder) || !installer()) return {};  // with the 32-bit part all of the package can run
    if (!GetTempPathW(MAX_PATH, folder)) return {};
    if (!GetTempFileNameW(folder, L"msi", 0, copy) || !GetTempFileNameW(folder, L"mst", 0, out)) return {};
    bool made = false;
    {
        Handle before, after;
        // With a name for the result, the package itself is only read.
        if (CALL(MsiOpenDatabaseW)(msi, MSIDBOPEN_READONLY, &before.h) == ERROR_SUCCESS &&
            CALL(MsiOpenDatabaseW)(msi, copy, &after.h) == ERROR_SUCCESS)
            made = change(after.h) && CALL(MsiDatabaseCommit)(after.h) == ERROR_SUCCESS &&
                   CALL(MsiDatabaseGenerateTransformW)(after.h, before.h, out, 0, 0) == ERROR_SUCCESS &&
                   CALL(MsiCreateTransformSummaryInfoW)(after.h, before.h, out, 0, 0) == ERROR_SUCCESS;
    }
    DeleteFileW(copy);
    if (!made) DeleteFileW(out);
    return made ? out : L"";
}

}  // namespace

int install(const wchar_t *msi) {
    const std::wstring changes = transform(msi);
    wchar_t exe[MAX_PATH];
    ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\msiexec.exe", exe, MAX_PATH);
    // Many packages have the dialogs of the WiX Toolset. The check of the folder in them is a library for 32-bit programs, also in
    // packages for x64 and ARM64, so no folder would be right. The property is WiX's own way to do without.
    std::wstring line = std::wstring(L"\"") + exe + L"\" /i \"" + msi + L"\" WIXUI_DONTVALIDATEPATH=1";
    if (!changes.empty()) line += L" TRANSFORMS=\"" + changes + L"\"";
    // What came after the package goes on to the installer, such as /qn.
    line += L" ";
    line += PathGetArgsW(PathGetArgsW(PathGetArgsW(GetCommandLineW())));
    STARTUPINFOW with{};
    with.cb = sizeof with;
    PROCESS_INFORMATION is{};
    DWORD code = 1;
    if (CreateProcessW(exe, line.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &with, &is)) {
        WaitForSingleObject(is.hProcess, INFINITE);
        GetExitCodeProcess(is.hProcess, &code);
        CloseHandle(is.hThread);
        CloseHandle(is.hProcess);
    }
    if (!changes.empty()) DeleteFileW(changes.c_str());
    return static_cast<int>(code);
}

}  // namespace packages
