// pntsxs.dll: the cache of shared assemblies, which installers put DLLs such as those of Visual C++ 2005 and
// 2008 into.
//
// Windows' sxs.dll hands an assembly to the servicing service, TrustedInstaller, which works on the component store
// Windows itself is made of. There is neither here. This keeps the assemblies in files alone, and the kernel
// reads them there (kernel/src/sxs.cpp):
//
//   WinSxS\Manifests\<assembly>.manifest
//   WinSxS\<assembly>\<its files>
//
// where <assembly> is processor_name_token_version_language. All else sxs.dll exports is passed on to it (pntsxs.def).
#include <windows.h>

#include <objbase.h>
#include <shlwapi.h>
#include <winsxs.h>

#include <atomic>
#include <string>
#include <vector>

// sxs.dll's own interfaces, which are documented but in no header.
struct IAssemblyCacheItem : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE CreateStream(DWORD flags, LPCWSTR name, DWORD format, DWORD format_flags, IStream** out, ULARGE_INTEGER* most) = 0;
    virtual HRESULT STDMETHODCALLTYPE Commit(DWORD flags, ULONG* disposition) = 0;
    virtual HRESULT STDMETHODCALLTYPE AbortItem() = 0;
};
struct IAssemblyCache : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE UninstallAssembly(DWORD flags, LPCWSTR name, const FUSION_INSTALL_REFERENCE* by, ULONG* disposition) = 0;
    virtual HRESULT STDMETHODCALLTYPE QueryAssemblyInfo(DWORD flags, LPCWSTR name, ASSEMBLY_INFO* info) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateAssemblyCacheItem(DWORD flags, void* reserved, IAssemblyCacheItem** out, LPCWSTR name) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateAssemblyScavenger(IUnknown** out) = 0;
    virtual HRESULT STDMETHODCALLTYPE InstallAssembly(DWORD flags, LPCWSTR manifest, const FUSION_INSTALL_REFERENCE* by) = 0;
};

namespace {

constexpr GUID kCache = {0xE707DCDE, 0xD1CD, 0x11D2, {0xBA, 0xB9, 0x00, 0xC0, 0x4F, 0x8E, 0xCE, 0xAE}};
constexpr GUID kItem = {0x9E3AAEB4, 0xD1CD, 0x11D2, {0xBA, 0xB9, 0x00, 0xC0, 0x4F, 0x8E, 0xCE, 0xAE}};
constexpr ULONG kInstalled = 1, kAlreadyInstalled = 3;                 // what became of an item
constexpr ULONG kUninstalled = 1, kInUse = 2, kAlreadyUninstalled = 3;  // and of an assembly to be removed

HRESULT last_error() {
    const DWORD e = GetLastError();
    return e ? HRESULT_FROM_WIN32(e) : E_FAIL;
}

std::wstring store() {
    wchar_t windows[MAX_PATH];
    const UINT n = GetSystemWindowsDirectoryW(windows, MAX_PATH);
    return std::wstring(windows, n) + L"\\WinSxS\\";
}

bool space(wchar_t c) { return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n'; }

// The value of key="value" in an element of a manifest, or in an assembly's name as programs write it:
// Name,version="1.0.0.0",type="win32".
std::wstring value(const std::wstring& text, const std::wstring& key) {
    for (size_t at = 0; (at = text.find(key, at)) != std::wstring::npos; at += key.size()) {
        if (!at || (!space(text[at - 1]) && text[at - 1] != L',')) continue;
        size_t p = at + key.size();
        while (p < text.size() && space(text[p])) ++p;
        if (p >= text.size() || text[p] != L'=') continue;
        for (++p; p < text.size() && space(text[p]);) ++p;
        if (p >= text.size() || (text[p] != L'"' && text[p] != L'\'')) continue;
        const size_t close = text.find(text[p], p + 1);
        return close == std::wstring::npos ? L"" : text.substr(p + 1, close - p - 1);
    }
    return {};
}

// The elements <name ...> of a manifest, from the name to the bracket. They may have a prefix: <asmv3:name ...>.
std::vector<std::wstring> elements(const std::wstring& xml, const std::wstring& name) {
    std::vector<std::wstring> out;
    for (size_t at = 0; (at = xml.find(name, at)) != std::wstring::npos;) {
        const size_t from = at;
        at += name.size();
        if (!from || (xml[from - 1] != L'<' && xml[from - 1] != L':') || at >= xml.size() || !space(xml[at])) continue;
        const size_t open = xml.rfind(L'<', from), end = xml.find(L'>', at);
        if (end == std::wstring::npos) break;
        if (open == std::wstring::npos || xml[open + 1] == L'/' || xml.find_first_of(L" \t\r\n", open) < from) continue;
        out.push_back(xml.substr(from, end - from));
    }
    return out;
}

// A path that stays below the directory it is put after.
bool below(const std::wstring& name) {
    return !name.empty() && name[0] != L'\\' && name[0] != L'/' && name.find(L':') == std::wstring::npos && name.find(L"..") == std::wstring::npos;
}

// The name of an assembly's directory; empty for one that lacks what makes it one.
std::wstring directory_name(std::wstring name, const std::wstring& rest) {
    const std::wstring version = value(rest, L"version"), processor = value(rest, L"processorArchitecture");
    std::wstring token = value(rest, L"publicKeyToken"), language = value(rest, L"language");
    if (name.empty() || version.empty() || processor.empty()) return {};
    if (token.empty()) token = L"none";
    if (language.empty() || language == L"*") language = L"none";
    std::wstring out = processor + L"_" + name + L"_" + token + L"_" + version + L"_" + language;
    CharLowerBuffW(out.data(), static_cast<DWORD>(out.size()));
    return out.find_first_of(L"\\/") == std::wstring::npos && below(out) ? out : std::wstring();
}
std::wstring directory_of_name(LPCWSTR text) {
    if (!text) return {};
    const std::wstring s = text;
    return directory_name(s.substr(0, s.find(L',')), s);
}

bool read_manifest(const std::wstring& path, std::wstring& out) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    std::string bytes;
    DWORD got = 0;
    bool ok = GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart < (16 << 20);
    if (ok) {
        bytes.resize(static_cast<size_t>(size.QuadPart));
        ok = ReadFile(f, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr) && got == bytes.size();
    }
    CloseHandle(f);
    if (!ok) return false;
    out.resize(bytes.size());
    out.resize(MultiByteToWideChar(CP_UTF8, 0, bytes.data(), static_cast<int>(bytes.size()), out.data(), static_cast<int>(out.size())));
    return true;
}

void make_directories(const std::wstring& path) {  // the ones before the last backslash
    for (size_t at = 3; (at = path.find(L'\\', at)) != std::wstring::npos; ++at) CreateDirectoryW(path.substr(0, at).c_str(), nullptr);
}

bool remove_tree(const std::wstring& path) {
    WIN32_FIND_DATAW d;
    HANDLE h = FindFirstFileW((path + L"\\*").c_str(), &d);
    if (h == INVALID_HANDLE_VALUE) return GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES;
    bool all = true;
    do {
        const std::wstring name = d.cFileName, one = path + L"\\" + name;
        if (name == L"." || name == L"..") continue;
        if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) all &= remove_tree(one);
        else all &= DeleteFileW(one.c_str()) != 0;
    } while (FindNextFileW(h, &d));
    FindClose(h);
    return RemoveDirectoryW(path.c_str()) && all;
}

std::wstring temporary() {
    static std::atomic<LONG> n;
    return store() + L"InstallTemp\\" + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64()) + L"." + std::to_wstring(++n);
}

// Makes the files in `from` the assembly its manifest describes. The manifest goes last: with it, the assembly is there.
HRESULT install(const std::wstring& from, const std::wstring& manifest, ULONG* disposition) {
    std::wstring xml;
    if (!read_manifest(from + L"\\" + manifest, xml)) return last_error();
    const auto identities = elements(xml, L"assemblyIdentity");
    const std::wstring name = identities.empty() ? L"" : directory_name(value(identities[0], L"name"), identities[0]);
    if (name.empty()) return HRESULT_FROM_WIN32(ERROR_SXS_MANIFEST_FORMAT_ERROR);
    std::vector<std::wstring> files;
    for (const std::wstring& file : elements(xml, L"file")) {
        files.push_back(value(file, L"name"));
        if (!below(files.back())) return HRESULT_FROM_WIN32(ERROR_SXS_MANIFEST_FORMAT_ERROR);
        if (GetFileAttributesW((from + L"\\" + files.back()).c_str()) == INVALID_FILE_ATTRIBUTES) return last_error();
    }
    const std::wstring listed = store() + L"Manifests\\" + name + L".manifest", to = store() + name + L"\\";
    if (GetFileAttributesW(listed.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (disposition) *disposition = kAlreadyInstalled;
        return S_OK;
    }
    for (const std::wstring& file : files) {
        make_directories(to + file);
        if (!CopyFileW((from + L"\\" + file).c_str(), (to + file).c_str(), FALSE)) return last_error();
    }
    make_directories(listed);
    if (!CopyFileW((from + L"\\" + manifest).c_str(), listed.c_str(), FALSE)) return last_error();
    if (disposition) *disposition = kInstalled;
    return S_OK;
}

template <typename I>
class Object : public I {
public:
    explicit Object(const GUID& id) : id_(id) {}
    virtual ~Object() = default;
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        const ULONG n = --refs_;
        if (!n) delete this;
        return n;
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void** out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!IsEqualGUID(id, IID_IUnknown) && !IsEqualGUID(id, id_)) return E_NOINTERFACE;
        *out = static_cast<I*>(this);
        AddRef();
        return S_OK;
    }

private:
    const GUID id_;
    std::atomic<ULONG> refs_{1};
};

// An assembly while its files are written, in a directory of its own.
class Item : public Object<IAssemblyCacheItem> {
public:
    Item() : Object(kItem), dir_(temporary()) {}
    ~Item() override { AbortItem(); }
    HRESULT STDMETHODCALLTYPE CreateStream(DWORD, LPCWSTR name, DWORD, DWORD, IStream** out, ULARGE_INTEGER*) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!name || !below(name)) return E_INVALIDARG;
        const std::wstring path = dir_ + L"\\" + name;
        const wchar_t* end = PathFindExtensionW(name);  // says which of its files is its manifest
        if (!lstrcmpiW(end, L".manifest") || !lstrcmpiW(end, L".policy")) manifest_ = name;
        make_directories(path);
        return SHCreateStreamOnFileEx(path.c_str(), STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, FILE_ATTRIBUTE_NORMAL, TRUE, nullptr, out);
    }
    HRESULT STDMETHODCALLTYPE Commit(DWORD, ULONG* disposition) override {
        if (disposition) *disposition = 0;
        if (manifest_.empty()) return HRESULT_FROM_WIN32(ERROR_SXS_MANIFEST_FORMAT_ERROR);
        const HRESULT hr = install(dir_, manifest_, disposition);
        AbortItem();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE AbortItem() override {
        remove_tree(dir_);
        manifest_.clear();
        return S_OK;
    }

private:
    const std::wstring dir_;
    std::wstring manifest_;
};

class Cache : public Object<IAssemblyCache> {
public:
    Cache() : Object(kCache) {}
    HRESULT STDMETHODCALLTYPE UninstallAssembly(DWORD, LPCWSTR text, const FUSION_INSTALL_REFERENCE*, ULONG* disposition) override {
        const std::wstring name = directory_of_name(text);
        if (name.empty()) return E_INVALIDARG;
        const bool was = DeleteFileW((store() + L"Manifests\\" + name + L".manifest").c_str());
        const bool gone = remove_tree(store() + name);
        if (disposition) *disposition = !gone ? kInUse : was ? kUninstalled : kAlreadyUninstalled;
        return was && gone ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE QueryAssemblyInfo(DWORD, LPCWSTR text, ASSEMBLY_INFO* info) override {
        const std::wstring name = directory_of_name(text);
        if (name.empty()) return E_INVALIDARG;
        if (GetFileAttributesW((store() + L"Manifests\\" + name + L".manifest").c_str()) == INVALID_FILE_ATTRIBUTES) return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
        if (!info) return S_OK;
        info->dwAssemblyFlags = 1;  // installed
        const std::wstring path = store() + name;
        const ULONG room = info->pszCurrentAssemblyPathBuf ? info->cchBuf : 0, needs = static_cast<ULONG>(path.size() + 1);
        info->cchBuf = needs;
        if (room >= needs) lstrcpyW(info->pszCurrentAssemblyPathBuf, path.c_str());
        else if (room) return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE CreateAssemblyCacheItem(DWORD, void*, IAssemblyCacheItem** out, LPCWSTR) override {
        if (!out) return E_POINTER;
        *out = new Item;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE CreateAssemblyScavenger(IUnknown** out) override {
        if (out) *out = nullptr;
        return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE InstallAssembly(DWORD, LPCWSTR manifest, const FUSION_INSTALL_REFERENCE*) override {
        if (!manifest) return E_INVALIDARG;
        wchar_t full[1024], *name = nullptr;
        const DWORD n = GetFullPathNameW(manifest, 1024, full, &name);
        if (!n || n >= 1024 || !name || name == full) return E_INVALIDARG;
        return install(std::wstring(full, name - 1), name, nullptr);
    }
};

}  // namespace

extern "C" HRESULT WINAPI PntCreateAssemblyCache(IAssemblyCache** out, DWORD) {
    if (!out) return E_POINTER;
    *out = new Cache;
    return S_OK;
}
