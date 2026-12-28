// The little COM objects need.
#pragma once
#include <windows.h>

#include <objbase.h>

#include <atomic>
#include <cstring>

extern std::atomic<LONG> g_objects;  // that exist: the library stays loaded for them

// An object with the interfaces Is; the first one is also its IUnknown.
template <typename First, typename... Is>
class Object : public First, public Is... {
public:
    Object() { ++g_objects; }
    virtual ~Object() {
        if (IUnknown* m = marshal_) m->Release();
        --g_objects;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = --refs_;
        if (!n) delete this;
        return n;
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void** out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (IsEqualIID(id, IID_IUnknown)) *out = static_cast<First*>(this);
        else if (IsEqualIID(id, IID_IMarshal)) {  // usable from every apartment
            if (!marshal_) {
                IUnknown* m = nullptr;
                HRESULT hr = CoCreateFreeThreadedMarshaler(static_cast<First*>(this), &m);
                if (FAILED(hr)) return hr;
                IUnknown* none = nullptr;
                if (!marshal_.compare_exchange_strong(none, m)) m->Release();
            }
            return marshal_.load()->QueryInterface(id, out);
        } else *out = find(id);
        if (!*out) return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }

protected:
    virtual void* find(REFIID id) = 0;  // an interface other than IUnknown

private:
    std::atomic<ULONG> refs_{1};
    std::atomic<IUnknown*> marshal_{nullptr};
};

inline LPWSTR copy_string(const wchar_t* s) {
    size_t n = (lstrlenW(s) + 1) * sizeof(wchar_t);
    void* p = CoTaskMemAlloc(n);
    if (p) memcpy(p, s, n);
    return static_cast<LPWSTR>(p);
}
