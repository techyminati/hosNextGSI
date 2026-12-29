// Values in a row, as they go to another process or into the session's memory.
#pragma once
#include <cstring>
#include <string>

#include "nt.hpp"

namespace pn {

struct Writer {
    std::string out;
    void raw(const void* p, size_t n) { out.append(static_cast<const char*>(p), n); }
    template <typename T>
    void num(T v) {
        raw(&v, sizeof(v));
    }
    void bytes(const std::string& s) {
        num<u32>(static_cast<u32>(s.size()));
        out += s;
    }
    void str(const std::u16string& s) {
        num<u32>(static_cast<u32>(s.size()));
        raw(s.data(), s.size() * 2);
    }
};

struct Reader {
    const std::string& in;
    size_t at = 0;
    bool ok = true;
    void raw(void* p, size_t n) {
        if (at + n > in.size()) {
            ok = false;
            std::memset(p, 0, n);
            return;
        }
        std::memcpy(p, in.data() + at, n);
        at += n;
    }
    template <typename T>
    T num() {
        T v;
        raw(&v, sizeof(v));
        return v;
    }
    std::string bytes() {
        u32 n = num<u32>();
        if (!ok || at + n > in.size()) {
            ok = false;
            return {};
        }
        std::string s = in.substr(at, n);
        at += n;
        return s;
    }
    std::u16string str() {
        u32 n = num<u32>();
        if (!ok || at + 2ull * n > in.size()) {
            ok = false;
            return {};
        }
        std::u16string s(n, u'\0');
        raw(s.data(), 2ull * n);
        return s;
    }
};

}  // namespace pn
