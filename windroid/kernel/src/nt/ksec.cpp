// The kernel's security support driver, \Device\KsecDD.
//
// bcrypt.dll opens it while it loads, and refuses to load without it. Three things are asked of it:
//  - random bytes;
//  - encryption of memory (CryptProtectMemory), in place;
//  - the configuration of CNG: which provider implements an algorithm. The request is a header
//    {u32 magic, u32 function} followed by the arguments, strings as offsets into the request and
//    -1 for null. The answer to BCryptResolveProviders is the CRYPT_PROVIDER_REFS of bcrypt.h, its
//    pointers again offsets that the caller turns into addresses. What a context like "SSL" may
//    use, and in which order, is in the registry: BCryptEnumContextFunctions.
#include <sys/random.h>

#include <optional>
#include <string>
#include <vector>

#include "../file.hpp"
#include "../log.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"

namespace pn {

constexpr u32 kConfigMagic = 0x1A2B3C4D;
constexpr u32 kRegisterChange = 0x10500, kResolveProviders = 0x20000, kEnumFunctions = 0x10202, kEnumProviders = 0x10302, kProviderRegistration = 2;
constexpr u32 kIoctlRandom = 0x390004, kIoctlRandomRekey = 0x390008, kIoctlConfig = 0x390400;
constexpr u64 kNull = ~0ull;

// Interfaces of bcrypt.h.
enum : u32 { kCipher = 1, kHash, kAsymmetric, kSecret, kSignature, kRng, kKdf, kKeyStorage = 0x10001, kSchannel };

struct Algorithm {
    u32 interface;
    const char16_t* name;
};

static const Algorithm kAlgorithms[] = {
    {kCipher, u"AES"}, {kCipher, u"3DES"}, {kCipher, u"3DES_112"}, {kCipher, u"DES"}, {kCipher, u"DESX"},
    {kCipher, u"RC2"}, {kCipher, u"RC4"}, {kCipher, u"XTS-AES"}, {kCipher, u"CHACHA20_POLY1305"},
    {kHash, u"SHA1"}, {kHash, u"SHA256"}, {kHash, u"SHA384"}, {kHash, u"SHA512"}, {kHash, u"MD5"},
    {kHash, u"MD4"}, {kHash, u"MD2"}, {kHash, u"AES-GMAC"}, {kHash, u"AES-CMAC"},
    {kHash, u"SHA3-256"}, {kHash, u"SHA3-384"}, {kHash, u"SHA3-512"},
    {kAsymmetric, u"RSA"},
    {kSecret, u"DH"}, {kSecret, u"ECDH"}, {kSecret, u"ECDH_P256"}, {kSecret, u"ECDH_P384"}, {kSecret, u"ECDH_P521"},
    {kSignature, u"RSA"}, {kSignature, u"RSA_SIGN"}, {kSignature, u"DSA"}, {kSignature, u"ECDSA"},
    {kSignature, u"ECDSA_P256"}, {kSignature, u"ECDSA_P384"}, {kSignature, u"ECDSA_P521"},
    {kRng, u"RNG"}, {kRng, u"FIPS186DSARNG"}, {kRng, u"DUALECRNG"},
    {kKdf, u"PBKDF2"}, {kKdf, u"SP800_108_CTR_HMAC"}, {kKdf, u"SP800_56A_CONCAT"}, {kKdf, u"CAPI_KDF"},
    {kKdf, u"TLS1_1_KDF"}, {kKdf, u"TLS1_2_KDF"}, {kKdf, u"HKDF"},
    {kKeyStorage, u"KEY_STORAGE"}, {kSchannel, u"SSL"},
};

struct Provider {
    const char16_t *name, *image;
};

static Provider provider_of(u32 interface) {
    if (interface == kKeyStorage) return {u"Microsoft Software Key Storage Provider", u"ncryptprov.dll"};
    if (interface == kSchannel) return {u"Microsoft SSL Protocol Provider", u"ncryptsslp.dll"};
    return {u"Microsoft Primitive Provider", u"bcryptprimitives.dll"};
}

// A buffer in which pointers are offsets from its start.
struct Reply {
    std::vector<u8> data;
    u64 reserve(size_t n) {
        u64 at = (data.size() + 7) & ~7ull;
        data.resize(at + n);
        return at;
    }
    template <class T> void put(u64 at, T v) { memcpy(data.data() + at, &v, sizeof v); }
    u64 text(const char16_t* s) {
        size_t n = (std::char_traits<char16_t>::length(s) + 1) * 2;
        u64 at = reserve(n);
        memcpy(data.data() + at, s, n);
        return at;
    }
};

// Copies it out. When there is no room the caller gets {STATUS_BUFFER_TOO_SMALL, the size} instead.
static NTSTATUS answer(const Reply& r, u64 out, u32 out_len, u64& info) {
    info = r.data.size();
    if (!out || out_len < 8) return 0xC0000023;
    if (out_len < r.data.size()) {
        gp<u32>(out)[0] = 0xC0000023;
        gp<u32>(out)[1] = static_cast<u32>(r.data.size());
        info = 8;
        return st::BUFFER_OVERFLOW;
    }
    memcpy(gp<void>(out), r.data.data(), r.data.size());
    return st::SUCCESS;
}

// A string in the request: false if its offset is outside or it has no end.
static bool request_text(u64 in, u32 len, u64 offset, std::u16string& out, bool& given) {
    given = offset != kNull;
    if (!given) return true;
    for (; offset + 2 <= len; offset += 2) {
        char16_t ch = *gp<u16>(in + offset);
        if (!ch) return true;
        out += ch;
    }
    return false;
}

static bool same_name(const std::u16string& a, const char16_t* b) { return upcase(a) == upcase(b); }

static NTSTATUS resolve_providers(u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    if (in_len < 0x30) return st::INVALID_PARAMETER;
    u32 interface = *gp<u32>(in + 0x10), mode = *gp<u32>(in + 0x28);
    std::u16string function, provider;
    bool has_function, has_provider;
    if (!request_text(in, in_len, *gp<u64>(in + 0x18), function, has_function) ||
        !request_text(in, in_len, *gp<u64>(in + 0x20), provider, has_provider))
        return st::INVALID_PARAMETER;

    std::vector<Algorithm> found;
    for (const Algorithm& a : kAlgorithms) {
        if (interface && a.interface != interface) continue;
        if (has_function && !same_name(function, a.name)) continue;
        if (has_provider && !same_name(provider, provider_of(a.interface).name)) continue;
        // The old generators are there for who names them; bcrypt's buffer for the default has room for one.
        if (!has_function && a.interface == kRng && !same_name(u"RNG", a.name)) continue;
        // Without an interface, a name that several of them share means the first.
        if (!interface && has_function && !found.empty()) break;
        found.push_back(a);
    }
    if (found.empty()) {
        PN_INFO("[ksec] no provider for %s, interface %x", narrow(function).c_str(), interface);
        return 0xC0000225;  // STATUS_NOT_FOUND
    }

    Reply r;
    u64 refs = r.reserve(16), list = r.reserve(found.size() * 8);
    r.put<u32>(refs, static_cast<u32>(found.size()));
    r.put<u64>(refs + 8, list);
    for (size_t i = 0; i < found.size(); i++) {
        Provider p = provider_of(found[i].interface);
        u64 ref = r.reserve(0x38), image = r.reserve(16);
        r.put<u64>(list + i * 8, ref);
        r.put<u32>(ref, found[i].interface);
        r.put<u64>(ref + 0x08, r.text(found[i].name));
        r.put<u64>(ref + 0x10, r.text(p.name));
        r.put<u32>(ref + 0x18, 0);  // properties
        r.put<u64>(ref + 0x20, kNull);
        bool user = mode != 2;  // CRYPT_UM 1, CRYPT_KM 2, CRYPT_MM 3, CRYPT_ANY 4: there is no kernel image
        r.put<u64>(ref + 0x28, user ? image : kNull);
        r.put<u64>(ref + 0x30, kNull);
        r.put<u64>(image, r.text(p.image));
        r.put<u32>(image + 8, 0);
    }
    return answer(r, out, out_len, info);
}

static std::vector<std::u16string> names_in(const RegValue* v) {  // a REG_MULTI_SZ
    std::vector<std::u16string> names;
    std::u16string all;
    if (v) all.assign(reinterpret_cast<const char16_t*>(v->data.data()), v->data.size() / 2);
    for (size_t at = 0; at < all.size() && all[at];) {
        size_t end = std::min(all.find(u'\0', at), all.size());
        names.push_back(all.substr(at, end - at));
        at = end + 1;
    }
    return names;
}

static u64 put_names(Reply& r, const std::vector<std::u16string>& names) {
    u64 list = r.reserve(names.size() * 8);
    for (size_t i = 0; i < names.size(); i++) {
        u64 at = r.text(names[i].c_str());  // before put(): it moves the buffer
        r.put<u64>(list + i * 8, at);
    }
    return list;
}

// BCryptQueryProviderRegistration {.., +8 provider, +0x10 mode, +0x14 interface or 0} -> CRYPT_PROVIDER_REG
// {aliases, -> them, -> user image, -> kernel image}, an image being {-> file, interfaces, -> them}
// and an interface {id, flags, functions, -> names}.
static NTSTATUS provider_registration(u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    if (in_len < 0x18) return st::INVALID_PARAMETER;
    std::u16string provider;
    bool given;
    if (!request_text(in, in_len, *gp<u64>(in + 8), provider, given) || !given) return st::INVALID_PARAMETER;
    u32 mode = *gp<u32>(in + 0x10), wanted = *gp<u32>(in + 0x14);
    std::u16string path = u"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Providers\\" + provider;
    Reply r;
    u64 head = r.reserve(0x20);
    r.put<u64>(head + 8, kNull);
    bool any = false;
    RegistryLock lock;
    for (u32 kernel = 0; kernel < 2; kernel++) {
        r.put<u64>(head + 0x10 + kernel * 8, kNull);
        if (mode == (kernel ? 1u : 2u)) continue;  // CRYPT_UM, CRYPT_KM
        std::shared_ptr<RegNode> key;
        if (!nt_success(reg_open(path + (kernel ? u"\\KM" : u"\\UM"), false, key))) continue;
        const RegValue* file = reg_value(*key, u"Image");
        if (!file) continue;
        std::u16string image(reinterpret_cast<const char16_t*>(file->data.data()), file->data.size() / 2);
        reg_load(*key);
        std::vector<RegNode*> interfaces;
        for (auto& k : key->kids)
            if (u32 id = static_cast<u32>(std::strtoul(narrow(k->name).c_str(), nullptr, 16)); id && (!wanted || id == wanted))
                interfaces.push_back(k.get());
        if (interfaces.empty()) continue;
        any = true;
        u64 reg = r.reserve(0x18), list = r.reserve(interfaces.size() * 8), text = r.text(image.c_str());
        r.put<u64>(head + 0x10 + kernel * 8, reg);
        r.put<u64>(reg, text);
        r.put<u32>(reg + 8, static_cast<u32>(interfaces.size()));
        r.put<u64>(reg + 0x10, list);
        for (size_t i = 0; i < interfaces.size(); i++) {
            RegNode& k = *interfaces[i];
            const RegValue* flags = reg_value(k, u"Flags");
            auto names = names_in(reg_value(k, u"Functions"));
            u64 at = r.reserve(0x18), functions = put_names(r, names);
            r.put<u64>(list + i * 8, at);
            r.put<u32>(at, static_cast<u32>(std::strtoul(narrow(k.name).c_str(), nullptr, 16)));
            r.put<u32>(at + 4, flags && flags->data.size() >= 4 ? *reinterpret_cast<const u32*>(flags->data.data()) : 0);
            r.put<u32>(at + 8, static_cast<u32>(names.size()));
            r.put<u64>(at + 0x10, functions);
        }
    }
    return any ? answer(r, out, out_len, info) : 0xC0000225;  // STATUS_NOT_FOUND
}

// The contexts, functions and providers in the registry: {.., +8 table, +0x10 context, +0x18
// interface, +0x20 function} -> {count, -> names}.
static NTSTATUS enum_names(u64 in, u32 in_len, u64 out, u32 out_len, u64& info, bool providers) {
    if (in_len < 0x28) return st::INVALID_PARAMETER;
    std::u16string context, function;
    bool given, has_function;
    if (!request_text(in, in_len, *gp<u64>(in + 0x10), context, given) ||
        !request_text(in, in_len, *gp<u64>(in + 0x20), function, has_function) || (providers && !has_function))
        return st::INVALID_PARAMETER;
    u32 interface = *gp<u32>(in + 0x18);
    char number[16];
    std::snprintf(number, sizeof number, "\\%08X", interface);
    std::u16string path = u"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Configuration\\";
    path += *gp<u32>(in + 8) == 2 ? u"Domain\\" : u"Local\\";
    path += (given ? context : u"Default") + widen(number);
    if (providers) path += u"\\" + function;
    std::vector<std::u16string> names;
    {
        RegistryLock lock;
        std::shared_ptr<RegNode> key;
        const RegValue* v = nullptr;
        if (nt_success(reg_open(path, false, key))) v = reg_value(*key, providers ? u"Providers" : u"Functions");
        if (!v && !providers) return 0xC0000225;  // STATUS_NOT_FOUND
        names = names_in(v);
    }
    if (providers && names.empty()) names.push_back(provider_of(interface).name);
    Reply r;
    u64 head = r.reserve(16), list = put_names(r, names);
    r.put<u32>(head, static_cast<u32>(names.size()));
    r.put<u64>(head + 8, list);
    return answer(r, out, out_len, info);
}

std::optional<NTSTATUS> ksec_vm(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);  // ksecvm.cpp

NTSTATUS ksec_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    info = 0;
    if (code == kIoctlRandom || code == kIoctlRandomRekey) {
        for (u32 done = 0; done < out_len;) {
            ssize_t n = getrandom(gp<void>(out + done), out_len - done, 0);
            if (n <= 0) return st::UNSUCCESSFUL;
            done += static_cast<u32>(n);
        }
        info = out_len;
        return st::SUCCESS;
    }
    // Encrypting and decrypting memory, for the process, across processes and for the logon. It
    // guards against memory reaching a page file, and there is none: the data stays as it is.
    if (code >= 0x39000E && code <= 0x390022) {
        if (out_len < in_len) return 0xC0000023;
        if (in != out) memmove(gp<void>(out), gp<void>(in), in_len);
        info = in_len;
        return st::SUCCESS;
    }
    // lsass says that it is lsass, and then waits for the driver to have connected to it.
    if (code == 0x398000 || code == 0x39006A) return st::SUCCESS;
    if (code == kIoctlConfig && in_len >= 8 && *gp<u32>(in) == kConfigMagic) {
        u32 function = *gp<u32>(in + 4);
        // The event given here would be set when the configuration changes, which it never does.
        if (function == kRegisterChange) return st::SUCCESS;
        if (function == kResolveProviders) return resolve_providers(in, in_len, out, out_len, info);
        if (function == kProviderRegistration) return provider_registration(in, in_len, out, out_len, info);
        if (function == kEnumFunctions) return enum_names(in, in_len, out, out_len, info, false);
        if (function == kEnumProviders) return enum_names(in, in_len, out, out_len, info, true);
        PN_REFUSED("[ksec] configuration function %x not supported", function);
        for (u32 i = 8; i + 8 <= in_len; i += 8) PN_TRACE("    +%02x: %016llx", i, (unsigned long long)*gp<u64>(in + i));
        return st::NOT_SUPPORTED;
    }
    if (auto s = ksec_vm(code, in, in_len, out, out_len, info)) return *s;
    PN_REFUSED("[ksec] code %x not supported", code);
    return st::INVALID_DEVICE_REQUEST;
}

}  // namespace pn
