// The languages: which region the dates and numbers are written for, the system's and each user's, and the language of
// the texts. All of it is in the registry, where a change is seen by every process at once and outlives the session.
#include "../boot.hpp"
#include "../log.hpp"
#include "../nls.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "token.hpp"

namespace pn {

constexpr const char16_t* kSystemLanguage = u"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Nls\\Language";

// A key of the user on whose behalf the thread acts, as RtlFormatCurrentUserKeyPath has it.
static std::u16string user_key(const char16_t* below) {
    return u"\\REGISTRY\\USER\\" + widen(identity_of(*effective_token())->user.text()) + u"\\Control Panel\\" + below;
}

static std::u16string text_at(const std::u16string& key, const char16_t* value) {
    std::shared_ptr<RegNode> n;
    if (!nt_success(reg_open(key, false, n))) return {};
    const RegValue* v = reg_value(*n, value);
    if (!v || (v->type != reg::REG_SZ && v->type != reg::REG_MULTI_SZ)) return {};
    std::u16string text(reinterpret_cast<const char16_t*>(v->data.data()), v->data.size() / 2);
    return text.substr(0, text.find(u'\0'));
}
static NTSTATUS set_text(const std::u16string& key, const char16_t* value, const std::string& text) {
    std::shared_ptr<RegNode> n;
    if (NTSTATUS s = reg_open(key, false, n); !nt_success(s)) return s;
    const std::u16string w = widen(text);
    return reg_set_value(*n, value, reg::REG_SZ, reinterpret_cast<const u8*>(w.c_str()), (w.size() + 1) * 2);
}
static u32 number_at(const std::u16string& key, const char16_t* value) {
    return static_cast<u32>(std::strtoul(narrow(text_at(key, value)).c_str(), nullptr, 16));
}
static std::string hex(u32 n, int digits) {
    char b[12];
    std::snprintf(b, sizeof b, "%0*x", digits, n);
    return b;
}

static u32 system_locale() {
    const u32 n = number_at(kSystemLanguage, u"Default");
    return n ? n : g_config.lcid;
}

// NtQueryDefaultLocale(UserProfile, Locale*)
NTSYS(NtQueryDefaultLocale) {
    RegistryLock lk;
    u32 n = c.flag(0) ? number_at(user_key(u"International"), u"Locale") : 0;
    *gp<u32>(c.arg(1)) = n ? n : system_locale();
    return st::SUCCESS;
}

// NtSetDefaultLocale(UserProfile, Locale): 0 for the user means what the registry has, and that is what we use anyway.
NTSYS(NtSetDefaultLocale) {
    const u32 locale = c.arg32(1);
    RegistryLock lk;
    if (!c.flag(0)) return locale & 0xFFFF ? set_text(kSystemLanguage, u"Default", hex(locale, 4)) : st::INVALID_PARAMETER;
    return locale ? set_text(user_key(u"International"), u"Locale", hex(locale, 8)) : st::SUCCESS;
}

NTSYS(NtQueryInstallUILanguage) {
    RegistryLock lk;
    const u32 n = number_at(kSystemLanguage, u"InstallLanguage");
    *gp<u16>(c.arg(0)) = static_cast<u16>(n ? n : g_config.lcid);
    return st::SUCCESS;
}
NTSYS(NtQueryDefaultUILanguage) {
    RegistryLock lk;
    u32 n = number_at(user_key(u"Desktop"), u"MultiUILanguageId");
    if (!n) n = number_at(kSystemLanguage, u"InstallLanguage");
    *gp<u16>(c.arg(0)) = static_cast<u16>(n ? n : g_config.lcid);
    return st::SUCCESS;
}

// A value that a program has put down for the next start takes the place of the present one.
static NTSTATUS take_over(const std::u16string& from, const char16_t* pending, const std::u16string& to, const char16_t* value) {
    std::shared_ptr<RegNode> a, b;
    if (!nt_success(reg_open(from, false, a))) return st::SUCCESS;
    const RegValue* v = reg_value(*a, pending);
    if (!v || v->type != reg::REG_MULTI_SZ) return st::SUCCESS;
    const std::vector<u8> data = v->data;  // setting another one may move it
    bool made = false;
    NTSTATUS s = reg_create(to, 0, {}, b, made);
    if (nt_success(s)) s = reg_set_value(*b, value, reg::REG_MULTI_SZ, data.data(), data.size());
    if (nt_success(s)) s = reg_delete_value(*a, pending);
    return s;
}

// NtSetDefaultUILanguage(Language): from the next logon on. 0: that logon is now, so what the user has chosen counts
// (RtlpSetPreferredUILanguages puts it down as "pending"). What goes with a language has its name as the value's.
NTSYS(NtSetDefaultUILanguage) {
    RegistryLock lk;
    const std::u16string desktop = user_key(u"Desktop");
    if (const u32 language = c.arg32(0) & 0xFFFF) return set_text(desktop, u"MUILanguagePending", hex(language, 8));
    const std::u16string chosen = text_at(desktop, u"PreferredUILanguagesPending");
    if (chosen.empty()) return st::SUCCESS;
    NTSTATUS s = take_over(desktop, u"PreferredUILanguagesPending", desktop, u"PreferredUILanguages");
    if (!nt_success(s)) return s;
    return take_over(desktop + u"\\LanguageConfigurationPending", chosen.c_str(), desktop + u"\\LanguageConfiguration", chosen.c_str());
}

}  // namespace pn
