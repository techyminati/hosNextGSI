#include "colors.hpp"

#include <cstring>

#include "../win32k/window.hpp"

namespace pn {

namespace {
constexpr char16_t kKey[] = u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Control Panel\\Theme";
constexpr char16_t kMode[] = u"CurrentTheme", kAccent[] = u"CurrentAccent";
constexpr u32 kNever = 0xFFFFFFFF;  // nobody has chosen one: the default counts

u32 number_of(RegNode& key, const std::u16string& name) {
    reg_load(key);
    const RegValue* v = reg_value(key, name);
    u32 n = kNever;
    if (v && v->type == reg::REG_DWORD && v->data.size() == sizeof n) std::memcpy(&n, v->data.data(), sizeof n);
    return n;
}
}  // namespace

void colors_tell() {
    RegistryLock lk;
    std::shared_ptr<RegNode> key, accent;
    if (!nt_success(reg_open(kKey, false, key))) return;
    u32 mode = number_of(*key, kMode), number = number_of(*key, kAccent);
    if (mode == kNever) mode = number_of(*key, u"DefaultTheme");
    if (number == kNever) number = number_of(*key, u"DefaultAccent");
    // Settings puts a colour of its list into number 20 and then writes 21, which there is not, before 20, so that it is a change.
    const std::u16string path = std::u16string(kKey) + u"\\Themes\\" + widen(std::to_string(mode)) + u"\\Accents\\" + widen(std::to_string(number));
    if (!nt_success(reg_open(path, false, accent))) return;
    const RegValue* color = (reg_load(*accent), reg_value(*accent, u"Color"));
    if (!color || color->data.size() != sizeof(u32)) return;  // the app stays with what it had
    const u64 now = 1ull << 32 | (mode == 0 ? 1u << 24 : 0) | (number_of(*accent, u"Color") & 0xFFFFFF);
    if (win32k::display().colors.exchange(now) != now) win32k::display().ev.notify_all();
}

void color_was_set(const RegNode& key, const std::u16string& name) {
    const std::u16string up = upcase(name);
    if (up != upcase(kMode) && up != upcase(kAccent)) return;
    if (upcase(reg_path(key)) == upcase(kKey)) colors_tell();
}

}  // namespace pn
