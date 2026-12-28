// The keyboard's layout (keyboard.cpp). Modifiers: Shift 1, Ctrl 2, Alt 4.
#pragma once
#include <string>

#include "../nt.hpp"

namespace pn::win32k {

u32 layout_vk(u32 scan);  // the key with a plain scan code, 0: none
u32 layout_scan(u32 vk);
struct Typed {
    std::u16string text;
    bool dead = false;  // an accent that waits for its letter
};
Typed typed_by(u32 vk, u32 mods, bool caps);
std::u16string with_accent(char16_t accent, char16_t ch);  // one character, or both if they do not go together
u32 key_for(char16_t ch);  // the key and modifiers << 8 that type it, ~0: none
u64 layout_handle();       // HKL
u32 layout_number();       // KLID

}  // namespace pn::win32k
