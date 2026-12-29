// The raw input manager: the phone's touch screen, keyboard and buttons, as the window manager reads them (rim.cpp).
#pragma once
#include <string>

#include "../nt.hpp"

namespace pn::win32k {

constexpr u32 kFingers = 10;  // at once, as many as Windows' own frame has room for

// Whether what a finger does goes to the window manager by itself, and not as a mouse (input.cpp).
bool has_touch_screen();
// A line of input: "T <ms> <count> {<finger> <state> <x> <y>}...", all fingers of one moment. See host.cpp.
void touch_line(const char* text);
// One finger, for who only knows of a mouse with a button.
void touch_single(i32 x, i32 y, bool down);

// A key of the keyboard, by its scan code (set 1; 0xE0xx for those with the prefix), or a button, by its usage on the HID
// page for consumer devices. A key that is down again while it is down is a repetition, as from a real one. Callers hold
// the user lock.
struct Key {
    bool button;
    u16 code;  // 0: there is none
};
void stroke(Key key, bool down);
bool is_down(Key key);

constexpr char16_t kTouchInterface[] = u"\\\\?\\HID#PNT0001#1&0&0#{4d1e55b2-f16f-11cf-88cb-001111000030}";
constexpr char16_t kKeyboardInterface[] = u"\\\\?\\ACPI#PNT0002#1&0&0#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}";
constexpr char16_t kButtonsInterface[] = u"\\\\?\\HID#PNT0003#1&0&0#{4d1e55b2-f16f-11cf-88cb-001111000030}";

}  // namespace pn::win32k
