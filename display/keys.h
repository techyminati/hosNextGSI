// SPDX-License-Identifier: GPL-3.0-or-later
// Linux's key codes as Windows' virtual keys. Windows turns those into characters by its own
// keyboard layout.
#pragma once

#include <linux/input-event-codes.h>
#include <stdint.h>

namespace wingsi {

// 0 for a key Windows has no use for.
inline uint8_t virtualKey(int code) {
    static constexpr struct {
        uint16_t code;
        uint8_t vk;
    } kKeys[] = {
            {KEY_A, 'A'}, {KEY_B, 'B'}, {KEY_C, 'C'}, {KEY_D, 'D'}, {KEY_E, 'E'}, {KEY_F, 'F'},
            {KEY_G, 'G'}, {KEY_H, 'H'}, {KEY_I, 'I'}, {KEY_J, 'J'}, {KEY_K, 'K'}, {KEY_L, 'L'},
            {KEY_M, 'M'}, {KEY_N, 'N'}, {KEY_O, 'O'}, {KEY_P, 'P'}, {KEY_Q, 'Q'}, {KEY_R, 'R'},
            {KEY_S, 'S'}, {KEY_T, 'T'}, {KEY_U, 'U'}, {KEY_V, 'V'}, {KEY_W, 'W'}, {KEY_X, 'X'},
            {KEY_Y, 'Y'}, {KEY_Z, 'Z'},
            {KEY_0, '0'}, {KEY_1, '1'}, {KEY_2, '2'}, {KEY_3, '3'}, {KEY_4, '4'}, {KEY_5, '5'},
            {KEY_6, '6'}, {KEY_7, '7'}, {KEY_8, '8'}, {KEY_9, '9'},
            {KEY_F1, 0x70}, {KEY_F2, 0x71}, {KEY_F3, 0x72}, {KEY_F4, 0x73}, {KEY_F5, 0x74},
            {KEY_F6, 0x75}, {KEY_F7, 0x76}, {KEY_F8, 0x77}, {KEY_F9, 0x78}, {KEY_F10, 0x79},
            {KEY_F11, 0x7A}, {KEY_F12, 0x7B},
            {KEY_BACKSPACE, 0x08}, {KEY_TAB, 0x09}, {KEY_ENTER, 0x0D}, {KEY_PAUSE, 0x13},
            {KEY_CAPSLOCK, 0x14}, {KEY_ESC, 0x1B}, {KEY_SPACE, 0x20}, {KEY_PAGEUP, 0x21},
            {KEY_PAGEDOWN, 0x22}, {KEY_END, 0x23}, {KEY_HOME, 0x24}, {KEY_LEFT, 0x25},
            {KEY_UP, 0x26}, {KEY_RIGHT, 0x27}, {KEY_DOWN, 0x28}, {KEY_SYSRQ, 0x2C},
            {KEY_INSERT, 0x2D}, {KEY_DELETE, 0x2E},
            {KEY_LEFTMETA, 0x5B}, {KEY_RIGHTMETA, 0x5C}, {KEY_COMPOSE, 0x5D},
            {KEY_KP0, 0x60}, {KEY_KP1, 0x61}, {KEY_KP2, 0x62}, {KEY_KP3, 0x63}, {KEY_KP4, 0x64},
            {KEY_KP5, 0x65}, {KEY_KP6, 0x66}, {KEY_KP7, 0x67}, {KEY_KP8, 0x68}, {KEY_KP9, 0x69},
            {KEY_KPASTERISK, 0x6A}, {KEY_KPPLUS, 0x6B}, {KEY_KPMINUS, 0x6D}, {KEY_KPDOT, 0x6E},
            {KEY_KPSLASH, 0x6F}, {KEY_KPENTER, 0x0D},
            {KEY_NUMLOCK, 0x90}, {KEY_SCROLLLOCK, 0x91},
            {KEY_LEFTSHIFT, 0xA0}, {KEY_RIGHTSHIFT, 0xA1}, {KEY_LEFTCTRL, 0xA2},
            {KEY_RIGHTCTRL, 0xA3}, {KEY_LEFTALT, 0xA4}, {KEY_RIGHTALT, 0xA5},
            {KEY_BACK, 0xA6}, {KEY_FORWARD, 0xA7},
            {KEY_MUTE, 0xAD}, {KEY_VOLUMEDOWN, 0xAE}, {KEY_VOLUMEUP, 0xAF},
            {KEY_NEXTSONG, 0xB0}, {KEY_PREVIOUSSONG, 0xB1}, {KEY_STOPCD, 0xB2},
            {KEY_PLAYPAUSE, 0xB3},
            {KEY_SEMICOLON, 0xBA}, {KEY_EQUAL, 0xBB}, {KEY_COMMA, 0xBC}, {KEY_MINUS, 0xBD},
            {KEY_DOT, 0xBE}, {KEY_SLASH, 0xBF}, {KEY_GRAVE, 0xC0}, {KEY_LEFTBRACE, 0xDB},
            {KEY_BACKSLASH, 0xDC}, {KEY_RIGHTBRACE, 0xDD}, {KEY_APOSTROPHE, 0xDE},
            {KEY_102ND, 0xE2},
    };
    for (const auto& k : kKeys) {
        if (k.code == code) return k.vk;
    }
    return 0;
}

}  // namespace wingsi
