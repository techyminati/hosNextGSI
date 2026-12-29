// Keyboard and mouse state, and input that comes in from outside (host.cpp).
#include <algorithm>
#include <cstdio>
#include <cstring>

#include "../boot.hpp"
#include "../log.hpp"
#include "../nls.hpp"
#include "../syscall.hpp"
#include "draw.hpp"
#include "keyboard.hpp"
#include "window.hpp"

namespace pn::win32k {

Input& input_state() { return shared_state<Input>(SLOT_INPUT); }

u32 key_modifiers() {
    const u8* k = input_state().keys;
    return key_modifiers(k) | (((k[0x5B] | k[0x5C]) & 0x80) ? 8 : 0);
}
u32 key_modifiers(const u8* k) {
    return ((k[0x10] & 0x80) ? 1 : 0) | ((k[0x11] & 0x80) ? 2 : 0) | ((k[0x12] & 0x80) ? 4 : 0);
}

void set_key(u8* keys, u8 vk, bool down) {
    auto set = [&](u8 k) {
        if (down && !(keys[k] & 0x80)) keys[k] ^= 1;
        keys[k] = static_cast<u8>((keys[k] & 1) | (down ? 0x80 : 0));
    };
    set(vk);
    if (vk == 0xA0 || vk == 0xA1) set(0x10);
    if (vk == 0xA2 || vk == 0xA3) set(0x11);
    if (vk == 0xA4 || vk == 0xA5) set(0x12);
    if (vk >= 0x10 && vk <= 0x12) {  // the key without its side is the left one; released, neither is down
        const u8 left = static_cast<u8>(0xA0 + (vk - 0x10) * 2);
        if (down ? !(keys[left + 1] & 0x80) : (keys[left] & 0x80) != 0) set(left);
        if (!down && (keys[left + 1] & 0x80)) set(static_cast<u8>(left + 1));
    }
}

void cursor_pos(i32& x, i32& y) {
    x = input_state().x;
    y = input_state().y;
}

void set_cursor_pos(i32 x, i32 y) {
    input_state().x = std::clamp(x, 0, screen_w() - 1);
    input_state().y = std::clamp(y, 0, screen_h() - 1);
}

Rect cursor_clip() {
    const Input& in = input_state();
    const Rect all{0, 0, screen_w(), screen_h()};
    if (!in.clip_tid) return all;
    const Rect r = intersect(in.clip, all);
    return r.empty() ? all : r;
}

void keep_in_clip(i32& x, i32& y) {
    const Rect r = cursor_clip();
    x = std::clamp(x, r.left, r.right - 1);
    y = std::clamp(y, r.top, r.bottom - 1);
}

u64 mouse_keys() {
    u32 b = input_state().buttons, m = key_modifiers();
    return (b & 3) | ((b & 4) ? 0x10 : 0) | ((m & 1) ? 4 : 0) | ((m & 2) ? 8 : 0);
}

// ---- keys ----------------------------------------------------------------------------------

namespace {

// The keys that have a scan code after a byte E0. The others are the layout's (keyboard.cpp).
constexpr struct {
    u8 scan, vk;
} kExtended[] = {{0x1C, 0x0D}, {0x1D, 0xA3}, {0x35, 0x6F}, {0x37, 0x2C}, {0x38, 0xA5}, {0x47, 0x24}, {0x48, 0x26}, {0x49, 0x21}, {0x4B, 0x25},
                 {0x4D, 0x27}, {0x4F, 0x23}, {0x50, 0x28}, {0x51, 0x22}, {0x52, 0x2D}, {0x53, 0x2E}, {0x5B, 0x5B}, {0x5C, 0x5C}, {0x5D, 0x5D},
                 {0x10, 0xB1}, {0x19, 0xB0}, {0x20, 0xAD}, {0x22, 0xB3}, {0x24, 0xB2}, {0x2E, 0xAE}, {0x30, 0xAF}, {0x32, 0xAC}};

u32 vk_of_scan(u32 scan) {  // 0xE0nn for the second kind; Shift, Ctrl and Alt with their side
    if (scan >> 8 == 0xE0) {
        for (auto& e : kExtended)
            if (e.scan == (scan & 0xFF)) return e.vk;
        return 0;
    }
    return layout_vk(scan);
}

u32 scan_of_vk(u32 vk) {
    if (vk >= 0x10 && vk <= 0x12) vk = 0xA0 + (vk - 0x10) * 2;
    if (vk >= 0x60 && vk <= 0x69) {
        static constexpr u8 pad[] = {0x52, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49};
        return pad[vk - 0x60];
    }
    if (vk == 0x6E) return 0x53;
    if (vk != 0x0D && vk)
        for (auto& e : kExtended)
            if (e.vk == vk) return 0xE000u | e.scan;
    return layout_scan(vk);
}

// The one character that a key alone types, 0 for others.
u32 plain_char(u32 vk) {
    const Typed t = typed_by(vk, 0, false);
    return t.text.empty() ? 0 : t.text[0];
}

// What the keys are called that have no character of their own.
const char* key_name(u32 scan, bool extended) {
    if (extended) switch (scan) {
        case 0x1C: return "Num Enter";
        case 0x1D: return "Right Ctrl";
        case 0x35: return "Num /";
        case 0x37: return "Prnt Scrn";
        case 0x38: return "Right Alt";
        case 0x45: return "Num Lock";
        case 0x46: return "Break";
        case 0x47: return "Home";
        case 0x48: return "Up";
        case 0x49: return "Page Up";
        case 0x4B: return "Left";
        case 0x4D: return "Right";
        case 0x4F: return "End";
        case 0x50: return "Down";
        case 0x51: return "Page Down";
        case 0x52: return "Insert";
        case 0x53: return "Delete";
        case 0x5B: return "Left Windows";
        case 0x5C: return "Right Windows";
        case 0x5D: return "Application";
        default: return nullptr;
        }
    static constexpr const char* f[] = {"F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10"};
    static constexpr const char* f13[] = {"F13", "F14", "F15", "F16", "F17", "F18", "F19", "F20", "F21", "F22", "F23"};
    static constexpr const char* pad[] = {"Num 7", "Num 8", "Num 9", "Num -", "Num 4", "Num 5", "Num 6", "Num +", "Num 1", "Num 2", "Num 3", "Num 0", "Num Del"};
    if (scan >= 0x3B && scan <= 0x44) return f[scan - 0x3B];
    if (scan >= 0x64 && scan <= 0x6E) return f13[scan - 0x64];
    if (scan >= 0x47 && scan <= 0x53) return pad[scan - 0x47];
    switch (scan) {
    case 0x01: return "Esc";
    case 0x0E: return "Backspace";
    case 0x0F: return "Tab";
    case 0x1C: return "Enter";
    case 0x1D: return "Ctrl";
    case 0x2A: return "Shift";
    case 0x36: return "Right Shift";
    case 0x37: return "Num *";
    case 0x38: return "Alt";
    case 0x39: return "Space";
    case 0x3A: return "Caps Lock";
    case 0x45: return "Pause";
    case 0x46: return "Scroll Lock";
    case 0x54: return "Sys Req";
    case 0x57: return "F11";
    case 0x58: return "F12";
    case 0x76: return "F24";
    }
    return nullptr;
}

}  // namespace

// NtUserGetKeyState(vk) / NtUserGetAsyncKeyState(vk): SHORT, high bit down
NTSYS(NtUserGetKeyState) {
    u8 k = queue_of(w32(c).tid).keys[c.arg32(0) & 0xFF];
    return static_cast<u16>(((k & 0x80) ? 0xFF80 : 0) | (k & 1));
}

NTSYS(NtUserGetAsyncKeyState) {
    u32 vk = c.arg32(0) & 0xFF;
    const u8* keys = w32(c).ll_key_depth ? queue_of(w32(c).tid).keys : input_state().keys;
    return (keys[vk] & 0x80) ? 0x8000 : 0;
}

// NtUserGetKeyboardState(u8[256])
NTSYS(NtUserGetKeyboardState) {
    std::memcpy(gp<void>(c.arg(0)), queue_of(w32(c).tid).keys, 256);
    return 1;
}

NTSYS(NtUserSetKeyboardState) {
    std::memcpy(queue_of(w32(c).tid).keys, gp<void>(c.arg(0)), 256);
    return 1;
}

// NtUserSetCursorPos(x, y)
NTSYS(NtUserSetCursorPos) {
    i32 x = static_cast<i32>(c.arg32(0)), y = static_cast<i32>(c.arg32(1));
    keep_in_clip(x, y);
    set_cursor_pos(x, y);
    input_state().warped = now_ms();
    return 1;
}

// NtUserGetKeyboardLayout(tid) -> HKL
NTSYS(NtUserGetKeyboardLayout) { return layout_handle(); }

// NtUserGetKeyboardLayoutName(UNICODE_STRING*)
NTSYS(NtUserGetKeyboardLayoutName) {
    u64 us = c.arg(0);
    if (!us || !*gp<u64>(us + 8) || gp<u16>(us)[1] < 18) return 0;
    char number[9];
    std::snprintf(number, sizeof number, "%08X", layout_number());
    std::copy(number, number + 9, gp<char16_t>(*gp<u64>(us + 8)));
    *gp<u16>(us) = 16;
    return 1;
}

// NtUserGetKeyboardLayoutList(count, HKL*)
NTSYS(NtUserGetKeyboardLayoutList) {
    if (c.arg32(0) && c.arg(1)) *gp<u64>(c.arg(1)) = layout_handle();
    return 1;
}

// NtUserMapVirtualKeyEx(code, type, ?, hkl): MAPVK_VK_TO_VSC 0, VSC_TO_VK 1, VK_TO_CHAR 2, VSC_TO_VK_EX 3, VK_TO_VSC_EX 4
NTSYS(NtUserMapVirtualKeyEx) {
    u32 code = c.arg32(0), type = c.arg32(1);
    switch (type) {
    case 0: return scan_of_vk(code) & 0xFF;
    case 1: {
        u32 vk = vk_of_scan(code);
        return vk >= 0xA0 && vk <= 0xA5 ? 0x10 + (vk - 0xA0) / 2 : vk;
    }
    case 2: {  // the unshifted character, letters in upper case; an accent has the highest bit
        if (code >= 'A' && code <= 'Z') return code;
        const Typed t = typed_by(code, 0, false);
        return t.text.empty() ? 0 : t.text[0] | (t.dead ? 0x80000000u : 0);
    }
    case 3: return vk_of_scan(code);
    case 4: return scan_of_vk(code);
    }
    return 0;
}

// NtUserGetKeyNameText(lParam of a key's message, buffer, characters) -> its length. Bit 25: the side does not matter.
NTSYS(NtUserGetKeyNameText) {
    u32 lp = c.arg32(0), scan = lp >> 16 & 0xFF, room = c.arg32(2);
    bool extended = lp & 1u << 24;
    if (lp & 1u << 25) {
        if (scan == 0x36) scan = 0x2A, extended = false;
        if (scan == 0x1D || scan == 0x38) extended = false;
    }
    std::u16string name;
    if (const char* n = key_name(scan, extended)) name.assign(n, n + std::strlen(n));
    else if (u32 vk = extended ? 0 : vk_of_scan(scan))
        if (u32 ch = vk >= 'A' && vk <= 'Z' ? vk : plain_char(vk)) name.assign(1, static_cast<char16_t>(ch));
    if (!c.arg(1) || !room) return 0;
    if (name.size() >= room) name.resize(room - 1);
    std::memcpy(gp<void>(c.arg(1)), name.c_str(), name.size() * 2 + 2);
    return name.size();
}

// NtUserVkKeyScanEx(ch, hkl) -> vk | shift << 8
NTSYS(NtUserVkKeyScanEx) {
    const u32 k = key_for(static_cast<char16_t>(c.arg32(0)));
    if (k != ~0u) return k;
    return static_cast<u64>(-1);
}

// ---- input lines --------------------------------------------------------------------------
//
//   k <vk> <1|0> [<ch>] a key down or up (Windows virtual-key code), and what it types on the keyboard it is from,
//                       which may have another layout than Windows
//   c <codepoint>       a character, as a keyboard with an input method sends it
//   t <utf-8 text>      characters
//   m <x> <y> <buttons> [<dx> <dy>]  the pointer, in screen pixels; buttons: 1 left, 2 right, 4 middle; how far a
//                       mouse went, which is more than the pointer does at the edge of the screen
//   w <delta>           the mouse wheel, in WHEEL_DELTA units of 120; positive is away
//   h <delta>           the same sideways; positive is to the right
//   p <utf-8 text>      the clipboard's text, from outside; \\n and \\\\ are escapes
//   a <pid>             brings a process's window to the front

namespace {

// Where the keyboard goes: the focus of the foreground thread.
Window* keyboard_target() {
    if (Queue* q = find_queue(foreground_thread())) {
        if (Window* f = window(q->focus)) return f;
        if (Window* a = window(q->active)) return a;
    }
    for (Window* k = desktop()->first_child(); k; k = k->next())
        if (k->visible() && !k->destroying && !k->server_proc && !(k->style() & WS_DISABLED)) return k;
    return nullptr;
}

void post_input(Window* w, u32 msg, u64 wp, u64 lp) {
    if (!w) return;
    Queue& q = queue_of(w->tid);
    Input& in = input_state();
    if (msg < 0x200) in.typed = now_ms();
    q.input.push_back(Msg{w->hwnd, msg, wp, lp, static_cast<u32>(now_ms()), in.x, in.y, false});
    q.notify(0x1 /*QS_KEY*/);
}

// A hot key goes to the program that asked for it, and some keys open Start; the others are for the window in front. Hooks for all
// keys (WH_KEYBOARD_LL) come before this, and what one of them keeps does not get here.
bool system_key(u8 vk, bool down, u32 mods, bool win_tap) {
    Input& in = input_state();
    if (down && hot_key(vk, mods)) {
        in.eaten = vk;
        in.alt_alone = false;
        return true;
    }
    if (!down && vk == in.eaten) {
        in.eaten = 0;
        return true;
    }
    const bool ctrl_esc = vk == 0x1B && down && (mods & 15) == 2;
    if (win_tap || ctrl_esc) shell_task_list();
    if (ctrl_esc) in.eaten = vk;
    return ctrl_esc;
}

void key(u8 vk, bool down, bool extended = false, char16_t types = 0, bool injected = false, u64 extra = 0,
         Call* call = nullptr, u32 override_scan = 0) {
    Input& in = input_state();
    if (down) in.types[vk] = types;
    const bool was_down = in.keys[vk] & 0x80;
    set_key(in.keys, vk, down);
    u32 mods = key_modifiers();
    bool alt = mods & 4, ctrl = mods & 2, is_alt = vk == 0x12 || vk == 0xA4 || vk == 0xA5;
    bool is_win = vk == 0x5B || vk == 0x5C;
    if (is_win && down) in.win_alone = !(mods & 7);
    else if (!is_win) in.win_alone = false;
    const bool win_tap = is_win && !down && in.win_alone;
    const u32 ll_owner = ll_key_hook_owner();
    if (!ll_owner && system_key(vk, down, mods, win_tap)) return;
    if (is_alt && down) in.alt_alone = !ctrl;
    else if (!is_alt) in.alt_alone = false;
    u32 msg = (alt && !ctrl) || is_alt || vk == 0x79 ? (down ? 0x104u : 0x105u) : (down ? 0x100u : 0x101u);
    const u32 scan = override_scan ? override_scan : (vk == 0x13 ? 0x45 : scan_of_vk(vk));  // Pause has the number of Num Lock, which is an extended key
    const bool is_ext = (scan >> 8) != 0 || extended || vk == 0x90;
    const bool quiet = raw_key(vk, scan | (extended ? 0xE000 : 0), down);
    u64 lp = 1 | (u64(scan & 0xFF) << 16) | (alt ? 1ull << 29 : 0) | (was_down || !down ? 1ull << 30 : 0) | (down ? 0 : 1ull << 31);
    if (is_ext) lp |= 1ull << 24;
    // Low-level hooks see side-specific Shift/Ctrl/Alt virtual-key codes.
    u32 ll_vk = vk;
    if (ll_vk == 0x10) ll_vk = 0xA0;
    else if (ll_vk == 0x11) ll_vk = 0xA2;
    else if (ll_vk == 0x12) ll_vk = 0xA4;
    // Messages name Shift, Ctrl and Alt without the side, of which the extended bit and the scan code tell.
    u8 legacy_vk = (vk >= 0xA0 && vk <= 0xA5) ? static_cast<u8>(0x10 + (vk - 0xA0) / 2) : vk;
    if (ll_owner) {
        Window* tgt = keyboard_target();
        LlKey lk;
        lk.msg = msg;
        lk.vk = ll_vk;
        lk.scan = scan & 0xFF;
        lk.flags = (is_ext ? 0x01u : 0u) | (injected ? 0x10u : 0u) | (alt ? 0x20u : 0u) | (down ? 0u : 0x80u);
        lk.time = static_cast<u32>(now_ms());
        lk.extra = extra;
        lk.target = tgt ? tgt->hwnd : 0;
        lk.legacy_vk = legacy_vk;
        lk.legacy_lp = lp;
        lk.quiet = quiet;
        lk.key = vk;
        lk.mods = static_cast<u8>(mods);
        lk.win_tap = win_tap;
        if (call && call->th && static_cast<u32>(call->th->tid) == ll_owner) {
            if (!call_ll_key_hooks(*call, lk)) deliver_legacy_key(lk);
            return;
        }
        if (Queue* oq = find_queue(ll_owner)) {
            oq->ll_keys.push_back(lk);
            oq->notify(0x40 /*QS_SENDMESSAGE*/);
            return;
        }
    }
    if (quiet) return;
    post_input(keyboard_target(), msg, legacy_vk, lp);
}

// A character that no key stands for comes as the key VK_PACKET, of which TranslateMessage makes WM_CHAR. WM_CHAR alone would do for
// most programs, but some take only text that belongs to a key.
void packet(Window* w, char16_t ch, bool down) {
    post_input(w, down ? 0x100 : 0x101, 0xE7 | u64(ch) << 16, down ? 1 : 0xC0000001);
}

void character(u32 ch) {
    // When a low-level keyboard hook is active, synthesize real keystrokes for characters that map
    // to a key in the active layout so on-screen keyboards and Android IME commitText reach the hook.
    if (ch <= 0xFFFF && has_ll_key_hook()) {
        const u32 mapped = key_for(static_cast<char16_t>(ch));
        if (mapped != ~0u && !(mapped & 0x600)) {
            const u8 vk = static_cast<u8>(mapped & 0xFF);
            const bool need_shift = (mapped & 0x100) != 0 && !(input_state().keys[0x10] & 0x80);
            if (need_shift) key(0xA0, true);
            key(vk, true, false, static_cast<char16_t>(ch));
            key(vk, false);
            if (need_shift) key(0xA0, false);
            return;
        }
    }
    if (ch == 8 || ch == 9 || ch == 13 || ch == 27) {  // these are keys, and programs look for them as such
        key(static_cast<u8>(ch), true, false, static_cast<char16_t>(ch));
        key(static_cast<u8>(ch), false);
        return;
    }
    Window* w = keyboard_target();
    auto put = [&](u32 unit) {
        packet(w, static_cast<char16_t>(unit), true);
        packet(w, static_cast<char16_t>(unit), false);
    };
    if (ch > 0xFFFF) {
        put(0xD800 + ((ch - 0x10000) >> 10));
        put(0xDC00 + ((ch - 0x10000) & 0x3FF));
        return;
    }
    put(ch);
}

// The pointer left the window that asked to hear of it.
void check_leave(i32 x, i32 y, Window* now) {
    Input& in = input_state();
    u64 h = now ? now->hwnd : 0;
    if (Window* old = window(in.over)) {
        Queue& q = queue_of(old->tid);
        Window* t = window(q.track_hwnd);
        if (t && (q.track_flags & 2)) {
            Rect cl = t->client();
            bool inside = h == t->hwnd && ((q.track_flags & 0x10) || (x >= cl.left && x < cl.right && y >= cl.top && y < cl.bottom));
            if (!inside) {
                bool nc = q.track_flags & 0x10;
                q.track_flags = 0;
                q.track_hwnd = 0;
                q.hover_due = 0;
                post_message(t, nc ? 0x2A2 : 0x2A3 /*WM_MOUSELEAVE*/, 0, 0);
            }
        }
    }
    in.over = h;
}

void pointer(i32 x, i32 y, u32 buttons, const i32* moved = nullptr) {
    Input& in = input_state();
    const i32 dx = moved ? moved[0] : x - in.said_x, dy = moved ? moved[1] : y - in.said_y;
    in.said_x = x;
    in.said_y = y;
    // A game that puts the pointer back into the middle all the time wants to know how far the mouse went.
    if (moved && in.warped && now_ms() - in.warped < 1000) x = in.x + dx, y = in.y + dy;
    if (moved) keep_in_clip(x, y);
    const bool moved_only = (dx || dy) && raw_move(dx, dy);
    set_cursor_pos(x, y);
    u32 old = in.buttons;
    in.buttons = buttons;
    Window* over = window_from_point(in.x, in.y);
    Window* cap = window(in.capture);
    Window* w = cap ? cap : over;
    if (!cap) check_leave(in.x, in.y, over);
    if (over && over->server_proc) {  // a menu follows the finger
        in.touch_x = in.x;
        in.touch_y = in.y;
        in.touch = 2;
    }
    if (!w || !w->tid) return;
    Queue& q = queue_of(w->tid);
    if (q.hover_due) q.hover_due = now_ms() + q.hover_time;
    // The thread that gets it finds out what part of which window it is (message.cpp).
    auto send = [&](u32 msg) {
        if (msg == 0x200 && !q.input.empty() && q.input.back().raw && q.input.back().message == 0x200) {
            Msg& m = q.input.back();  // moves run together
            m.x = in.x;
            m.y = in.y;
            m.wParam = mouse_keys();
            return;
        }
        q.input.push_back(Msg{w->hwnd, msg, mouse_keys(), 0, static_cast<u32>(now_ms()), in.x, in.y, true});
        q.notify(msg == 0x200 ? 0x2 : 0x4);
    };
    static const struct { u32 bit, down; } kButtons[] = {{1, 0x201}, {2, 0x204}, {4, 0x207}};
    bool any = false;
    for (auto& b : kButtons) {
        if (!((buttons ^ old) & b.bit)) continue;
        any = true;
        in.alt_alone = false;
        // RI_MOUSE_LEFT_BUTTON_DOWN 1, _UP 2, and so on for the right and the middle one
        const u32 first = b.bit == 1 ? 1 : b.bit == 2 ? 4 : 0x10;
        const bool quiet = raw_button((buttons & b.bit) ? first : first * 2, 0);
        set_key(input_state().keys, static_cast<u8>(b.bit), (buttons & b.bit) != 0);  // VK_LBUTTON 1, VK_RBUTTON 2, VK_MBUTTON 4
        if (b.bit == 1 && (buttons & 1)) {
            in.click = now_ms();
            in.click_in = w->hwnd;
            in.click_at_x = in.x;
            in.click_at_y = in.y;
        }
        if (!quiet) send((buttons & b.bit) ? b.down : b.down + 1);
    }
    if (!any && !moved_only) send(0x200);
}

void wheel(i32 delta, bool sideways = false) {
    Input& in = input_state();
    if (raw_button(sideways ? 0x800 : 0x400, u32(delta) & 0xFFFF)) return;
    Window* w = window(in.capture);
    if (!w) w = window_from_point(in.x, in.y);
    if (!w || !w->tid) w = keyboard_target();
    u64 wp = (u64(u32(delta) & 0xFFFF) << 16) | mouse_keys();
    u64 lp = u64(u32(in.x) & 0xFFFF) | (u64(u32(in.y) & 0xFFFF) << 16);
    post_input(w, sideways ? 0x20E /*WM_MOUSEHWHEEL*/ : 0x20A /*WM_MOUSEWHEEL*/, wp, lp);
}

// The user is there. Messengers stop sending and getting messages when nobody has touched anything for long.
void input_came() { *gp<u32>(server_info() + srv::dwLastInput) = tick_count(); }

}  // namespace

void deliver_legacy_key(const LlKey& k) {
    if (system_key(k.key, !(k.flags & 0x80), k.mods, k.win_tap) || k.quiet) return;
    Window* w = k.target ? window(k.target) : nullptr;
    if (!w) w = keyboard_target();
    post_input(w, k.msg, k.legacy_vk, k.legacy_lp);
}

void input_line(const std::string& line) {
    if (line.size() < 2) return;
    const char* a = line.c_str() + 2;
    UserGuard g;
    if (std::strchr("kctmwh", line[0])) input_came();
    switch (line[0]) {
    case 'k': {
        unsigned vk = 0, down = 0, ch = 0;
        if (std::sscanf(a, "%u %u %u", &vk, &down, &ch) >= 2) key(static_cast<u8>(vk), down != 0, false, static_cast<char16_t>(ch));
        break;
    }
    case 'c': {
        unsigned ch = 0;
        if (std::sscanf(a, "%u", &ch) == 1) character(ch);
        break;
    }
    case 't': {
        std::u16string s = cp_to_utf16(65001, std::string(a));
        for (char16_t ch : s) character(ch == u'\n' ? u'\r' : ch);
        break;
    }
    case 'w': {
        int d = 0;
        if (std::sscanf(a, "%d", &d) == 1) wheel(d);
        break;
    }
    case 'h': {
        int d = 0;
        if (std::sscanf(a, "%d", &d) == 1) wheel(d, true);
        break;
    }
    case 'm': {
        int x = 0, y = 0, by[2] = {};
        unsigned b = 0;
        const int n = std::sscanf(a, "%d %d %u %d %d", &x, &y, &b, &by[0], &by[1]);
        if (n >= 3) pointer(x, y, b, n == 5 ? by : nullptr);
        break;
    }
    case 'I':
        clipboard_set_image(line);
        break;
    case 'p': {
        std::string s;
        for (const char* p = a; *p; ++p) {
            if (*p == '\\' && p[1]) {
                ++p;
                if (*p == 'n') s += "\r\n";
                else s += *p;
            } else {
                s += *p;
            }
        }
        clipboard_set_text(cp_to_utf16(65001, s));
        break;
    }
    case 'd': {  // for debugging: the windows, in z-order
        std::function<void(Window*, int)> show = [&](Window* w, int depth) {
            for (Window* k = w->first_child(); k; k = k->next()) {
                const Rect &r = k->rect(), &cl = k->client();
                PN_INFO("[tree] %*s%llx %s '%s' %d,%d %dx%d client %d,%d %dx%d style %x ex %x%s%s layered %x surface %d%s", depth * 2, "",
                        k->hwnd, narrow(k->cls ? str(k->cls->name) : u"").c_str(), narrow(k->title()).c_str(), r.left,
                        r.top, r.width(), r.height(), cl.left, cl.top, cl.width(), cl.height(), k->style(), k->exstyle(),
                        k->visible() ? "" : " hidden", k->has_shape ? " shaped" : "", k->layered, k->surf != nullptr, k->glass ? " glass" : "");
                show(k, depth + 1);
            }
        };
        show(desktop(), 0);
        break;
    }
    case 'a': {
        unsigned pid = 0;
        if (std::sscanf(a, "%u", &pid) != 1) break;
        for (Window* k = desktop()->first_child(); k; k = k->next())
            if (k->pid == pid && k->visible() && !k->server_proc) {
                activate(nullptr, k);
                break;
            }
        break;
    }
    }
}

// NtUserSendInput(count, INPUT*, size of one) -> how many were taken
NTSYS(NtUserSendInput) {
    u32 n = c.arg32(0);
    if (!c.arg(1) || c.arg32(2) != 40) {
        set_last_error(c, 87);
        return 0;
    }
    if (n) input_came();
    for (u32 i = 0; i < n; ++i) {
        u64 at = c.arg(1) + u64(i) * 40, in = at + 8;
        u32 type = *gp<u32>(at);
        if (type == 1) {  // the keyboard
            u16 vk = *gp<u16>(in), scan = *gp<u16>(in + 2);
            u32 flags = *gp<u32>(in + 4);
            u64 extra = *gp<u64>(in + 16);
            bool up = flags & 2 /*KEYEVENTF_KEYUP*/;
            if (flags & 4 /*KEYEVENTF_UNICODE*/) {
                packet(keyboard_target(), static_cast<char16_t>(scan), !up);
            } else {
                const bool extended = flags & 1;
                if (flags & 8 /*KEYEVENTF_SCANCODE*/) vk = static_cast<u16>(vk_of_scan(scan | (extended ? 0xE000 : 0)));
                if (vk) key(static_cast<u8>(vk), !up, extended && vk == 0x0D, 0, true, extra, &c,
                            (flags & 8) ? (scan | (extended ? 0xE000u : 0u)) : 0);
            }
        } else if (type == 0) {  // the mouse
            i32 dx = *gp<i32>(in), dy = *gp<i32>(in + 4), data = *gp<i32>(in + 8);
            u32 flags = *gp<u32>(in + 12), buttons = input_state().buttons;
            i32 x = input_state().x, y = input_state().y;
            if (flags & 1) {  // MOUSEEVENTF_MOVE
                bool absolute = flags & 0x8000;
                x = absolute ? static_cast<i32>(i64(dx) * screen_w() / 65536) : x + dx;
                y = absolute ? static_cast<i32>(i64(dy) * screen_h() / 65536) : y + dy;
                keep_in_clip(x, y);
            }
            for (u32 b = 0; b < 3; ++b) {
                if (flags & (2u << (2 * b))) buttons |= 1u << b;
                if (flags & (4u << (2 * b))) buttons &= ~(1u << b);
            }
            const i32 by[2] = {(flags & 1) ? dx : 0, (flags & 1) ? dy : 0};
            if ((flags & 1) || buttons != input_state().buttons) pointer(x, y, buttons, (flags & 0x8001) == 0x8001 ? nullptr : by);
            if (flags & 0x800) wheel(data);
            if (flags & 0x1000) wheel(data, true);
        }
    }
    return n;
}

// ---- translation --------------------------------------------------------------------------

// NtUserTranslateMessage(MSG*, flags): WM_KEYDOWN -> WM_CHAR
NTSYS(NtUserTranslateMessage) {
    u64 m = c.arg(0);
    if (!m) return 0;
    u32 msg = *gp<u32>(m + 8);
    if (msg != 0x100 && msg != 0x104) return 0;
    Window* w = window(*gp<u64>(m));
    if (!w) return 0;
    u32 vk = static_cast<u32>(*gp<u64>(m + 0x10));
    const u8* keys = queue_of(w->tid).keys;
    Queue& q = queue_of(w->tid);
    const u32 mods = key_modifiers(keys);
    Typed t = typed_by(vk, mods, keys[0x14] & 1);
    if (const char16_t ch = input_state().types[vk & 0xFF]; ch && !(mods & 6)) t = {std::u16string(1, ch), false};
    if (vk == 0xE7 && q.packet) t = {std::u16string(1, q.packet), false};
    if (t.text.empty()) return 0;
    const bool alt = msg == 0x104;
    if (q.accent) t = {with_accent(q.accent, t.text[0]), false};
    q.accent = t.dead ? t.text[0] : 0;
    // WM_CHAR, WM_DEADCHAR and the same with Alt
    for (auto ch = t.text.rbegin(); ch != t.text.rend(); ++ch)
        q.posted.push_front(Msg{w->hwnd, (alt ? 0x106u : 0x102u) + (t.dead ? 1 : 0), *ch, *gp<u64>(m + 0x18), static_cast<u32>(now_ms()), 0, 0, false});
    return 1;
}

// NtUserToUnicodeEx(vk, scan, keystate[256], buffer, count, flags, hkl) -> characters, -1 for an accent.
// Flag 4: the accent that waits stays as it is.
NTSYS(NtUserToUnicodeEx) {
    u32 vk = c.arg32(0);
    const u8* ks = c.arg(2) ? gp<u8>(c.arg(2)) : nullptr;
    u64 buf = c.arg(3);
    i32 n = static_cast<i32>(c.arg32(4));
    if (!ks || !buf || n < 1) return 0;
    if (c.arg32(1) & 0x8000) return 0;  // the key goes up
    const u32 mods = key_modifiers(ks);
    Typed t = typed_by(vk, mods, ks[0x14] & 1);
    if (const char16_t ch = input_state().types[vk & 0xFF]; ch && !(mods & 6) && (input_state().keys[vk & 0xFF] & 0x80)) t = {std::u16string(1, ch), false};
    Queue& q = queue_of(w32(c).tid);
    if (vk == 0xE7 && q.packet) t = {std::u16string(1, q.packet), false};
    if (t.text.empty()) return 0;
    if (q.accent) t = {with_accent(q.accent, t.text[0]), false};
    if (!(c.arg32(5) & 4)) q.accent = t.dead ? t.text[0] : 0;
    const u32 len = std::min<u32>(static_cast<u32>(n), static_cast<u32>(t.text.size()));
    std::memcpy(gp<void>(buf), t.text.data(), len * 2);
    if (len < static_cast<u32>(n)) gp<char16_t>(buf)[len] = 0;
    return t.dead ? static_cast<u64>(-1) : len;
}

// NtUserGetCursorPos(POINT*)
NTSYS(NtUserGetCursorPos) {
    if (!c.arg(0)) return 0;
    i32 x, y;
    cursor_pos(x, y);
    gp<i32>(c.arg(0))[0] = x;
    gp<i32>(c.arg(0))[1] = y;
    return 1;
}

}  // namespace pn::win32k
