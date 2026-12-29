// Window classes.
#include <cstring>

#include "../boot.hpp"
#include "../image.hpp"
#include "../log.hpp"
#include "../nls.hpp"
#include "../syscall.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

struct Classes {
    svector<WndClass*> all;
};
Classes& classes() { return shared_state<Classes>(SLOT_CLASSES); }

// CLS, as user32 reads it through WND.pcls.
namespace cls {
constexpr u64 atom = 0x02;            // u16 (GCW_ATOM)
constexpr u64 flags = 0x06;           // u16 CSF_*
constexpr u64 style = 0x08;
constexpr u64 cbclsExtra = 0x0c;
constexpr u64 menuNameA = 0x10;
constexpr u64 lpfnWndProc = 0x20;
constexpr u64 menuNameW = 0x28;
constexpr u64 hIconSm = 0x38;
constexpr u64 hModule = 0x40;
constexpr u64 hbrBackground = 0x48;
constexpr u64 cbwndExtra = 0x50;
constexpr u64 extra = 0x58;
}  // namespace cls

}  // namespace

// The name in the ANSI code page: GetClassNameA reads it from the class's memory, without asking the kernel.
u64 ansi_name(const std::u16string& name) {
    const std::string a = cp_from_utf16(g_config.acp, name);
    const u64 h = heap_alloc(a.size() + 1);
    std::memcpy(gp<void>(h), a.c_str(), a.size() + 1);
    return h;
}

Name read_name(u64 p, bool large) {
    Name n;
    if (!p) return n;
    if (p < 0x10000) {
        n.atom = static_cast<u16>(p);
        return n;
    }
    u32 len = *gp<u32>(p) & 0xFFFF;  // UNICODE_STRING.Length, or the low half of LARGE_STRING.Length
    u64 buf = *gp<u64>(p + 8);
    if (buf && buf < 0x10000) {
        n.atom = static_cast<u16>(buf);
        return n;
    }
    const bool ansi = large && (*gp<u32>(p + 4) & 0x80000000u);  // bAnsi; padding in a UNICODE_STRING, which may hold anything
    if (!buf) return n;
    if (ansi) {
        n.text = cp_to_utf16(g_config.acp, std::string(gp<char>(buf), *gp<u32>(p)));
    } else {
        n.text.assign(gp<char16_t>(buf), len / 2);
    }
    return n;
}

// No module means the program itself.
static u64 module_or_program(u64 hinst) { return hinst || !t_self ? hinst : *gp<u64>(*gp<u64>(t_self->teb + 0x60) + 0x10); }

WndClass* find_class(const Name& name, u64 hinst) {
    bool any_module = !hinst;  // the program's own come first, then those of any of its modules
    hinst = module_or_program(hinst);
    u16 atom = name.atom;
    if (!atom && !name.text.empty() && !nt_success(atom_find(user_atoms(), name.text, atom))) return nullptr;
    UserGuard g;
    WndClass *global = nullptr, *system = nullptr, *other = nullptr;
    u32 pid = current_pid();
    for (WndClass* k : classes().all) {
        if (k->pid != pid || k->atom != atom) continue;
        if (!k->global && !k->system && k->hinst == hinst) return k;
        if (k->global && !global) global = k;
        if (k->system && !system) system = k;
        if (any_module && !k->global && !k->system && !other) other = k;
    }
    return other ? other : global ? global : system;
}

namespace {

// Registers a class (and takes it): its atom, its CLS in the desktop heap. Returns the atom, or 0.
u16 add_class(WndClass* k, const Name& plain, Name versioned, u64 menu_a, u64 menu_w) {
    if (versioned.atom == 0 && versioned.text.empty()) versioned = plain;
    k->global = (k->style & 0x4000) != 0;  // CS_GLOBALCLASS
    k->system = k->fnid != 0;
    k->pid = current_pid();
    if (k->cbcls < 0 || k->cbwnd < 0 || k->cbcls > 40000 || k->cbwnd > 40000) return 0;
    if (versioned.atom) {
        k->atom = versioned.atom;
    } else if (!nt_success(atom_add(user_atoms(), versioned.text, k->atom))) {
        return 0;
    }
    std::u16string name = plain.atom ? versioned.text : plain.text;
    if (name.empty()) atom_name(user_atoms(), k->atom, name);
    k->name = sstr(name);
    for (WndClass* o : classes().all) {
        if (o->pid != k->pid || o->atom != k->atom) continue;
        if (k->system ? o->system : (!o->system && (o->hinst == k->hinst || (o->global && k->global)))) {
            PN_INFO("[win32k] class '%s' (atom %x '%s') exists", narrow(name).c_str(), k->atom, narrow(versioned.text).c_str());
            return 0;  // ERROR_CLASS_ALREADY_EXISTS
        }
    }
    u64 p = heap_alloc(cls::extra + u64(k->cbcls));
    std::memset(gp<void>(p), 0, cls::extra + u64(k->cbcls));
    k->cls = p;
    *gp<u16>(p + 0) = k->atom;
    *gp<u16>(p + cls::atom) = k->atom;
    *gp<u16>(p + cls::flags) = static_cast<u16>(k->flags);
    *gp<u32>(p + cls::style) = k->style;
    *gp<i32>(p + cls::cbclsExtra) = k->cbcls;
    *gp<u64>(p + cls::lpfnWndProc) = k->wndproc;
    *gp<u64>(p + cls::menuNameA) = menu_a;
    *gp<u64>(p + cls::menuNameW) = menu_w;
    *gp<u64>(p + cls::hIconSm) = k->icon_small;
    *gp<u64>(p + cls::hModule) = k->hinst;
    *gp<u64>(p + cls::hbrBackground) = k->background;
    *gp<i32>(p + cls::cbwndExtra) = k->cbwnd;
    *gp<u64>(p + kClassNameA) = ansi_name(name);
    classes().all.push_back(k);
    PN_TRACE("[win32k] class '%s' atom %x fnid %x", narrow(name).c_str(), k->atom, k->fnid);
    return k->atom;
}

// The controls win32k provides to every process, with procedures from user32's client table.
struct SystemClass {
    const char16_t* name;
    u32 fnid;
    int pfn;
    u32 style;
    i32 cbwnd;
    u64 background;  // COLOR_* + 1
};
constexpr SystemClass kSystemClasses[] = {
    {u"ScrollBar", 0x29A, 0, 0x8B, 8, 0},
    {u"#32772", 0x29B, 1, 0, 0, 0},          // icon title
    {u"#32768", 0x29C, 2, 0x20808, 16, 0},   // menu
    {u"Message", 0x29F, 5, 0, 0, 0},
    {u"#32771", 0x2A0, 6, 0, 8, 0},          // switch
    {u"Button", 0x2A1, 7, 0x8B, 8, 0},
    {u"ComboBox", 0x2A2, 8, 0x8B, 8, 0},
    {u"ComboLBox", 0x2A3, 9, 0x20808, 8, 0},
    {u"#32770", 0x2A4, 10, 0x808, 30, 0},    // dialog
    {u"Edit", 0x2A5, 11, 0x88, 8, 0},
    {u"ListBox", 0x2A6, 12, 0x88, 8, 0},
    {u"MDIClient", 0x2A7, 13, 0, 16, 13},
    {u"Static", 0x2A8, 14, 0x88, 8, 0},
    {u"IME", 0x2A9, 15, 0, 8, 0},
    {u"Ghost", 0x2AA, 16, 0, 8, 0},
};

}  // namespace

void register_system_classes(Call& c) {
    static bool done = false;  // in this process
    if (done) return;
    done = true;
    {
        u64 psi = server_info();
        // Those of DDE are user32's own. It registers them by name, and makes their windows by the atoms from here.
        static const char16_t* const dde[] = {u"DDEMLEvent", u"DDEMLMom", u"DDEML16Bit", u"DDEMLAnsiClient", u"DDEMLUnicodeClient",
                                              u"DDEMLAnsiServer", u"DDEMLUnicodeServer"};
        for (u32 i = 0; i < std::size(dde); ++i)
            if (u16 atom = 0; nt_success(atom_add(user_atoms(), dde[i], atom))) gp<u16>(psi + srv::atomSysClass)[8 + i] = atom;
        for (const SystemClass& sc : kSystemClasses) {
            auto* k = shm_new<WndClass>();
            k->style = sc.style | 0x4000;  // CS_GLOBALCLASS
            k->wndproc = client_pfn(c, sc.pfn);
            k->cbwnd = sc.cbwnd;
            k->background = sc.background;
            k->fnid = sc.fnid;
            Name n;
            n.text = sc.name;
            // Dialog templates name the controls by number: the server information has the atoms.
            static const u32 order[] = {0x2A1, 0x2A5, 0x2A8, 0x2A6, 0x29A, 0x2A2, 0x2A7, 0x2A3, 0, 0, 0, 0, 0, 0, 0,
                                        0x2A9, 0x2AA, 0, 0x2A4, 0x29C, 0x2A0, 0x29B, 0, 0, 0x29F};
            bool added = add_class(k, n, n, 0, 0);
            for (u32 i = 0; added && i < std::size(order); ++i)
                if (order[i] == sc.fnid) gp<u16>(psi + srv::atomSysClass)[i] = k->atom;
            if (!added) shm_delete(k);
            // What a window of the class must have, which the control checks before it
            // takes the window.
            *gp<u16>(psi + srv::mpFnid_cbwndExtra + 2 * (sc.fnid - 0x29A)) = static_cast<u16>(sc.cbwnd);
        }
    }
}

// NtUserRegisterClassExWOW(WNDCLASSEXW*, PUNICODE_STRING ClassName, PUNICODE_STRING ClassNameVersioned,
//                          CLSMENUNAME*, fnid, flags, pWow) -> atom
NTSYS(NtUserRegisterClassExWOW) {
    u64 wc = c.arg(0);
    Name plain = read_name(c.arg(1)), versioned = read_name(c.arg(2));
    u64 menu = c.arg(3);
    if (!wc) return 0;
    register_system_classes(c);
    // user32 registers its own controls when a window first names one. They are there already.
    if (c.arg32(4) >= 0x29A && c.arg32(4) <= 0x2AA)
        if (WndClass* have = find_class(plain, 0); have && have->system) return have->atom;
    auto* k = shm_new<WndClass>();
    k->style = *gp<u32>(wc + 0x04);
    k->wndproc = *gp<u64>(wc + 0x08);
    k->cbcls = *gp<i32>(wc + 0x10);
    k->cbwnd = *gp<i32>(wc + 0x14);
    k->hinst = module_or_program(*gp<u64>(wc + 0x18));
    k->icon = *gp<u64>(wc + 0x20);
    k->cursor = *gp<u64>(wc + 0x28);
    k->background = *gp<u64>(wc + 0x30);
    k->icon_small = *gp<u64>(wc + 0x48);
    k->fnid = c.arg32(4);
    k->flags = c.arg32(5);  // 2: an ANSI procedure
    if (bool ansi = false; unwrap_proc(k->wndproc, ansi)) k->flags = (k->flags & ~2u) | (ansi ? 2 : 0);
    u16 atom = add_class(k, plain, versioned, menu ? *gp<u64>(menu) : 0, menu ? *gp<u64>(menu + 8) : 0);
    if (!atom) {
        shm_delete(k);
        set_last_error(c, 1410);  // ERROR_CLASS_ALREADY_EXISTS
    }
    return atom;
}

// NtUserUnregisterClass(PUNICODE_STRING, hInstance, CLSMENUNAME*)
NTSYS(NtUserUnregisterClass) {
    Name n = read_name(c.arg(0));
    u64 hinst = c.arg(1);
    auto k = find_class(n, hinst);
    if (!k || k->system) return 0;
    if (k->windows > 0) {
        set_last_error(c, 1412);  // ERROR_CLASS_HAS_WINDOWS
        return 0;
    }
    std::erase(classes().all, k);
    if (const u64 menu = c.arg(2)) {  // user32 frees the names it had made
        *gp<u64>(menu) = *gp<u64>(k->cls + cls::menuNameA);
        *gp<u64>(menu + 8) = *gp<u64>(k->cls + cls::menuNameW);
        *gp<u64>(menu + 16) = 0;
    }
    heap_free(*gp<u64>(k->cls + kClassNameA));
    heap_free(k->cls);
    shm_delete(k);
    return 1;
}

// A class's procedure for who takes text as ANSI, or as Unicode. The controls have one for each: Delphi's programs make their
// own classes of them, and give these ANSI text.
static u64 proc_for(Call& c, const WndClass& k, bool ansi) {
    const bool is_ansi = k.flags & 2;
    if (is_ansi == ansi) return k.wndproc;
    if (k.system)
        for (const SystemClass& sc : kSystemClasses)
            if (sc.fnid == k.fnid)
                if (const u64 p = client_pfn(c, sc.pfn, ansi)) return p;
    return call_proc_handle(c, k.wndproc, is_ansi);
}

// NtUserGetClassInfoEx(hInstance, PUNICODE_STRING, WNDCLASSEXW*, LPWSTR* MenuName, bAnsi) -> atom
NTSYS(NtUserGetClassInfoEx) {
    register_system_classes(c);
    auto k = find_class(read_name(c.arg(1)), c.arg(0));
    if (!k) {
        const Name n = read_name(c.arg(1));
        PN_TRACE("[win32k] no class '%s' (atom %x) of module %llx", narrow(n.text).c_str(), n.atom, (unsigned long long)c.arg(0));
        set_last_error(c, 1411);  // ERROR_CLASS_DOES_NOT_EXIST: user32 then loads the DLL that has it
        return 0;
    }
    u64 wc = c.arg(2);
    if (wc) {
        *gp<u32>(wc + 0x04) = k->style;
        *gp<u64>(wc + 0x08) = proc_for(c, *k, c.arg32(4) != 0);
        *gp<i32>(wc + 0x10) = k->cbcls;
        *gp<i32>(wc + 0x14) = k->cbwnd;
        *gp<u64>(wc + 0x18) = k->hinst;
        *gp<u64>(wc + 0x20) = k->icon;
        *gp<u64>(wc + 0x28) = k->cursor;
        *gp<u64>(wc + 0x30) = k->background;
        *gp<u64>(wc + 0x38) = *gp<u64>(k->cls + cls::menuNameW);
        *gp<u64>(wc + 0x40) = 0;
        *gp<u64>(wc + 0x48) = k->icon_small;
    }
    if (c.arg(3)) *gp<u64>(c.arg(3)) = *gp<u64>(k->cls + cls::menuNameW);
    return k->atom;
}

// NtUserGetClassName(hwnd, bReal, PUNICODE_STRING) -> characters
NTSYS(NtUserGetClassName) {
    Window* w = window(c.arg(0));
    u64 us = c.arg(2);
    if (!w || !us) return 0;
    u16 max = *gp<u16>(us + 2);
    u64 buf = *gp<u64>(us + 8);
    if (!buf || max < 2) return 0;
    const sstring& name = w->cls->name;
    u32 n = std::min<u32>(static_cast<u32>(name.size()), max / 2 - 1);
    std::memcpy(gp<void>(buf), name.data(), n * 2);
    gp<char16_t>(buf)[n] = 0;
    *gp<u16>(us) = static_cast<u16>(n * 2);
    return n;
}

// NtUserSetClassLongPtr(hwnd, index, value, bAnsi) -> old value
static u64 set_class_long(Call& c, u64 v, bool wide) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    WndClass& k = *w->cls;
    i32 index = static_cast<i32>(c.arg32(1));
    if (!wide && !g_wow && (index == -8 || index == -10 || index == -12 || index == -14 || index == -16 || index == -24 || index == -34)) {
        set_last_error(c, 1413);  // ERROR_INVALID_INDEX
        return 0;
    }
    bool ansi = c.arg32(3) != 0;
    u64 old = 0;
    switch (index) {
    case -8: {  // GCLP_MENUNAME
        u64 slot = ansi ? cls::menuNameA : cls::menuNameW;
        old = *gp<u64>(k.cls + slot);
        *gp<u64>(k.cls + slot) = v;
        break;
    }
    case -10: old = k.background; k.background = v; *gp<u64>(k.cls + cls::hbrBackground) = v; break;
    case -12: old = k.cursor; k.cursor = v; break;
    case -14: old = k.icon; k.icon = v; break;
    case -16: old = k.hinst; k.hinst = v; *gp<u64>(k.cls + cls::hModule) = v; break;
    case -34: old = k.icon_small; k.icon_small = v; *gp<u64>(k.cls + cls::hIconSm) = v; break;
    case -24: {  // GCLP_WNDPROC
        old = k.wndproc;
        bool proc_ansi = ansi;
        if (unwrap_proc(v, proc_ansi)) {
            k.flags = (k.flags & ~2u) | (proc_ansi ? 2u : 0u);
            *gp<u16>(k.cls + cls::flags) = static_cast<u16>(k.flags);
        }
        k.wndproc = v;
        *gp<u64>(k.cls + cls::lpfnWndProc) = v;
        break;
    }
    case -26: old = k.style; k.style = static_cast<u32>(v); *gp<u32>(k.cls + cls::style) = k.style; break;
    default: {
        i32 width = wide ? 8 : 4;
        if (index >= 0 && index + width <= k.cbcls) {
            if (wide) {
                old = *gp<u64>(k.cls + cls::extra + index);
                *gp<u64>(k.cls + cls::extra + index) = v;
            } else {
                old = *gp<u32>(k.cls + cls::extra + index);
                *gp<u32>(k.cls + cls::extra + index) = static_cast<u32>(v);
            }
        } else {
            PN_INFO("[win32k] NtUserSetClassLong%s(%d) is not implemented", wide ? "Ptr" : "", index);
            set_last_error(c, 1413);  // ERROR_INVALID_INDEX
        }
        break;
    }
    }
    return old;
}
NTSYS(NtUserSetClassLongPtr) { return set_class_long(c, c.arg(2), true); }
NTSYS(NtUserSetClassLong) { return set_class_long(c, c.arg32(2), false); }

// NtUserGetClassIcoCur(hwnd, index): GCLP_HCURSOR -12, GCLP_HICON -14, GCLP_HICONSM -34
NTSYS(NtUserGetClassIcoCur) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    switch (static_cast<i32>(c.arg32(1))) {
    case -12: return w->cls->cursor;
    case -14: return w->cls->icon;
    case -34: return w->cls->icon_small;
    }
    return 0;
}

u32 current_pid() { return static_cast<u32>(process().pid); }

void classes_gone(u32 pid) {
    auto& all = classes().all;
    for (size_t i = 0; i < all.size();) {
        if (all[i]->pid == pid && all[i]->windows <= 0) {
            heap_free(*gp<u64>(all[i]->cls + kClassNameA));
            heap_free(all[i]->cls);
            shm_delete(all[i]);
            all.erase(all.begin() + static_cast<ptrdiff_t>(i));
        } else {
            ++i;
        }
    }
}

// NtUserGetClassLongPtr is not a service: user32 reads CLS; icons and cursors come from here.
u64 class_icon(Window* w, bool small) { return small ? w->cls->icon_small : w->cls->icon; }

}  // namespace pn::win32k
