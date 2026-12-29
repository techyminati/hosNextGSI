// The clipboard: one per session. Data in global memory is kept as copies in the session;
// text also goes in and out to the phone's own clipboard (host.cpp).
#include <algorithm>
#include <cstring>

#include "../boot.hpp"
#include "../nls.hpp"
#include "../syscall.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

struct ClipItem {
    u32 format = 0;
    u64 handle = 0;     // a memory handle (TYPE_CLIPDATA), or what the program gave
    bool global = false;
    bool delayed = false;  // the owner renders it when asked
    i32 bmp_w = 0, bmp_h = 0;  // CF_BITMAP: its pixels, since GDI objects belong to a process
    svector<u32> pixels;
};

struct Clip {
    svector<ClipItem*> items;
    u64 owner = 0, open_window = 0;
    u32 open_thread = 0;
    u64 viewer = 0;
    svector<u64> listeners;
    u32 sequence = 1;
    bool changed = false;
};
Clip& clip() { return shared_state<Clip>(SLOT_CLIPBOARD); }

// A block of memory with a user handle: {u64 handle; u64 size; bytes}.
u64 mem_handle(const void* p, u64 n) {
    u64 obj = heap_alloc(16 + n);
    u64 h = handle_alloc(TYPE_CLIPDATA, obj, 0);
    *gp<u64>(obj + 8) = n;
    if (n) std::memcpy(gp<void>(obj + 16), p, n);
    return h;
}

void drop(ClipItem* i) {
    if (i->global && i->handle)
        if (u64 obj = handle_object(i->handle, TYPE_CLIPDATA)) {
            handle_free(i->handle);
            heap_free(obj);
        }
    shm_delete(i);
}

void clear() {
    for (ClipItem* i : clip().items) drop(i);
    clip().items.clear();
}

ClipItem* find(u32 format) {
    for (ClipItem* i : clip().items)
        if (i->format == format) return i;
    return nullptr;
}

bool is_text(u32 f) { return f == 1 || f == 7 || f == 13; }

// The item a format is had from: itself, or for text any other text format.
ClipItem* source(u32 format) {
    if (ClipItem* i = find(format)) return i;
    if (is_text(format))
        for (u32 f : {13u, 1u, 7u})
            if (ClipItem* i = find(f)) return i;
    return nullptr;
}

void put(ClipItem* n) {
    if (ClipItem* old = find(n->format)) {
        std::erase(clip().items, old);
        drop(old);
    }
    clip().items.push_back(n);
    ++clip().sequence;
    clip().changed = true;
    display().ev.notify_all();
}

void announce() {
    Clip& k = clip();
    if (!k.changed) return;
    k.changed = false;
    for (u64 h : k.listeners)
        if (Window* w = window(h)) post_message(w, 0x31D /*WM_CLIPBOARDUPDATE*/, 0, 0);
    if (Window* v = window(k.viewer)) send_notify(v, 0x308 /*WM_DRAWCLIPBOARD*/, 0, 0);
}

}  // namespace

u32 clipboard_sequence() { return clip().sequence; }

void clipboard_gone(u32 pid) {
    Clip& k = clip();
    if (Queue* q = find_queue(k.open_thread); k.open_thread && (!q || q->pid == pid)) k.open_thread = 0;
    std::erase_if(k.items, [](ClipItem* i) {
        if (!i->delayed || window(clip().owner)) return false;
        drop(i);
        return true;
    });
    std::erase_if(k.listeners, [](u64 h) { return !window(h); });
}

bool clipboard_text(std::u16string& s) {
    ClipItem* i = source(13);
    u64 obj = i && i->global ? handle_object(i->handle, TYPE_CLIPDATA) : 0;
    if (!obj) return false;
    u64 n = *gp<u64>(obj + 8);
    if (i->format == 13) {
        s.assign(gp<char16_t>(obj + 16), n / 2);
    } else {
        std::string a(gp<char>(obj + 16), n);
        s = cp_to_utf16(i->format == 7 ? g_config.oemcp : g_config.acp, a);
    }
    if (size_t z = s.find(u'\0'); z != std::u16string::npos) s.resize(z);
    return true;
}

void clipboard_set_text(const std::u16string& s) {
    clear();
    clip().owner = 0;
    auto* i = shm_new<ClipItem>();
    i->format = 13;
    i->global = true;
    i->handle = mem_handle(s.c_str(), (s.size() + 1) * 2);
    put(i);
    announce();
}

// NtUserOpenClipboard(hwnd, u32* emptyClient)
NTSYS(NtUserOpenClipboard) {
    Clip& k = clip();
    u32 me = w32(c).tid;
    if (c.arg(1)) *gp<u32>(c.arg(1)) = 1;  // forget handles user32 cached
    if (k.open_thread && k.open_thread != me && find_queue(k.open_thread)) {
        set_last_error(c, 5);
        return 0;
    }
    if (c.arg(0) && !window(c.arg(0))) return 0;
    k.open_thread = me;
    k.open_window = c.arg(0);
    return 1;
}

NTSYS(NtUserCloseClipboard) {
    Clip& k = clip();
    if (k.open_thread != w32(c).tid) {
        set_last_error(c, 1418);  // ERROR_CLIPBOARD_NOT_OPEN
        return 0;
    }
    k.open_thread = 0;
    k.open_window = 0;
    announce();
    return 1;
}

NTSYS(NtUserEmptyClipboard) {
    Clip& k = clip();
    if (k.open_thread != w32(c).tid) {
        set_last_error(c, 1418);
        return 0;
    }
    if (Window* o = window(k.owner)) send_message(c, o, 0x307 /*WM_DESTROYCLIPBOARD*/, 0, 0, 2000);
    clear();
    k.owner = k.open_window;
    ++k.sequence;
    k.changed = true;
    return 1;
}

// NtUserConvertMemHandle(ptr, size) -> a memory handle
NTSYS(NtUserConvertMemHandle) {
    if (!c.arg(0) || c.arg32(1) > (256u << 20)) return 0;
    return mem_handle(gp<void>(c.arg(0)), c.arg32(1));
}

// NtUserCreateLocalMemHandle(h, buffer, size, u32* needed): the contents of a memory handle
NTSYS(NtUserCreateLocalMemHandle) {
    u64 obj = handle_object(c.arg(0), TYPE_CLIPDATA);
    if (!obj) return st::INVALID_HANDLE;
    u64 n = *gp<u64>(obj + 8);
    if (c.arg(3)) *gp<u32>(c.arg(3)) = static_cast<u32>(n);
    if (!c.arg(1) || c.arg32(2) < n) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(c.arg(1)), gp<void>(obj + 16), n);
    return st::SUCCESS;
}

// NtUserSetClipboardData(format, handle, {u32 bGlobalHandle, bIncSerialNumber}*)
NTSYS(NtUserSetClipboardData) {
    Clip& k = clip();
    u32 format = c.arg32(0);
    u64 h = c.arg(1);
    if (!format) return 0;
    bool rendering = window(k.owner) && window(k.owner)->tid == w32(c).tid;  // in answer to WM_RENDERFORMAT
    if (k.open_thread != w32(c).tid && !rendering) {
        set_last_error(c, 1418);
        return 0;
    }
    auto* i = shm_new<ClipItem>();
    i->format = format;
    i->handle = h;
    i->global = c.arg(2) && *gp<u32>(c.arg(2)) != 0;
    i->delayed = h == 0;
    if (format == 2 && h)
        if (auto b = gdi_get_as<Bitmap>(h, GDI_BITMAP)) {
            i->bmp_w = b->width;
            i->bmp_h = b->height;
            for (i32 y = 0; y < b->height; ++y) i->pixels.insert(i->pixels.end(), b->row(y), b->row(y) + b->width);
        }
    put(i);
    return 1;
}

// NtUserGetClipboardData(format, {u32 formatFound, bGlobalHandle; u64 hLocale}*) -> handle
NTSYS(NtUserGetClipboardData) {
    Clip& k = clip();
    if (k.open_thread != w32(c).tid) {
        set_last_error(c, 1418);
        return 0;
    }
    ClipItem* i = source(c.arg32(0));
    if (i && i->delayed) {
        u32 f = i->format;
        if (Window* o = window(k.owner)) send_message(c, o, 0x305 /*WM_RENDERFORMAT*/, f, 0, 5000);
        i = find(f);
        if (i && i->delayed) i = nullptr;
    }
    if (!i) return 0;
    if (u64 p = c.arg(1)) {
        gp<u32>(p)[0] = i->format;
        gp<u32>(p)[1] = i->global;
        *gp<u64>(p + 8) = 0;
    }
    if (i->format == 2 && !i->pixels.empty()) {
        auto b = std::make_shared<Bitmap>();
        b->width = i->bmp_w;
        b->height = i->bmp_h;
        b->pixels.assign(i->pixels.begin(), i->pixels.end());
        return gdi_insert(b);
    }
    return i->handle;
}

NTSYS(NtUserIsClipboardFormatAvailable) { return source(c.arg32(0)) != nullptr; }

static std::vector<u32> formats() {
    std::vector<u32> v;
    bool text = false;
    for (ClipItem* i : clip().items) {
        v.push_back(i->format);
        text = text || is_text(i->format);
    }
    if (text)
        for (u32 f : {13u, 1u, 7u})
            if (std::find(v.begin(), v.end(), f) == v.end()) v.push_back(f);
    return v;
}

NTSYS(NtUserCountClipboardFormats) { return formats().size(); }

// NtUserEnumClipboardFormats(previous) -> next, or 0
NTSYS(NtUserEnumClipboardFormats) {
    std::vector<u32> v = formats();
    set_last_error(c, 0);
    u32 prev = c.arg32(0);
    if (!prev) return v.empty() ? 0 : v[0];
    for (size_t i = 0; i + 1 < v.size(); ++i)
        if (v[i] == prev) return v[i + 1];
    return 0;
}

// NtUserGetUpdatedClipboardFormats(u32* formats, count, u32* out)
NTSYS(NtUserGetUpdatedClipboardFormats) {
    std::vector<u32> v = formats();
    if (c.arg(2)) *gp<u32>(c.arg(2)) = static_cast<u32>(v.size());
    if (c.arg32(1) < v.size()) {
        set_last_error(c, 122);
        return 0;
    }
    for (size_t i = 0; i < v.size(); ++i) gp<u32>(c.arg(0))[i] = v[i];
    return 1;
}

// NtUserGetPriorityClipboardFormat(u32* list, count)
NTSYS(NtUserGetPriorityClipboardFormat) {
    if (clip().items.empty()) return 0;
    for (u32 i = 0; i < c.arg32(1); ++i)
        if (source(gp<u32>(c.arg(0))[i])) return gp<u32>(c.arg(0))[i];
    return static_cast<u64>(-1);
}

NTSYS(NtUserGetClipboardOwner) { return window(clip().owner) ? clip().owner : 0; }
NTSYS(NtUserGetOpenClipboardWindow) { return clip().open_thread ? clip().open_window : 0; }
NTSYS(NtUserGetClipboardSequenceNumber) { return clip().sequence; }
NTSYS(NtUserGetClipboardViewer) { return window(clip().viewer) ? clip().viewer : 0; }

NTSYS(NtUserSetClipboardViewer) {
    Window* w = window(c.arg(0));
    if (!w) return 0;
    u64 old = window(clip().viewer) ? clip().viewer : 0;
    clip().viewer = w->hwnd;
    send_message(c, w, 0x308, 0, 0);
    return old;
}
NTSYS(NtUserChangeClipboardChain) {
    if (clip().viewer == c.arg(0)) clip().viewer = c.arg(1);
    else if (Window* v = window(clip().viewer)) send_message(c, v, 0x30D /*WM_CHANGECBCHAIN*/, c.arg(0), c.arg(1), 2000);
    return 1;
}

NTSYS(NtUserAddClipboardFormatListener) {
    if (!window(c.arg(0))) return 0;
    auto& l = clip().listeners;
    if (std::find(l.begin(), l.end(), c.arg(0)) == l.end()) l.push_back(c.arg(0));
    return 1;
}
NTSYS(NtUserRemoveClipboardFormatListener) { return std::erase(clip().listeners, c.arg(0)) != 0; }

// Programs may always use the clipboard here.
NTSYS(NtUserCheckProcessForClipboardAccess) {
    if (c.arg(1)) *gp<u32>(c.arg(1)) = 3;
    return 1;
}

}  // namespace pn::win32k
