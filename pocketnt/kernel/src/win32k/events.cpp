// Window events: SetWinEventHook, and telling the hooks. Hooks are called on the thread that
// set them, when it looks for messages, as WINEVENT_OUTOFCONTEXT ones are; those that ask to
// run in the event's own process are treated the same.
#include "../log.hpp"
#include "../syscall.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

struct EventHook {
    u32 id, tid, pid;     // the owner
    u32 first, last;      // events
    u64 proc;
    u32 want_pid, want_tid, flags;
};
struct Hooks {
    svector<EventHook> v;
    u32 next = 1;
};
Hooks& hooks() { return shared_state<Hooks>(SLOT_HOOKS); }

// user32 asks the server information whether any hook wants an event before it reports one.
void publish() { *gp<u32>(server_info() + 0x764) = hooks().v.empty() ? 0 : ~0u; }

}  // namespace

void window_event(u32 event, u64 hwnd, i32 object, i32 child) {
    if (hooks().v.empty()) return;
    Window* w = window(hwnd);
    u32 tid = w ? w->tid : 0, pid = w ? w->pid : 0;
    for (EventHook& h : hooks().v) {
        if (event < h.first || event > h.last || (h.want_pid && h.want_pid != pid) || (h.want_tid && h.want_tid != tid)) continue;
        if ((h.flags & 1 /*SKIPOWNTHREAD*/) && h.tid == tid) continue;
        if ((h.flags & 2 /*SKIPOWNPROCESS*/) && h.pid == pid) continue;
        Queue* q = find_queue(h.tid);
        if (!q || q->events.size() > 1000) continue;
        Msg m{hwnd, event, u64(u32(object)) | u64(u32(child)) << 32, u64(h.id) | u64(tid) << 32, static_cast<u32>(now_ms())};
        q->events.push_back(m);
        q->notify(0x8);
    }
}

void deliver_events(Call& c, Queue& q) {
    for (size_t n = q.events.size(); n-- && !q.events.empty();) {
        Msg m = q.events.front();
        q.events.pop_front();
        struct {
            u64 proc, hook;
            u32 event, pad;
            u64 hwnd;
            i32 object, child;
            u32 tid, time;
        } in{};
        for (EventHook& h : hooks().v)
            if (h.id == static_cast<u32>(m.lParam)) in.proc = h.proc;
        if (!in.proc) continue;
        in.hook = static_cast<u32>(m.lParam);
        in.event = m.message;
        in.hwnd = m.hwnd;
        in.object = static_cast<i32>(m.wParam);
        in.child = static_cast<i32>(m.wParam >> 32);
        in.tid = static_cast<u32>(m.lParam >> 32);
        in.time = m.time;
        user_callback(c, CB_ClientWinEventProc, &in, sizeof in);
    }
}

void hooks_gone(u32 tid) {
    if (!session_has(SLOT_HOOKS)) return;
    std::erase_if(hooks().v, [&](const EventHook& h) { return h.tid == tid; });
    publish();
}

// NtUserSetWinEventHook(first, last, hmod, module, proc, pid, tid, flags) -> hook
NTSYS(NtUserSetWinEventHook) {
    if (!c.arg(4) || c.arg32(0) > c.arg32(1)) return 0;
    W32Thread& t = w32(c);
    queue_of(t.tid);
    EventHook h{hooks().next++, t.tid, static_cast<u32>(process().pid), c.arg32(0), c.arg32(1), c.arg(4), c.arg32(5), c.arg32(6), c.arg32(7)};
    hooks().v.push_back(h);
    publish();
    return h.id;
}

NTSYS(NtUserUnhookWinEvent) {
    size_t n = std::erase_if(hooks().v, [&](const EventHook& h) { return h.id == c.arg32(0); });
    publish();
    return n != 0;
}

// NtUserNotifyWinEvent(event, hwnd, object, child)
NTSYS(NtUserNotifyWinEvent) {
    window_event(c.arg32(0), c.arg(1), static_cast<i32>(c.arg32(2)), static_cast<i32>(c.arg32(3)));
    return 0;
}

}  // namespace pn::win32k
