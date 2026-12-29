// GUI threads: what a thread gets on its first win32k call, and thread state queries.
#include <mutex>

#include "../boot.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "internal.hpp"
#include "win32k.hpp"
#include "window.hpp"

namespace pn::win32k {

void show_composition(bool on) {
    static thread_local bool hidden = false;
    if (on != hidden || !t_self || !t_self->win32) return;
    hidden = !on;
    *gp<u64>(t_self->teb + ci::Teb + ci::pDeskInfo) = desktop_info(on);
}

void thread_attach(Call& c) {
    Thread* th = c.th;
    if (!th || th->win32) return;
    auto* t = new W32Thread;
    t->tid = static_cast<u32>(th->tid);
    t->teb = th->teb;
    th->win32 = t;
    // TEB->Win32ThreadInfo: user32 tests it to know the thread is a GUI thread and compares
    // it with the owner of handle entries, which here is the thread id.
    *gp<u64>(th->teb + 0x78) = t->tid;
    u64 cinfo = th->teb + ci::Teb;
    if (windows_mobile()) {  // no queue, desktop or callbacks: MinUser.dll has its own, and the rest of this block
        *gp<u32>(cinfo + ci::dwExpWinVer) = program_version();
        PN_INFO("[win32k] thread %u is a GUI thread", t->tid);
        return;
    }
    *gp<u64>(cinfo + ci::pDeskInfo) = desktop_info();
    *gp<u64>(cinfo + ci::ulClientDelta) = 0;
    const u32 version = program_version();
    *gp<u32>(cinfo + ci::dwExpWinVer) = version;
    if (version < 0x600) *gp<u32>(cinfo + ci::dwCompatFlags2) |= 1u << 29;
    PN_INFO("[win32k] thread %u is a GUI thread", t->tid);
    queue_of(t->tid);
    desktop();  // user32 reads GetDesktopWindow from the desktop information
    // user32 finishes its side of the conversion (ClientThreadSetup).
    u64 peb = *gp<u64>(th->teb + 0x60);
    // A program with windows finds the visual style in place, as after a logon.
    static std::once_flag once;
    if (*gp<u32>(peb + 0x128) == 2 /*IMAGE_SUBSYSTEM_WINDOWS_GUI*/) std::call_once(once, want_theme);
    if (*gp<u64>(peb + 0x58)) {
        NTSTATUS s = user_callback(c, CB_ClientThreadSetup, nullptr, 0);
        if (!nt_success(s)) PN_INFO("[win32k] ClientThreadSetup failed: 0x%x", s);
    }
}

W32Thread& w32(Call& c) {
    if (!c.th->win32) thread_attach(c);
    auto& t = *static_cast<W32Thread*>(c.th->win32);
    update_hooks(t);
    return t;
}

// NtUserGetThreadState(Routine)
NTSYS(NtUserGetThreadState) { return thread_state(c, c.arg32(0)); }

}  // namespace pn::win32k
