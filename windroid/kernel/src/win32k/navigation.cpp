// Windows of apps that have a visual of the system's (NtModerncore*NavigationWindow*). An app's view is no window of
// win32k: its handle is a number that CoreUIComponents.dll in sihost.exe gives out. That DLL registers the number here
// with the app's process, and ends its own process if that fails. The shell then asks for the visual by the number and
// shows the app in it.
#include "../dcomp/driver.hpp"
#include "../deaths.hpp"
#include "../syscall.hpp"
#include "host.hpp"
#include "internal.hpp"

namespace pn::win32k {

namespace {

struct NavigationWindow {
    u32 pid;     // the app's: with it, the window goes
    u64 visual;  // an object of DirectComposition
    bool has_target;  // the app shows something in it: there may be one target for each
};
struct Navigation {
    smap<u32, NavigationWindow> windows;
};
Navigation& navigation() { return shared_state<Navigation>(SLOT_NAVIGATION); }  // with the user lock

// The driver is called without the user lock (driver.hpp), so what leaves the table is let go of afterwards.
void drop(const std::vector<u64>& visuals) {
    for (u64 v : visuals) dcomp::release_system_visual(v);
}

void process_died(const Death& d) {
    if (!session_has(SLOT_NAVIGATION)) return;
    std::vector<u64> gone;
    {
        UserGuard g;
        std::erase_if(navigation().windows, [&](auto& e) { return e.second.pid == d.pid && (gone.push_back(e.second.visual), true); });
    }
    drop(gone);
}

// On Windows these three are for members of the navigation service's group, once dwm.exe has said which that is
// (NtModerncoreSetNavigationServiceSid). Nothing in this system does, and until then they are for everybody.

NTSTATUS add_window(Call& c) {  // (window, process id)
    const u32 window = c.arg32(0);
    {
        UserGuard g;
        if (navigation().windows.contains(window)) return st::INVALID_PARAMETER;
    }
    u64 visual;
    const NTSTATUS s = dcomp::create_system_visual(visual);
    if (!nt_success(s)) return s;
    bool added;
    {
        UserGuard g;
        added = navigation().windows.emplace(window, NavigationWindow{c.arg32(1), visual, false}).second;
    }
    if (!added) drop({visual});
    return added ? st::SUCCESS : st::INVALID_PARAMETER;
}

NTSTATUS remove_window(Call& c) {  // (window)
    std::vector<u64> gone;
    {
        UserGuard g;
        auto& all = navigation().windows;
        if (auto it = all.find(c.arg32(0)); it != all.end()) {
            gone.push_back(it->second.visual);
            all.erase(it);
        }
    }
    drop(gone);
    return st::SUCCESS;  // one that is not there is no error
}

NTSTATUS window_visual(Call& c) {  // (window, u64* handle)
    u64 visual;
    {
        UserGuard g;
        auto& all = navigation().windows;
        auto it = all.find(c.arg32(0));
        if (it == all.end()) return st::NOT_FOUND;
        visual = it->second.visual;
        dcomp::hold_system_visual(visual);
    }
    u64 handle = 0;
    const NTSTATUS s = dcomp::open_system_visual(visual, handle);
    drop({visual});
    if (nt_success(s)) *gp<u64>(c.arg(1)) = handle;
    return s;
}

// DirectComposition's target for a window (IDCompositionDevice::CreateTargetForHwnd). In the phone's Windows only an
// app's own such windows can have one, and it is a handle to their visual (win32kmin.sys, at 0x12560). There it is a BOOL
// with the last error set.
NTSTATUS create_target(u32 window, u64& handle) {
    u64 visual;
    {
        UserGuard g;
        auto& all = navigation().windows;
        auto it = all.find(window);
        if (it == all.end()) return st::NOT_FOUND;
        if (it->second.pid != process().pid || it->second.has_target) return st::ACCESS_DENIED;
        it->second.has_target = true;
        visual = it->second.visual;
        dcomp::hold_system_visual(visual);
    }
    const NTSTATUS s = dcomp::open_system_visual(visual, handle);
    drop({visual});
    return s;
}
bool destroy_target(u32 window) {
    UserGuard g;
    auto& all = navigation().windows;
    auto it = all.find(window);
    if (it == all.end() || !it->second.has_target || it->second.pid != process().pid) return false;
    it->second.has_target = false;
    return true;
}

const SyscallRegistration reg_add("NtModerncoreRegisterNavigationWindowHandle", [](Call& c) -> u64 { return add_window(c); },
                                  SyscallRegistration::OwnLocks);
const SyscallRegistration reg_remove("NtModerncoreUnregisterNavigationWindowHandle", [](Call& c) -> u64 { return remove_window(c); },
                                     SyscallRegistration::OwnLocks);
const SyscallRegistration reg_visual("NtModerncoreGetNavigationWindowVisual", [](Call& c) -> u64 { return window_visual(c); },
                                     SyscallRegistration::OwnLocks);

const SyscallRegistration reg_target("NtUserCreateDCompositionHwndTarget", [](Call& c) -> u64 {  // (window, topmost, u64* handle)
    u64 handle = 0;
    const NTSTATUS s = create_target(c.arg32(0), handle);
    if (nt_success(s)) *gp<u64>(c.arg(2)) = handle;
    else set_last_error(c, s == st::NOT_FOUND ? 1168 : 5);  // ERROR_NOT_FOUND, ERROR_ACCESS_DENIED
    return nt_success(s);
}, SyscallRegistration::OwnLocks);
const SyscallRegistration reg_no_target("NtUserDestroyDCompositionHwndTarget", [](Call& c) -> u64 { return destroy_target(c.arg32(0)); },
                                        SyscallRegistration::OwnLocks);

}  // namespace

void navigation_host_init() { on_death(process_died); }

}  // namespace pn::win32k
