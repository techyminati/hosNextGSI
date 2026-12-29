// Microsoft's win32kbase.sys as the kernel half of DirectComposition.
//
// The driver's image lies in the session's memory: one copy, with one set of data, that every process sees at
// the same address, as session space is on Windows. Only its composition code runs. What that calls in ntoskrnl
// is in objects.cpp, memory.cpp, locks.cpp and rtl.cpp; nothing in the image changes but what loading changes.
//
// The driver runs on the thread that makes the system call, without any lock of ours held: it has its own. It
// names kernel objects by address. Those are the same in all processes too: an object's cell (ke.hpp), or for
// the driver's own type of object, its body.
#pragma once
#include <signal.h>
#include <ucontext.h>

#include "../ke.hpp"
#include "../nt.hpp"

namespace pn::dcomp {

// A fault in the driver's code. False: it was somewhere else, or the driver has no handler for it.
bool fault(int sig, siginfo_t* si, ucontext_t* uc);
void describe_fault(ucontext_t* uc);  // for the log, if it was in the driver

// The process that composes the screen, from when it says so (NtUserRegisterSessionPort) until it ends.
void set_window_manager(bool on);
bool window_manager();  // whether this process is it
bool another_composes();  // whether there is one and this process is not it; a program that has not used the driver may ask, too

// Visuals that the system makes for the windows of apps (win32k/navigation.cpp), by address. create gives one with a
// reference, and release gives one back; hold may be called with the user lock held, the others not.
NTSTATUS create_system_visual(u64& visual);
NTSTATUS open_system_visual(u64 visual, u64& handle);  // for the calling process
void hold_system_visual(u64 visual);
void release_system_visual(u64 visual);

// Presents to the window manager (graphics.cpp). prepare_token lets the driver look at the token of a present by this
// process: it finds the surface and gives the window manager a handle to it. queue_token: the frame is drawn, and the
// window manager gets the token.
NTSTATUS prepare_token(u64 token);
void queue_token(const void* token, u32 size);
void forget_tokens(i32 host_pid);  // of a process that has ended: those that it had not queued yet

// Until one of the objects is signaled, and takes it: its number. With gives_up the wait is over when the process ends.
NTSTATUS wait_for_any(const std::vector<std::shared_ptr<Object>>& objects, bool gives_up, const i64* timeout);

// The calling process ends; its other threads are gone, its handles and cells are not yet.
void process_exit();
// In the session's host, before watch_deaths().
void host_init();

// For the cells of the type Composition, and those of processes that use the driver (ke.cpp).
std::shared_ptr<Object> make_proxy();
void drain_unmaps();
void cell_gone(ke::Cell* c);  // nobody has the cell any more. The ke lock is held.

}  // namespace pn::dcomp
