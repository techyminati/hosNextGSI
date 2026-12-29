#pragma once
// The end of the session's processes, as its host sees it.
#include "nt.hpp"

namespace pn {

struct Death {
    u32 pid;      // the Windows process
    u32 status;
    bool clean;   // it ended by itself or when asked, and has tidied up
    bool in_call; // a thread was in a system call, and not waiting
    u32 service;  // which one
    u32 locks;    // SessionLock: what they guard may be half changed
};

// Called for every process that ends, on the thread that is there for it, after the kernel's objects and
// win32k's windows of the process are gone; no lock is held. To be set before watch_deaths().
void on_death(void (*f)(const Death&));
// Called earlier, before what the process still had is taken away (its handles closed, its objects let go): for what
// must not go the usual way when it died in the middle of something (dcomp/driver.cpp). Same thread and rules.
void on_burial(void (*f)(const Death&));
// In the host. Until then it must not need ke's lock: a program that begins holds that while it waits for the host in
// announce_life(), 2 s at most.
void watch_deaths();

// In the processes: the host learns of the end of this one from now on, and with which status it ends.
void announce_life();
void announce_end(u32 status);
int host_connection();  // which the host closes only by its own end

// For what does not end when asked (ke::end_process): kills it where it has nothing half done, if there is such a moment.
void kill_at_boundary(i32 host_pid);

}  // namespace pn
