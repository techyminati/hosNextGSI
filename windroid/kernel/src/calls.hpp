#pragma once
// Who is in the middle of changing the session's state. The processes change it themselves, in shared
// memory: one that vanishes halfway leaves it half changed. So a process of ours ends only where the
// state is whole (trap.cpp, exit_process), and when Android has killed one, the session's host can tell
// from what is written here whether it was in the middle of something (deaths.cpp).
#include <atomic>
#include <mutex>
#include <string>

#include "nt.hpp"

namespace pn {

// The locks of the session, a bit for each.
enum SessionLock : u32 { LOCK_USER = 1, LOCK_HEAP = 2, LOCK_KE = 4, LOCK_REGISTRY = 8, LOCK_COMPOSITION = 0x10 };
constexpr int kSessionLocks = 16;

struct ThreadRecord {        // in session memory, for every thread that has been in the kernel
    std::atomic<u64> who;    // host process << 32 | host thread; 0: free
    std::atomic<u32> doing;  // 0: nothing here, else the number of the system call + 1
    std::atomic<u32> locks;  // SessionLock, that it holds; << kTaking: that it is just taking, with nothing changed yet
};
constexpr u32 kTaking = 16;  // as many as kSessionLocks
constexpr u32 kDoingWait = 0x80000000;     // in `doing`: it waits, and has nothing half done
constexpr u32 kDoingUnwinds = 0x40000000;  // it waits, and has something to give back before the process may end
constexpr int kThreadRecords = 8192;

ThreadRecord& my_record();
ThreadRecord* record_of(u32 tid);  // null if it has none
std::string call_name(u32 doing);  // for the log

// For the trap: a system call, and the program's own code that runs in the middle of one.
void call_begins(u32 service);
void call_ends();
u32 call_leaves();
void call_returns(u32 before);

// Around what a host thread changes without holding a lock of the session. The number is for the log;
// from 0x10000 on they are not system calls.
struct InCall {
    explicit InCall(u32 what) : before(call_leaves()) { call_begins(what); }
    ~InCall() { call_returns(before); }
    InCall(const InCall&) = delete;
    u32 before;
};

// Around every wait in a call. It holds no lock of the session, and of the process's own none but lk.
//   Park    the thread may be ended there: if the process ends meanwhile it lets go of lk and does not come back.
//   Return  it comes back, and has to look at ending(): then it gives back what it holds and leaves the call.
//           The process waits for that. Such a wait has to be woken by a function given to on_ending().
struct Waiting {
    enum How { Park, Return };
    explicit Waiting(std::unique_lock<std::mutex>* held = nullptr, How h = Park);
    ~Waiting();
    Waiting(const Waiting&) = delete;
    bool ending() const;
    std::unique_lock<std::mutex>* lk;
    How how;
    u32 before;
};
void on_ending(void (*f)());  // called when the process begins to end

// For the end of a process: until none of its other threads is in the middle of a call, or holds a lock.
void wake_for_end();
bool wait_for_calls(u32 ms);
bool wait_for_locks(u32 ms);

struct Left {           // what the threads of a process were at when it ended
    u32 doing = 0;      // of one that was in a call
    u32 locks = 0;      // as in ThreadRecord
    u32 lock_call = 0;  // what the holder of a lock was doing
};
Left look_at(i32 host_pid);

}  // namespace pn
