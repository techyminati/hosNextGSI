// Processes, threads and the trap engine.
//
// Windows code runs natively on host threads. A seccomp filter lets system calls from the
// kernel's own code through and turns every other `svc` into SIGSYS. The SIGSYS handler
// reads the Windows system service number from the `svc` immediate and dispatches it.
#pragma once
#include <setjmp.h>
#include <signal.h>
#include <ucontext.h>

#include <atomic>
#include <chrono>
#include <deque>
#include <initializer_list>
#include <memory>
#include <vector>
#include <string>

#include "image.hpp"
#include "object.hpp"

namespace pn {

struct Process : Object {
    Process() : Object(ObjType::Process) {}
    u64 pid = 0;
    u64 peb = 0;
    u64 image_base = 0;
    std::u16string image_path;  // NT path of the main image
    std::atomic<u64> exiting{0};  // the thread that ends the process; the others are stopped
    u32 exit_status = st::PENDING;
    bool exited = false;
    // A child process: another host process running its own kernel (see spawn.hpp).
    bool remote = false;
    bool stand_in = false;  // see ke::stand_ins()
    u32 session = 0;  // of a stand-in; the others are all in owner().session
    int host_pid = 0;
    int ctl = -1;  // control socket
    u64 params = 0;
    u64 peb32 = 0, params32 = 0;  // of a 32-bit program (wow/)
    u64 main_tid = 0;
    SectionImageInformation image{};
    std::u16string command_line;
    bool waitable() const override { return true; }
    u32 status() const;  // PENDING while it runs, or as what it ended with
    bool ended() const;
    bool signaled(Thread*) const override { return ended(); }
};

struct Apc {
    u64 routine, arg1, arg2, arg3;
};

struct Thread : Object {
    Thread() : Object(ObjType::Thread) {}
    u64 tid = 0;
    u64 teb = 0;
    u64 stack_base = 0;   // high end
    u64 stack_alloc = 0;  // allocation base
    u64 wow_stack = 0;    // the same of the 32-bit stack, in a 32-bit program (wow/)
    u64 start = 0, param = 0;
    u32 exit_status = st::PENDING;
    bool exited = false;
    bool alerted = false;        // NtAlertThread
    bool id_alert = false;       // NtAlertThreadByThreadId
    std::deque<Apc> apcs;  // user APCs, guarded by wait_mutex()
    // Control by other threads (trap.cpp). `control` is not zero while there is something to look at
    // before the thread goes back to its program; the rest is under wait_mutex().
    std::atomic<u32> control{0};
    int suspend_count = 0;
    bool ending = false;                        // another thread terminated it
    u32 ending_status = 0;
    std::atomic<ucontext_t*> in_call{nullptr};  // of the system call it is in
    ucontext_t* halted = nullptr;               // of where it is suspended
    std::unique_ptr<Context> set_context;       // to go on with instead
    bool started = true;                        // false until a thread created here first runs
    Context first{};                            // what it starts with
    sigjmp_buf exit_jmp;
    void* altstack = nullptr;
    u64 host_scs[512] = {};  // x18 target for host code (shadow call stack, if used)
    bool waitable() const override { return true; }
    bool signaled(Thread*) const override { return exited || (remote && remote->signaled(nullptr)); }
    bool shared() const override { return remote != nullptr; }
    // User-mode callbacks in progress (KeUserModeCallback), innermost last, and a signal
    // stack for each depth: the handler of a system call made by the callback must not
    // land on the stack of the handler that is waiting for it.
    struct Callout;
    std::vector<Callout*> callouts;
    std::vector<void*> callout_stacks;
    void* win32 = nullptr;  // win32k's per-thread state
    std::shared_ptr<Object> token;  // set while it impersonates
    // Set for it, and there for who asks (NtSetInformationThread)
    i32 priority = 0;  // above or below its process's
    u32 io_priority = 2, page_priority = 5;
    bool critical = false;
    std::u16string name;
    u64 pop_fault = 0;  // where RtlInterlockedPopEntrySList faulted last, and how often there (trap.cpp)
    u32 pop_faults = 0;
    std::shared_ptr<Process> remote;  // the other process that it belongs to
};

Process& process();
std::shared_ptr<Process> process_ref();
extern thread_local Thread* t_self;

// A Windows system call in progress.
struct Call {
    ucontext_t* uc;
    Thread* th;
    bool replaced = false;  // handler loaded a new context; x0 must not be overwritten
    u64 result = 0;         // for x0, when the call is over

    u64& x(int i) { return reinterpret_cast<u64*>(uc->uc_mcontext.regs)[i]; }
    u64 sp() const { return uc->uc_mcontext.sp; }
    u64 arg(int i) {
        return i < 8 ? x(i) : *reinterpret_cast<u64*>(uc->uc_mcontext.sp + static_cast<u64>(i - 8) * 8);
    }
    u32 arg32(int i) { return static_cast<u32>(arg(i)); }
    // A BOOLEAN: only its low byte is defined, the rest of the register or stack slot is garbage.
    bool flag(int i) { return static_cast<u8>(arg(i)) != 0; }
};

void context_from_uc(const ucontext_t* uc, Context& c);
void context_to_uc(const Context& c, ucontext_t* uc);

// Installs signal handlers and the seccomp filter. Call before mapping any Windows code.
void trap_init();
void trap_report_init();  // SIGUSR2 makes a thread log where it is
void trap_host_init();    // the same in the host, and what it crashes at
// Per-thread setup: alternate signal stack and host x18 area.
void trap_thread_init(Thread* th);
// For a thread of the kernel's own: signals are for the Windows threads. Those that tell of a fault stay open, or Linux
// would end the process at the first one without a word.
void block_signals();

// Starts a Windows thread at ntdll!LdrInitializeThunk; never returns.
[[noreturn]] void run_initial_thread(Thread* th, const Context& ctx);
[[noreturn]] void run_when_resumed(Thread* th, Context ctx);  // the same, but it may have been created suspended
// Creates a host thread for a Windows thread.
NTSTATUS create_thread(u64 start, u64 param, bool suspended, u64 stack_reserve, u64 stack_commit,
                       std::shared_ptr<Thread>& out);
// Ends the calling Windows thread. Called from a system call.
[[noreturn]] void exit_current_thread(u32 status);
// Threads of this process, by another one of its threads. A suspended thread stops in its program, or
// on the way back there from a system call; thread_context() gives its registers as the program sees them.
NTSTATUS suspend_thread(Thread& th, u32& previous);
void freeze_threads();  // stops all of them while one of the process's jobs is frozen, or lets them go on
NTSTATUS resume_thread(Thread& th, u32& previous);
NTSTATUS thread_context(Thread& th, Context& out);
NTSTATUS set_thread_context(Thread& th, const Context& in);
void terminate_thread(const std::shared_ptr<Thread>& th, u32 status);
[[noreturn]] void exit_process(u32 status);
// Other processes (nt/spawn.cpp): a handle's remote process, or null.
std::shared_ptr<Process> remote_process(u64 handle);
bool is_self_process(u64 handle);
// The answer for a handle that is not to this process, of a call that knows no other: what is wrong with the handle, if something is.
NTSTATUS not_this_process(u64 handle);
std::shared_ptr<Thread> remote_thread(const std::shared_ptr<Process>& p, u64 tid);
std::shared_ptr<Thread> open_thread(u64 pid, u64 tid);  // of any process; pid may be 0. Null if there is none
// Suspends a thread of another process or resumes it, there.
NTSTATUS control_remote(Thread& th, bool suspend, u32& previous);
// Logs a backtrace and the general registers of a trapped context (addr: a fault address to describe, or 0).
void dump_state(ucontext_t* uc, u64 addr);

// Raises a Windows exception in the current thread by redirecting the context to
// KiUserExceptionDispatcher.
// `at`: where it was, if that is not in uc. The dispatcher runs on the stack at its Sp.
void raise_exception(ucontext_t* uc, const ExceptionRecord& rec, const Context* at = nullptr);
// For a thread that was in its program when the process began to end, and could not stop there and then.
[[noreturn]] void park_from_program();
// Calls user mode from a system call: ntdll!KiUserCallbackDispatcher runs the entry `api`
// of PEB->KernelCallbackTable with a copy of `in`, and this returns when that calls
// NtCallbackReturn, with its output copied to `out`. Callbacks nest.
NTSTATUS user_callback(Call& c, u32 api, const void* in, u32 len, std::vector<u8>* out = nullptr);

// Runs a guest function from a system call, on the caller's stack below its frame, and
// returns its x0. Up to 8 arguments.
u64 guest_call(Call& c, u64 fn, std::initializer_list<u64> args);

// Delivers one pending user APC if any. Returns true when the context was redirected.
bool deliver_apc(ucontext_t* uc, u32 status_for_x0);
// Before a call changes the program's registers, or lets the program run in between: somebody who has suspended the thread
// may have read them, and may give them back. True if the thread has been sent somewhere else meanwhile. No lock is held.
bool leave_frame(ucontext_t* uc);

// Commits more of the thread's stack if addr is in its guard pages. Overflow: that was the rest of it.
enum class Growth { None, Done, Overflow };
Growth grow_stack(u64 addr);

struct NtdllEntry {
    u64 base = 0;
    u64 LdrInitializeThunk = 0, RtlUserThreadStart = 0, KiUserExceptionDispatcher = 0,
        KiUserApcDispatcher = 0, KiUserCallbackDispatcher = 0, LdrSystemDllInitBlock = 0,
        ExpInterlockedPopEntrySListFault = 0, ExpInterlockedPopEntrySListResume = 0;
};
extern NtdllEntry g_ntdll;

// Allocates a TEB and stack for a new thread.
NTSTATUS setup_thread_memory(Thread* th, u64 stack_reserve, u64 stack_commit);
u64 next_client_id();

// Live threads of this process, by thread id.
void register_thread(const std::shared_ptr<Thread>& th);
void unregister_thread(Thread* th);
std::shared_ptr<Thread> find_thread(u64 tid);
size_t live_thread_count();
// The process is about to end: every other thread runs no more of the program's code, and counts
// as ended. Does not return when another thread is already at it.
void stop_other_threads();
bool process_ending();               // and this is not the thread that ends it
[[noreturn]] void park_thread();     // for the rest of the process's life
std::vector<std::shared_ptr<Thread>> live_threads();  // ordered by thread id

// When an NT timeout ends (null: never, negative: relative, else absolute; 100 ns). False if it never does.
bool deadline_of(u64 timeout_ptr, std::chrono::steady_clock::time_point& out);

}  // namespace pn
