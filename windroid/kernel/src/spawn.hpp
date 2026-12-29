// Child processes.
//
// Every Windows process is a host process running its own copy of this kernel. A new one is
// started by a zygote: a copy of the kernel forked at startup, before the seccomp filter and
// any threads exist, that forks and executes a fresh kernel on request. In an app a thread of the
// session's host does that instead: Android ends an app's child processes beyond 32, and there is
// no terminal whose session the programs would have to stay in. The parent describes
// the new process in a BootSpec, sent over a control socket together with the file
// descriptors behind the handles the child inherits. Inherited handles keep their values.
//
// The control socket then carries: the child's "ready" report (PEB, parameters, thread id),
// the parent's "resume" for the initial thread, and the child's exit status at the end.
#pragma once
#include <string>
#include <vector>

#include "console.hpp"
#include "nt.hpp"

namespace pn {

struct SpecHandle {
    u64 value = 0;
    u32 access = 0, attributes = 0;
    // 0: a file on a passed descriptor, 1: a console object, 2: an object with a cell,
    // 3: a section on a passed descriptor, 4: a token, 5: a registry key, 6: a thread, 7: a directory
    u8 kind = 0;
    u8 part = 0;  // File::part
    u8 dev = 0;   // Device of a file
    bool directory = false;
    int fd = -1;  // index of the descriptor among the inherited ones
    u32 options = 0;
    u64 cell = 0;           // kind 2; 6: its process's
    u64 size = 0;           // of a section; 6: the thread id
    u32 prot = 0, sec = 0;  // of a section
    std::string security;   // its descriptor
    std::u16string nt_path;
    std::string host_path;
};

struct BootSpec {
    std::u16string image;  // DOS path of the program
    std::u16string cmdline, cwd, dll_path, title, desktop, shell_info;
    std::string runtime_data;    // RuntimeData bytes (the C runtime's inherited descriptor table)
    std::u16string environment;  // the whole block with its terminating NULs; empty: the default
    std::string window;          // parameters 0x88..0xAC as is: StartingX .. ShowWindowFlags
    u32 process_flags = 0;
    u64 std_in = 0, std_out = 0, std_err = 0, console = 0;
    std::vector<SpecHandle> handles;
    // Set for a child: the parent's console state, so both agree on the screen.
    bool child = false;
    u64 parent_pid = 0;
    u64 token = 0;  // token_state()
    u32 error_mode = 1;
    u8 protection = 0;  // its level (nt/protection.hpp)
    int cursor_x = -1, cursor_y = -1;
    u16 attr = 7;
    u32 in_cp = 0, out_cp = 0, in_mode = 0, out_mode = 0;
    std::u16string con_title;
    bool console_windows = false;  // consoles are windows here (g_config.console_windows)
    bool suspended = false;        // its initial thread, until somebody resumes that
    ConsoleState console_state() const { return {cursor_x, cursor_y, attr, in_cp, out_cp, in_mode, out_mode, con_title}; }
};

std::string encode_handle(const SpecHandle& h);
bool decode_handle(const std::string& data, size_t& at, SpecHandle& h);
// Data and descriptors over a Unix socket.
bool send_fds(int sock, const void* data, size_t len, const std::vector<int>& fds);
ssize_t recv_fds(int sock, void* data, size_t len, std::vector<int>& fds);
std::string encode_spec(const BootSpec& s);
bool decode_spec(const std::string& data, BootSpec& s);

// Starts the zygote, which starts the session's processes: once, by the one that makes the session, before the
// seccomp filter and before any thread. by_host: this process is the host, and a thread of it is the zygote.
void zygote_start(bool by_host);
// Lets go of children as they end, and writes into this log which of them a signal has ended.
void reap_children(int log);
// kernel_args are the options every child kernel gets (root, log, verbosity...).
void spawn_init(const std::vector<std::string>& kernel_args);

// Starts a child kernel. fds: its stdin, stdout, stderr, its end of the control
// socket, then the inherited descriptors. Returns the host pid, or -1.
int spawn_child(const std::vector<int>& fds);
// Starts the process with the Vulkan driver, with these as its descriptors 0, 1 and 2.
bool gpu_available();
int spawn_gpu(const std::vector<int>& fds);

// ---- in a child ----

// Reads the BootSpec from the control socket (fd 3). False if this is not a child.
bool child_read_spec(BootSpec& s);
bool is_child();
void child_report_ready(u64 peb, u64 params, u64 tid);
void child_wait_go();
void child_report_exit(u32 status);

// Calls into another process's kernel (ke.hpp).
enum class RpcOp : u32 {
    Allocate = 1, Free, Protect, Query, CloseHandle,
    TakeHandle,  // (handle, options): describes one of its handles
    GiveHandle,  // an object: puts it in its table
    ConsoleReference,  // its console, for a process that attaches to it
    ConsoleControl,    // (event): runs its console control handlers
    JobChanged,        // one of its jobs froze or thawed; answers when its threads have stopped
    DrainUnmaps,       // takes away the views that dcomp/ wants gone
    KsecVm,            // (code, address, size): its memory, for lsass (nt/ksecvm.cpp)
    MapView,           // a section, (base, size, offset, type, protection, zero bits): makes a view of it
    UnmapView,         // (address, MEM_PRESERVE_PLACEHOLDER)
    ControlThread,     // (thread, 1: suspend, 0: resume): answers with the count before
};

// Descriptor numbers in a child: 0-2 the terminal, then these, then the inherited ones.
constexpr int kChildCtlFd = 3, kChildFirstInheritedFd = 4;

// Control messages.
struct ReadyMsg {
    u32 magic = 0x59444552;  // "REDY"
    u32 pad = 0;
    u64 peb = 0, params = 0, tid = 0;
    u64 peb32 = 0, params32 = 0;  // of a 32-bit program
};
struct ExitMsg {
    u32 magic = 0x54495845;  // "EXIT"
    u32 status = 0;
    int32_t cursor_x = -1, cursor_y = -1;
};

}  // namespace pn
