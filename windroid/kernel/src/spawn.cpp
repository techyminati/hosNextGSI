#include "spawn.hpp"

#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <mutex>
#include <thread>

#include "budget.hpp"
#include "bytes.hpp"
#include "console.hpp"
#include "log.hpp"
#include "vm.hpp"
#include "wow/wow.hpp"
#include "win32k/session.hpp"

namespace pn {

// ---- BootSpec encoding: little-endian fields, length-prefixed strings ----

namespace {

constexpr u32 kSpecMagic = 0x43455053;  // "SPEC"

}  // namespace

std::string encode_handle(const SpecHandle& h) {
    Writer w;
    w.num(h.value);
    w.num(h.access);
    w.num(h.attributes);
    w.num(h.kind);
    w.num(h.part);
    w.num(h.dev);
    w.num<u8>(h.directory);
    w.num<int32_t>(h.fd);
    w.num(h.options);
    w.num(h.cell);
    w.num(h.size);
    w.num(h.prot);
    w.num(h.sec);
    w.str(h.nt_path);
    w.bytes(h.host_path);
    w.bytes(h.security);
    return w.out;
}

bool decode_handle(const std::string& data, size_t& at, SpecHandle& h) {
    Reader r{data};
    r.at = at;
    h.value = r.num<u64>();
    h.access = r.num<u32>();
    h.attributes = r.num<u32>();
    h.kind = r.num<u8>();
    h.part = r.num<u8>();
    h.dev = r.num<u8>();
    h.directory = r.num<u8>();
    h.fd = r.num<int32_t>();
    h.options = r.num<u32>();
    h.cell = r.num<u64>();
    h.size = r.num<u64>();
    h.prot = r.num<u32>();
    h.sec = r.num<u32>();
    h.nt_path = r.str();
    h.host_path = r.bytes();
    h.security = r.bytes();
    at = r.at;
    return r.ok;
}

std::string encode_spec(const BootSpec& s) {
    Writer w;
    w.num(kSpecMagic);
    for (auto* v : {&s.image, &s.cmdline, &s.cwd, &s.dll_path, &s.title, &s.desktop, &s.shell_info, &s.environment,
                    &s.con_title})
        w.str(*v);
    w.bytes(s.runtime_data);
    w.bytes(s.window);
    w.num(s.process_flags);
    for (u64 v : {s.std_in, s.std_out, s.std_err, s.console, s.parent_pid, s.token}) w.num(v);
    w.num<u32>(s.handles.size());
    for (auto& h : s.handles) w.out += encode_handle(h);
    w.num<u8>(s.child);
    w.num(s.error_mode);
    w.num(s.protection);
    w.num<int32_t>(s.cursor_x);
    w.num<int32_t>(s.cursor_y);
    w.num(s.attr);
    for (u32 v : {s.in_cp, s.out_cp, s.in_mode, s.out_mode}) w.num(v);
    w.num<u8>(s.console_windows);
    w.num<u8>(s.suspended);
    return w.out;
}

bool decode_spec(const std::string& data, BootSpec& s) {
    Reader r{data};
    if (r.num<u32>() != kSpecMagic) return false;
    for (auto* v : {&s.image, &s.cmdline, &s.cwd, &s.dll_path, &s.title, &s.desktop, &s.shell_info, &s.environment,
                    &s.con_title})
        *v = r.str();
    s.runtime_data = r.bytes();
    s.window = r.bytes();
    s.process_flags = r.num<u32>();
    for (u64* v : {&s.std_in, &s.std_out, &s.std_err, &s.console, &s.parent_pid, &s.token}) *v = r.num<u64>();
    u32 n = r.num<u32>();
    if (n > 4096) return false;
    for (u32 i = 0; i < n && r.ok; ++i) {
        SpecHandle h;
        if (!decode_handle(data, r.at, h)) return false;
        s.handles.push_back(std::move(h));
    }
    s.child = r.num<u8>();
    s.error_mode = r.num<u32>();
    s.protection = r.num<u8>();
    s.cursor_x = r.num<int32_t>();
    s.cursor_y = r.num<int32_t>();
    s.attr = r.num<u16>();
    for (u32* v : {&s.in_cp, &s.out_cp, &s.in_mode, &s.out_mode}) *v = r.num<u32>();
    s.console_windows = r.num<u8>();
    s.suspended = r.num<u8>();
    return r.ok;
}

constexpr int kMaxFds = 160;  // fewer than win32k::kSessionFd

bool send_fds(int sock, const void* data, size_t len, const std::vector<int>& fds) {
    msghdr m{};
    iovec io{const_cast<void*>(data), len};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    std::vector<char> ctl(CMSG_SPACE(sizeof(int) * fds.size()));
    if (!fds.empty()) {
        m.msg_control = ctl.data();
        m.msg_controllen = ctl.size();
        cmsghdr* c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int) * fds.size());
        std::memcpy(CMSG_DATA(c), fds.data(), sizeof(int) * fds.size());
    }
    ssize_t n;
    do n = sendmsg(sock, &m, MSG_NOSIGNAL);
    while (n < 0 && errno == EINTR);
    return n == static_cast<ssize_t>(len);
}

ssize_t recv_fds(int sock, void* data, size_t len, std::vector<int>& fds) {
    msghdr m{};
    iovec io{data, len};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    char ctl[CMSG_SPACE(sizeof(int) * kMaxFds)];
    m.msg_control = ctl;
    m.msg_controllen = sizeof(ctl);
    ssize_t n;
    do n = recvmsg(sock, &m, MSG_CMSG_CLOEXEC);
    while (n < 0 && errno == EINTR);
    if (n < 0) return n;  // the other one died, for example: nothing has been written to ctl then
    for (cmsghdr* c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
        size_t k = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < k; ++i) {
            int fd;
            std::memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof(int));
            fds.push_back(fd);
        }
    }
    return n;
}

// ---- the zygote ----

namespace {

std::vector<std::string> g_child_args;  // argv for a child kernel
std::string g_self;                    // this kernel's executable
char** g_environment = nullptr;        // what children start with, as it was when the session began
int g_ctl = -1;                        // in a child: the control socket to the parent

// Closes every descriptor from `lowest` up, but not the session's.
void close_from(int lowest) {
    using win32k::kSessionFd, win32k::kSessionFdEnd;
    if (syscall(SYS_close_range, lowest, kSessionFd - 1, 0) == 0 && syscall(SYS_close_range, kSessionFdEnd, ~0u, 0) == 0)
        return;
    for (int fd = lowest; fd < 1024; ++fd)
        if (fd < kSessionFd || fd >= kSessionFdEnd) ::close(fd);
}

// From here to exec: in a child of a process that may have more threads. Nothing but system calls.
[[noreturn]] void exec_child(std::vector<int>& fds, char* const* argv) {
    // Move the descriptors to 0..n-1, above everything first so none is overwritten early.
    int n = static_cast<int>(fds.size());
    for (int& fd : fds) fd = fcntl(fd, F_DUPFD_CLOEXEC, 300);
    for (int k = 0; k < n; ++k) dup2(fds[k], k);  // dup2 clears close-on-exec
    close_from(n);
    for (int sig : {SIGINT, SIGQUIT, SIGCHLD, SIGPIPE, SIGTTOU, SIGTTIN}) signal(sig, SIG_DFL);
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, nullptr);
    execve(g_self.c_str(), argv, g_environment);
    _exit(127);
}

// The program that has the phone's Vulkan driver (driver/gpu). It is next to the kernel: under its
// own name, or the one files need to be unpacked from an app.
std::string gpu_program() {
    std::string dir = g_self.substr(0, g_self.rfind('/') + 1);
    for (const char* name : {"pntgpu", "libpntgpu.so"})
        if (access((dir + name).c_str(), X_OK) == 0) return dir + name;
    return {};
}

[[noreturn]] void exec_gpu(std::vector<int>& fds, const char* path) {
    int n = static_cast<int>(fds.size());
    for (int& fd : fds) fd = fcntl(fd, F_DUPFD_CLOEXEC, 200);
    for (int k = 0; k < n; ++k) dup2(fds[k], k);
    syscall(SYS_close_range, n, ~0u, 0);
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, nullptr);
    char name[] = "pntgpu";
    char* argv[] = {name, nullptr};
    execve(path, argv, g_environment);
    _exit(127);
}

// What comes with a request, before the child's own descriptors.
struct Request {
    enum : u32 { Child, Gpu } what = Child;
    u32 alive = 0;   // the session's liveness descriptor comes too
    int32_t sid = 0;  // the session (of the host) the one who asks is in
};

// Children that have ended go at once: Android counts a zombie, too. One that a signal has ended could not say so
// itself, and its status for Windows is a made-up one. SIGKILL is how the kernel ends others, and says so elsewhere.
int g_reaper_log = -1;
void reap(int) {
    const int before = errno;
    int status;
    for (pid_t pid; (pid = waitpid(-1, &status, WNOHANG)) > 0;) {
        budget::ended();
        if (!WIFSIGNALED(status) || WTERMSIG(status) == SIGKILL) continue;
        char line[80];
        const int n = snprintf(line, sizeof line, "<%d> [process] ended by signal %d without a word\n", pid, WTERMSIG(status));
        if (g_reaper_log >= 0 && ::write(g_reaper_log, line, static_cast<size_t>(n)) < 0) continue;
    }
    errno = before;
}

// Starts what is asked for, until nobody is left who could ask.
void serve_starts(int sock) {
    const int32_t sid = getsid(0);
    const std::string gpu = gpu_program();
    for (;;) {
        std::string buf(64 << 10, '\0');
        std::vector<int> fds;
        ssize_t n = recv_fds(sock, buf.data(), buf.size(), fds);
        if (n <= 0) return;
        Request r;
        if (static_cast<size_t>(n) < sizeof r || fds.size() < 2u) {
            for (int fd : fds) ::close(fd);
            continue;
        }
        std::memcpy(&r, buf.data(), sizeof r);
        std::vector<int> own(fds.begin() + 2 + (r.alive ? 1 : 0), fds.end());
        std::vector<char*> argv;
        for (size_t at = sizeof r; at < static_cast<size_t>(n); at += std::strlen(buf.data() + at) + 1) argv.push_back(buf.data() + at);
        argv.push_back(nullptr);
        pid_t pid = budget::fork();
        if (pid == 0) {
            signal(SIGHUP, SIG_DFL);
            signal(SIGTSTP, SIG_DFL);
            if (r.sid != sid) setsid();  // a service's: not the terminal's
            if (r.what == Request::Gpu) exec_gpu(own, gpu.c_str());
            // Above what is moved around next.
            int ask = fcntl(fds[1], F_DUPFD, 300), alive = r.alive ? fcntl(fds[2], F_DUPFD, 300) : -1;
            for (int& fd : own) fd = fcntl(fd, F_DUPFD_CLOEXEC, 300);
            dup2(ask, win32k::kZygoteFd);
            if (r.alive) dup2(alive, win32k::kLivenessFd);
            else ::close(win32k::kLivenessFd);  // the host's, if this is its child
            exec_child(own, argv.data());
        }
        int32_t reply = pid;
        send(fds[0], &reply, sizeof reply, MSG_NOSIGNAL);
        for (int fd : fds) ::close(fd);
    }
}

bool read_full(int fd, void* p, size_t n) {
    auto* b = static_cast<char*>(p);
    while (n) {
        ssize_t k = ::read(fd, b, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        b += k;
        n -= static_cast<size_t>(k);
    }
    return true;
}

bool write_full(int fd, const void* p, size_t n) {
    auto* b = static_cast<const char*>(p);
    while (n) {
        ssize_t k = ::send(fd, b, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        b += k;
        n -= static_cast<size_t>(k);
    }
    return true;
}

}  // namespace

static void find_self() {
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) g_self.assign(buf, static_cast<size_t>(n));
}

void reap_children(int log) {
    g_reaper_log = log;
    struct sigaction a{};
    a.sa_handler = reap;
    a.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    sigaction(SIGCHLD, &a, nullptr);
}

// The environment as it is now. The host changes its own later, for one program that it starts itself.
static char** keep_environment() {
    size_t n = 0;
    while (environ[n]) ++n;
    char** all = new char*[n + 1];
    for (size_t i = 0; i < n; ++i) all[i] = strdup(environ[i]);
    all[n] = nullptr;
    return all;
}

void zygote_start(bool by_host) {
    find_self();
    g_environment = keep_environment();
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return;
    int size = 256 << 10;
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
    if (by_host) {
        dup2(sv[0], win32k::kZygoteFd);
        ::close(sv[0]);
        std::thread(serve_starts, sv[1]).detach();
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        // The request socket; and what the session's processes share, but for what tells that one is alive.
        const int log = log_fd() < 0 ? -1 : fcntl(log_fd(), F_DUPFD, 300);
        dup2(sv[1], 3);
        if (log >= 0) dup2(log, 4);
        ::close(win32k::kLivenessFd);
        close_from(log < 0 ? 4 : 5);
        if (log >= 0) fcntl(4, F_SETFD, FD_CLOEXEC);
        int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);  // the terminal, or a pipe, may end before the session does
        for (int k = 0; k < 3; ++k) dup2(null, k);
        ::close(null);
        prctl(PR_SET_NAME, "zygote");
        for (int sig : {SIGINT, SIGQUIT, SIGHUP, SIGTSTP}) signal(sig, SIG_IGN);  // for the Windows processes
        reap_children(log < 0 ? -1 : 4);
        serve_starts(3);
        _exit(0);
    }
    ::close(sv[1]);
    if (pid > 0) dup2(sv[0], win32k::kZygoteFd);
    ::close(sv[0]);
}

void spawn_init(const std::vector<std::string>& kernel_args) {
    find_self();
    g_child_args = {"pocketnt"};
    g_child_args.insert(g_child_args.end(), kernel_args.begin(), kernel_args.end());
    g_child_args.push_back("--child");
}

bool gpu_available() {
    static const bool yes = !gpu_program().empty();
    return yes;
}

static int request(decltype(Request::what) what, const std::vector<int>& fds) {
    if (fds.size() + 3 > kMaxFds) return -1;
    Request r;
    r.what = what;
    r.alive = fcntl(win32k::kLivenessFd, F_GETFD) >= 0;
    r.sid = getsid(0);
    std::string data(reinterpret_cast<char*>(&r), sizeof r);
    for (auto& a : g_child_args) data.append(a.c_str(), a.size() + 1);
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return -1;
    std::vector<int> all{sv[1], win32k::kZygoteFd};
    if (r.alive) all.push_back(win32k::kLivenessFd);
    all.insert(all.end(), fds.begin(), fds.end());
    const bool sent = send_fds(win32k::kZygoteFd, data.data(), data.size(), all);
    ::close(sv[1]);
    int32_t pid = -1;
    ssize_t n = 0;
    if (sent) {
        do n = recv(sv[0], &pid, sizeof(pid), 0);
        while (n < 0 && errno == EINTR);
    }
    ::close(sv[0]);
    return n == sizeof(pid) ? pid : -1;
}
int spawn_child(const std::vector<int>& fds) { return request(Request::Child, fds); }
int spawn_gpu(const std::vector<int>& fds) { return request(Request::Gpu, fds); }

// ---- in a child ----

bool child_read_spec(BootSpec& s) {
    g_ctl = kChildCtlFd;
    u32 len = 0;
    if (!read_full(g_ctl, &len, sizeof(len)) || len > (64u << 20)) return false;
    std::string data(len, '\0');
    if (!read_full(g_ctl, data.data(), len)) return false;
    fcntl(g_ctl, F_SETFD, FD_CLOEXEC);
    return decode_spec(data, s);
}

bool is_child() { return g_ctl >= 0; }

void child_report_ready(u64 peb, u64 params, u64 tid) {
    if (g_ctl < 0) return;
    ReadyMsg m;
    m.peb = peb;
    m.params = params;
    m.peb32 = wow::peb32();
    m.params32 = wow::params32();
    m.tid = tid;
    write_full(g_ctl, &m, sizeof(m));
}

void child_wait_go() {
    if (g_ctl < 0) return;
    char b;
    if (!read_full(g_ctl, &b, 1)) _exit(0xFF);  // the parent went away before it was done with us
}

void child_report_exit(u32 status) {
    if (g_ctl < 0) return;
    ExitMsg m;
    m.status = status;
    if (console_enabled()) {
        ConsoleState cs = console_state();
        m.cursor_x = cs.cx;
        m.cursor_y = cs.cy;
    }
    write_full(g_ctl, &m, sizeof(m));
}

}  // namespace pn
