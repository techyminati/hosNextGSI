#include "deaths.hpp"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include "budget.hpp"
#include "calls.hpp"
#include "ke.hpp"
#include "log.hpp"
#include "win32k/host.hpp"
#include "win32k/session.hpp"

namespace pn {

namespace {

std::vector<void (*)(const Death&)>& handlers() {
    static auto* v = new std::vector<void (*)(const Death&)>;
    return *v;
}
std::vector<void (*)(const Death&)>& burial_handlers() {
    static auto* v = new std::vector<void (*)(const Death&)>;
    return *v;
}

socklen_t host_address(sockaddr_un& a) {
    a = {};
    a.sun_family = AF_UNIX;
    int n = std::snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "pnt-%llx-host", (unsigned long long)win32k::session_id());
    return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + static_cast<size_t>(n));
}

int g_life = -1;  // in a process: its connection to the host, which closes when it ends, however it does

struct Life {
    i32 pid = 0;
    bool said = false;  // that it ends, and
    u32 status = 0;
};

void bury(const Life& l) {
    const Left left = look_at(l.pid);
    // One that it was just taking counts for nothing: it had not changed anything yet.
    const u32 held = left.locks & ((1u << kTaking) - 1);
    Death d{static_cast<u32>(l.pid) * 8, l.status, l.said, left.doing != 0, left.doing ? left.doing - 1 : 0, held};
    if (d.in_call || d.locks)
        logf("[session] process %u ended in the middle of %s, with the locks %x", d.pid,
             call_name(held ? left.lock_call : left.doing).c_str(), d.locks);
    for (auto f : burial_handlers()) f(d);
    // What it was changing under a lock may be half changed, and everybody uses it: Windows starts again (DESIGN 3.7a).
    // The lock is let go all the same, so that the others can end.
    if (d.locks && win32k::end_session(true))
        logf("[session] WINDOWS HAS TO START AGAIN: process %u held the locks %x when it died", d.pid, d.locks);
    win32k::release_locks_of(l.pid);
    u32 status = 0;
    if (ke::bury(l.pid, status)) d.status = status;
    if (!l.said) {
        logf("[session] process %u died (0x%x)", d.pid, d.status);
        win32k::process_gone(d.pid);
    }
    win32k::forget_threads_of(l.pid);
    for (auto f : handlers()) f(d);
}

[[noreturn]] void watch(int listener) {
    std::map<int, Life> lives;
    for (u64 next = 0;;) {
        std::vector<pollfd> fds{{listener, POLLIN, 0}};
        for (auto& [fd, l] : lives) fds.push_back({fd, POLLIN, 0});
        int n = ::poll(fds.data(), fds.size(), 1000);
        for (size_t i = 1; n > 0 && i < fds.size(); ++i) {
            if (!fds[i].revents) continue;
            Life& l = lives[fds[i].fd];
            u32 status;
            ssize_t got = ::recv(fds[i].fd, &status, sizeof status, MSG_DONTWAIT);
            if (got == sizeof status) {
                l.said = true;
                l.status = status;
                continue;
            }
            if (got < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            bury(l);
            ::close(fds[i].fd);
            lives.erase(fds[i].fd);
        }
        if (n > 0 && fds[0].revents) {
            int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
            ucred who{};
            socklen_t len = sizeof who;
            if (fd >= 0 && getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &who, &len) == 0 && who.uid == getuid()) lives[fd].pid = who.pid;
            else if (fd >= 0) ::close(fd);
        }
        for (i32 pid : ke::overdue()) kill_at_boundary(pid);
        if (win32k::now_ms() >= next) budget::watch(), next = win32k::now_ms() + 1000;
    }
}

// Whether all threads of a process stand still after SIGSTOP.
bool halted(i32 pid) {
    char path[64];
    std::snprintf(path, sizeof path, "/proc/%d/task", pid);
    DIR* d = ::opendir(path);
    if (!d) return true;
    bool all = true;
    while (dirent* e = ::readdir(d)) {
        if (e->d_name[0] == '.') continue;
        char line[256];
        std::string stat = std::string(path) + "/" + e->d_name + "/stat";
        int fd = ::open(stat.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = ::read(fd, line, sizeof line - 1);
        ::close(fd);
        if (n <= 0) continue;
        line[n] = 0;
        const char* state = std::strrchr(line, ')');
        if (state && state[1] && !std::strchr("TtZX", state[2])) all = false;
    }
    ::closedir(d);
    return all;
}

}  // namespace

void on_death(void (*f)(const Death&)) { handlers().push_back(f); }
void on_burial(void (*f)(const Death&)) { burial_handlers().push_back(f); }

void watch_deaths() {
    int s = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    sockaddr_un a;
    socklen_t n = host_address(a);
    if (s < 0 || ::bind(s, reinterpret_cast<sockaddr*>(&a), n) != 0 || ::listen(s, 64) != 0)
        fatal("the session's host cannot watch its processes: %s", strerror(errno));
    std::thread(watch, s).detach();
}

void announce_life() {
    sockaddr_un a;
    socklen_t n = host_address(a);
    // The first program may come before the host, which starts at the same time.
    for (int i = 0; i < 2000; ++i, ::usleep(1000)) {
        g_life = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (g_life >= 0 && ::connect(g_life, reinterpret_cast<sockaddr*>(&a), n) == 0) return;
        if (g_life >= 0) ::close(g_life);
        g_life = -1;
    }
    logf("[process] the session's host does not answer: %s", strerror(errno));
}

void announce_end(u32 status) {
    if (g_life >= 0) (void)!::send(g_life, &status, sizeof status, MSG_NOSIGNAL);
}

int host_connection() { return g_life; }

void kill_at_boundary(i32 pid) {
    for (int i = 0; i < 100; ++i) {
        if (::kill(pid, SIGSTOP) != 0) return;
        for (int k = 0; k < 100 && !halted(pid); ++k) ::usleep(200);
        Left l = look_at(pid);
        if (!l.doing && !l.locks) break;
        if (i == 99) {
            logf("[session] process %u is ended in the middle of %s", static_cast<u32>(pid) * 8, call_name(l.doing).c_str());
            break;
        }
        ::kill(pid, SIGCONT);
        ::usleep(2000);
    }
    ::kill(pid, SIGKILL);
}

}  // namespace pn
