// Between the GPU driver in a Windows process (driver/umd) and the process that has Vulkan
// (driver/gpu): starts that one, maps the memory they share, and lets them wait for each other.
#include "gpu.hpp"

#include <fcntl.h>
#include <linux/futex.h>
#include <linux/memfd.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <ctime>
#include <mutex>
#include <vector>

#include "../log.hpp"
#include "../spawn.hpp"
#include "../vm.hpp"
#include "dxgk.hpp"

namespace pn::win32k {

using namespace ::gpu;

namespace {

std::mutex g_mu;
int g_sock = -1;
Header* g_header = nullptr;
u64 g_ring_at = 0;

// Waits while *word is `seen`, for some milliseconds. False when the time is up.
bool wait_word(volatile u32* word, u32 seen, u32 ms) {
    timespec until;
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_sec += ms / 1000;
    until.tv_nsec += long(ms % 1000) * 1000000;
    if (until.tv_nsec >= 1000000000) until.tv_nsec -= 1000000000, ++until.tv_sec;
    while (*word == seen) {
        long r = syscall(SYS_futex, word, FUTEX_WAIT_BITSET, seen, &until, nullptr, FUTEX_BITSET_MATCH_ANY);
        if (r < 0 && errno == ETIMEDOUT) return *word != seen;
    }
    return true;
}

NTSTATUS connect(Escape& e) {
    std::lock_guard lk(g_mu);
    if (!g_header) {
        int mem = static_cast<int>(syscall(SYS_memfd_create, "pntgpu", MFD_CLOEXEC));
        if (mem < 0 || ftruncate(mem, kHeader + kRingSize) != 0) return st::NO_MEMORY;
        u64 base = 0;
        NTSTATUS s = AddressSpace::get().map_view(base, kHeader + kRingSize, MEM_MAPPED, PAGE_READWRITE, mem, 0, true, nullptr);
        if (!nt_success(s)) return s;
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return st::INSUFFICIENT_RESOURCES;
        int pid = spawn_gpu({sv[1], mem, log_fd()});
        ::close(sv[1]);
        ::close(mem);
        if (pid < 0) {
            ::close(sv[0]);
            return st::UNSUCCESSFUL;
        }
        PN_INFO("[gpu] started, process %d", pid);
        g_sock = sv[0];
        g_ring_at = base;
        g_header = reinterpret_cast<Header*>(base);
    }
    if (!wait_word(&g_header->ready, 0, 5000) || g_header->lost) {
        logf(g_header->lost ? "[gpu] the Vulkan process has ended: see above" : "[gpu] the Vulkan process does not answer");
        return st::UNSUCCESSFUL;
    }
    e.p = g_ring_at;
    return st::SUCCESS;
}

NTSTATUS add_arena(Escape& e) {
    std::lock_guard lk(g_mu);
    ArenaRequest q{e.a, 0, e.p};
    if (g_sock < 0 || send(g_sock, &q, sizeof q, MSG_NOSIGNAL) != sizeof q) return st::UNSUCCESSFUL;
    u32 number = 0;
    std::vector<int> fds;
    if (recv_fds(g_sock, &number, sizeof number, fds) != sizeof number || !number || fds.size() != 1) return st::NO_MEMORY;
    u64 base = 0;
    NTSTATUS s = AddressSpace::get().map_view(base, q.size, MEM_MAPPED, PAGE_READWRITE, fds[0], 0, true, nullptr);
    ::close(fds[0]);
    if (!nt_success(s)) return s;
    PN_INFO("[gpu] arena %u: %llu MB at %llx", number, static_cast<unsigned long long>(q.size >> 20), static_cast<unsigned long long>(base));
    e.b = number;
    e.p = base;
    return st::SUCCESS;
}

}  // namespace

u32 gpu_submitted() { return g_header ? __atomic_load_n(&g_header->submitted, __ATOMIC_ACQUIRE) : 0; }
bool gpu_done(u32 serial) { return !g_header || g_header->lost || static_cast<i32>(g_header->completed - serial) >= 0; }
void gpu_wait(u32 serial) {
    while (!gpu_done(serial)) {
        Escape e{Escape::kMagic, Escape::Wait, serial, 1000, 0};
        gpu_escape(e);
    }
}

NTSTATUS gpu_escape(Escape& e) {
    if (e.op == Escape::Connect) return connect(e);
    if (!g_header) return st::INVALID_PARAMETER;
    switch (e.op) {
    case Escape::AddArena: return add_arena(e);
    case Escape::Known: e.b = dxgk::shared_known(e.a); return st::SUCCESS;
    case Escape::Wake:
        syscall(SYS_futex, &g_header->sleeping, FUTEX_WAKE, 1, nullptr, nullptr, 0);
        return st::SUCCESS;
    case Escape::Wait: {  // for submission a, up to b milliseconds
        __atomic_fetch_add(&g_header->waiting, 1, __ATOMIC_SEQ_CST);
        NTSTATUS s = st::SUCCESS;
        for (;;) {
            u32 seen = g_header->completed;
            if (g_header->lost) s = st::UNSUCCESSFUL;
            if (g_header->lost || static_cast<i32>(seen - e.a) >= 0) break;
            if (!wait_word(&g_header->completed, seen, e.b)) {
                pollfd p{g_sock, 0, 0};
                if (poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR))) {
                    logf("[gpu] the Vulkan process has ended");
                    g_header->lost = 1;
                    continue;
                }
                s = st::TIMEOUT;
                break;
            }
        }
        __atomic_fetch_sub(&g_header->waiting, 1, __ATOMIC_SEQ_CST);
        return s;
    }
    }
    return st::INVALID_PARAMETER;
}

}  // namespace pn::win32k
