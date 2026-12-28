// Between a Windows Vulkan ICD (driver/vulkan) and the Android Vulkan daemon (pntvk):
// spawns the daemon, maps the shared memfd command ring, multiplexes synchronous queries and
// dma_buf/memory FD passing over SOCK_SEQPACKET, provides futex wake/wait synchronization, and
// supports clean shutdown / daemon-loss recovery.
#include "vulkan.hpp"

#include <fcntl.h>
#include <linux/futex.h>
#include <linux/memfd.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <ctime>
#include <mutex>
#include <vector>

#include "../log.hpp"
#include "../spawn.hpp"
#include "../vm.hpp"

namespace pn::win32k {

using namespace ::pntvk;

namespace {

std::mutex g_vk_mu;
int g_vk_sock = -1;
Header* g_vk_header = nullptr;
u64 g_vk_ring_at = 0;

void wake_all_locked(volatile u32* word) {
    if (word) syscall(SYS_futex, word, FUTEX_WAKE, INT32_MAX, nullptr, nullptr, 0);
}

void mark_lost_locked() {
    if (g_vk_header) {
        __atomic_store_n(&g_vk_header->lost, 1u, __ATOMIC_RELEASE);
        wake_all_locked(&g_vk_header->ready);
        wake_all_locked(&g_vk_header->completed);
        wake_all_locked(&g_vk_header->sleeping);
    }
    if (g_vk_sock >= 0) {
        ::close(g_vk_sock);
        g_vk_sock = -1;
    }
}

bool wait_vk_word(volatile u32* word, u32 seen, u32 ms) {
    timespec until;
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_sec += ms / 1000;
    until.tv_nsec += long(ms % 1000) * 1000000;
    if (until.tv_nsec >= 1000000000) {
        until.tv_nsec -= 1000000000;
        ++until.tv_sec;
    }
    while (__atomic_load_n(word, __ATOMIC_ACQUIRE) == seen) {
        long r = syscall(SYS_futex, word, FUTEX_WAIT_BITSET, seen, &until, nullptr, FUTEX_BITSET_MATCH_ANY);
        if (r < 0 && errno == ETIMEDOUT) return __atomic_load_n(word, __ATOMIC_ACQUIRE) != seen;
    }
    return true;
}

bool sock_dead(int fd) {
    if (fd < 0) return true;
    pollfd p{fd, 0, 0};
    return poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR | POLLNVAL));
}

NTSTATUS vk_connect(Escape& e) {
    std::lock_guard lk(g_vk_mu);
    if (g_vk_header && (__atomic_load_n(&g_vk_header->lost, __ATOMIC_ACQUIRE) || sock_dead(g_vk_sock))) {
        mark_lost_locked();
        g_vk_header = nullptr;
        g_vk_ring_at = 0;
    }
    if (!g_vk_header) {
        if (!vulkan_available()) return st::NOT_SUPPORTED;
        int mem = static_cast<int>(syscall(SYS_memfd_create, "pntvk", MFD_CLOEXEC));
        if (mem < 0 || ftruncate(mem, kHeaderBytes + kRingSize) != 0) {
            if (mem >= 0) ::close(mem);
            return st::NO_MEMORY;
        }
        u64 base = 0;
        NTSTATUS s = AddressSpace::get().map_view(base, kHeaderBytes + kRingSize, MEM_MAPPED, PAGE_READWRITE, mem, 0, true, nullptr);
        if (!nt_success(s)) {
            ::close(mem);
            return s;
        }
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
            ::close(mem);
            return st::INSUFFICIENT_RESOURCES;
        }
        const timeval patience{10, 0};  // a daemon that hangs is one that is lost
        setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience);
        int pid = spawn_vulkan({sv[1], mem, log_fd()});
        ::close(sv[1]);
        ::close(mem);
        if (pid < 0) {
            ::close(sv[0]);
            return st::UNSUCCESSFUL;
        }
        PN_INFO("[vulkan] daemon started, process %d", pid);
        g_vk_sock = sv[0];
        g_vk_ring_at = base;
        g_vk_header = reinterpret_cast<Header*>(base);
    }
    if (!wait_vk_word(&g_vk_header->ready, 0, 5000) || __atomic_load_n(&g_vk_header->lost, __ATOMIC_ACQUIRE)) {
        logf("[vulkan] daemon did not start");
        mark_lost_locked();
        return st::UNSUCCESSFUL;
    }
    if (g_vk_header->version != kProtocolVersion) {
        logf("[vulkan] daemon speaks version %u, not %u", g_vk_header->version, kProtocolVersion);
        mark_lost_locked();
        return st::NOT_SUPPORTED;
    }
    e.a = g_vk_header->version;
    e.b = g_vk_header->api_version;
    e.p = g_vk_ring_at;
    return st::SUCCESS;
}

NTSTATUS vk_query_info(Escape& e) {
    std::lock_guard lk(g_vk_mu);
    if (!g_vk_header) return st::INVALID_PARAMETER;
    if (sock_dead(g_vk_sock)) mark_lost_locked();
    e.a = g_vk_header->version;
    e.b = g_vk_header->api_version;
    e.p = g_vk_header->lost ? 0 : g_vk_ring_at;
    return g_vk_header->lost ? st::UNSUCCESSFUL : st::SUCCESS;
}

NTSTATUS vk_map_memory_fd(Escape& e) {
    std::lock_guard lk(g_vk_mu);
    const u64 size = e.p;
    if (g_vk_sock < 0 || !size || size > kMaxMemoryMapBytes || (size & 0xFFFull) != 0) return st::INVALID_PARAMETER;
    ControlHeader req{ControlKind::MapMemoryFd, e.a, 0, e.b, size};
    if (send(g_vk_sock, &req, sizeof req, MSG_NOSIGNAL) != sizeof req) {
        mark_lost_locked();
        return st::UNSUCCESSFUL;
    }
    u32 id = 0;
    std::vector<int> fds;
    if (recv_fds(g_vk_sock, &id, sizeof id, fds) != sizeof id || !id || fds.size() != 1) {
        for (int fd : fds) ::close(fd);
        if (sock_dead(g_vk_sock)) mark_lost_locked();
        return st::NO_MEMORY;
    }
    u64 base = 0;
    NTSTATUS s = AddressSpace::get().map_view(base, size, MEM_MAPPED, PAGE_READWRITE, fds[0], 0, true, nullptr);
    ::close(fds[0]);
    if (!nt_success(s)) return s;
    e.b = id;
    e.p = base;
    return st::SUCCESS;
}

NTSTATUS vk_query(Escape& e) {
    if (!e.p) return st::INVALID_PARAMETER;
    auto* qb = gp<QueryBuffer>(e.p);
    if (qb->in_size > kMaxQueryBytes || qb->out_size > kMaxQueryBytes) return st::BUFFER_OVERFLOW;
    if (qb->in_size && !qb->in_ptr) return st::INVALID_PARAMETER;
    if (qb->out_size && !qb->out_ptr) return st::INVALID_PARAMETER;

    std::lock_guard lk(g_vk_mu);
    if (g_vk_sock < 0 || sock_dead(g_vk_sock)) {
        mark_lost_locked();
        return st::UNSUCCESSFUL;
    }

    std::vector<u8> send_buf(sizeof(ControlHeader) + qb->in_size);
    ControlHeader hdr{ControlKind::Query, qb->op, qb->in_size, e.a, 0};
    std::memcpy(send_buf.data(), &hdr, sizeof(hdr));
    if (qb->in_size) std::memcpy(send_buf.data() + sizeof(hdr), gp<const void>(qb->in_ptr), qb->in_size);

    if (send(g_vk_sock, send_buf.data(), send_buf.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(send_buf.size())) {
        mark_lost_locked();
        return st::UNSUCCESSFUL;
    }

    std::vector<u8> recv_buf(sizeof(ControlReply) + qb->out_size);
    ssize_t got = -1;
    do {
        got = recv(g_vk_sock, recv_buf.data(), recv_buf.size(), 0);
    } while (got < 0 && errno == EINTR);
    if (got < static_cast<ssize_t>(sizeof(ControlReply))) {
        mark_lost_locked();
        return st::UNSUCCESSFUL;
    }

    ControlReply reply{};
    std::memcpy(&reply, recv_buf.data(), sizeof(reply));
    if (reply.status < 0) {
        qb->bytes_written = 0;
        return st::UNSUCCESSFUL;
    }
    const u32 avail = static_cast<u32>(got - static_cast<ssize_t>(sizeof(ControlReply)));
    if (reply.size > avail || reply.size > qb->out_size) {
        qb->bytes_written = 0;
        return st::BUFFER_OVERFLOW;
    }
    if (reply.size) std::memcpy(gp<void>(qb->out_ptr), recv_buf.data() + sizeof(ControlReply), reply.size);
    qb->bytes_written = reply.size;
    return st::SUCCESS;
}

}  // namespace

void vulkan_shutdown() {
    std::lock_guard lk(g_vk_mu);
    mark_lost_locked();
    g_vk_header = nullptr;
    g_vk_ring_at = 0;
}

NTSTATUS vulkan_escape(Escape& e) {
    if (e.op == Escape::Connect) return vk_connect(e);
    if (e.op == Escape::Disconnect) {
        vulkan_shutdown();
        return st::SUCCESS;
    }
    if (e.op == Escape::QueryInfo) return vk_query_info(e);
    // Its memory stays when another thread disconnects, so what is read here once is good to the end.
    Header* header;
    {
        std::lock_guard lk(g_vk_mu);
        header = g_vk_header;
    }
    if (!header) return st::INVALID_PARAMETER;
    switch (e.op) {
    case Escape::MapMemoryFd: return vk_map_memory_fd(e);
    case Escape::Query: return vk_query(e);
    case Escape::Wake:
        syscall(SYS_futex, &header->sleeping, FUTEX_WAKE, 1, nullptr, nullptr, 0);
        return st::SUCCESS;
    case Escape::Wait: {
        __atomic_fetch_add(&header->waiting, 1, __ATOMIC_SEQ_CST);
        NTSTATUS s = st::SUCCESS;
        for (;;) {
            u32 seen = __atomic_load_n(&header->completed, __ATOMIC_ACQUIRE);
            if (__atomic_load_n(&header->lost, __ATOMIC_ACQUIRE)) {
                s = st::UNSUCCESSFUL;
                break;
            }
            if (static_cast<i32>(seen - e.a) >= 0) break;
            if (!wait_vk_word(&header->completed, seen, e.b)) {
                std::lock_guard lk(g_vk_mu);
                if (header != g_vk_header || sock_dead(g_vk_sock)) {
                    logf("[vulkan] daemon has ended");
                    if (header == g_vk_header) mark_lost_locked();
                    s = st::UNSUCCESSFUL;
                    break;
                }
                s = st::TIMEOUT;
                break;
            }
        }
        __atomic_fetch_sub(&header->waiting, 1, __ATOMIC_SEQ_CST);
        return s;
    }
    default:
        return st::INVALID_PARAMETER;
    }
}

}  // namespace pn::win32k
