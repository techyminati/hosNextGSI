// Sockets over the host's. A request that cannot finish at once goes on a list that one host thread,
// the network thread, works on: it polls the sockets and completes requests as Windows does, with the
// status block, the event, an APC, and a packet to the file's completion port.
//
// Lock order: net_mutex(), then wait_mutex().
#include "afd.hpp"

#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <list>
#include <map>
#include <optional>
#include <vector>

#include "../boot.hpp"
#include "../log.hpp"
#include "../object.hpp"
#include "../thread.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"
#include "addrsort.hpp"
#include "alpc.hpp"
#include "netguard.hpp"
#include "nsi.hpp"
#include "widen.hpp"

namespace pn {

using Clock = std::chrono::steady_clock;

// Events of AFD_POLL and WSAEventSelect.
constexpr u32 EV_RECEIVE = 1, EV_OOB = 2, EV_SEND = 4, EV_DISCONNECT = 8, EV_ABORT = 0x10, EV_LOCAL_CLOSE = 0x20,
              EV_CONNECT = 0x40, EV_ACCEPT = 0x80, EV_CONNECT_FAIL = 0x100;

constexpr NTSTATUS S_PENDING = 0x103, S_CANCELLED = 0xC0000120, S_NOT_READY = 0xC00000A3, S_BUFFER_OVERFLOW = 0x80000005,
                   S_REFUSED = 0xC0000236, S_RESET = 0xC000020D, S_IO_TIMEOUT = 0xC00000B5, S_INVALID_CONNECTION = 0xC0000140,
                   S_SHUT_DOWN = 0xC00000B0;

struct Endpoint {
    ~Endpoint() {
        for (auto& [seq, fd] : accepted) ::close(fd);
        if (fd >= 0) ::close(fd);
    }
    int fd = -1;
    int family = AF_INET, type = SOCK_STREAM, proto = 0;  // the host's
    bool bound = false, listening = false, connected = false, nonblocking = false, connecting = false;
    bool send_closed = false, receive_closed = false;
    bool closed = false;  // the last handle is gone
    bool check_peers = false;  // listening, and others can connect: they are turned away
    NTSTATUS connect_status = 0;
    std::string context;  // mswsock's own
    u32 next_sequence = 1;
    std::map<u32, int> accepted;  // connections reported but not yet given a socket
    Peers peers;                  // of a datagram socket; net().mu guards them

    // WSAEventSelect
    std::shared_ptr<Event> event;
    u32 mask = 0;
    u32 recorded = 0;   // happened and not yet enumerated
    u32 silenced = 0;   // recorded; again only after the call that re-enables it
    NTSTATUS status[13] = {};

    bool stream() const { return type == SOCK_STREAM; }
};

namespace {

struct Request {
    std::shared_ptr<Endpoint> ep;
    std::weak_ptr<File> file;
    std::weak_ptr<File> accepts;  // AcceptEx: the socket that becomes the connection
    bool accepting = false;       // whether there is one
    std::shared_ptr<Object> port;
    u64 port_key = 0;
    std::shared_ptr<Event> event;
    std::weak_ptr<Thread> thread;
    u64 apc = 0, apc_ctx = 0, iosb = 0;
    short events = 0;  // for ep's socket
    std::vector<std::pair<std::shared_ptr<Endpoint>, short>> others;  // AFD_POLL's
    bool timed = false;
    Clock::time_point deadline;
    // Tries once; true when the request is finished. `end`: it has to finish now, with this status.
    std::function<bool(NTSTATUS& s, u64& info, NTSTATUS end)> attempt;
    bool done = false;
    NTSTATUS result = 0;
};

struct Net {
    std::mutex mu;
    std::list<std::shared_ptr<Request>> requests;
    std::vector<std::weak_ptr<Endpoint>> selects;
    int wake = -1;
    bool started = false;
};

Net& net() {
    static Net& n = *new Net;
    return n;
}

NTSTATUS net_status(int e) {
    switch (e) {
        case 0: return st::SUCCESS;
        case EAGAIN: return S_NOT_READY;
        case ECONNREFUSED: return S_REFUSED;
        case ECONNRESET: case EPIPE: return S_RESET;
        case ETIMEDOUT: return S_IO_TIMEOUT;
        case ENETUNREACH: case ENETDOWN: return 0xC000023C;
        case EHOSTUNREACH: return 0xC000023D;
        case EADDRINUSE: return 0xC000020A;
        case EADDRNOTAVAIL: return 0xC0000207;
        case EAFNOSUPPORT: case EPROTONOSUPPORT: return st::NOT_SUPPORTED;
        case ENOTCONN: return S_INVALID_CONNECTION;
        case EISCONN: return 0xC000023B;
        case EACCES: case EPERM: return st::ACCESS_DENIED;
        case EMSGSIZE: return 0xC0000206;
        case EFAULT: return st::ACCESS_VIOLATION;
        case ENOBUFS: case ENOMEM: return 0xC000009A;
        case ECONNABORTED: return 0xC0000241;
        case EINVAL: return st::INVALID_PARAMETER;
        default: return st::UNSUCCESSFUL;
    }
}

// ---- addresses: the layouts agree except for the number of IPv6 -----------------------------

constexpr u16 kWinInet6 = 23;

bool address_in(u64 p, sockaddr_storage& a, socklen_t& len) {
    std::memset(&a, 0, sizeof a);
    u16 fam = *gp<u16>(p);
    if (fam == 2 || fam == 0) len = sizeof(sockaddr_in);
    else if (fam == kWinInet6) len = sizeof(sockaddr_in6);
    else return false;
    std::memcpy(&a, gp<void>(p), len);
    a.ss_family = fam == kWinInet6 ? AF_INET6 : AF_INET;
    return true;
}

// The name server of nt/dns.cpp has a port it may use; programs see it at the usual one.
void readdress(sockaddr_storage& a, u32 ip, u16 port, u32 to_ip, u16 to_port) {
    in_addr* at = v4_of(a);
    auto& p = reinterpret_cast<sockaddr_in&>(a).sin_port;  // at the same place in both
    if (!at || at->s_addr != htonl(ip) || p != htons(port)) return;
    at->s_addr = htonl(to_ip);
    p = htons(to_port);
}
void to_name_server(sockaddr_storage& a, int sock_type) {
    if (sock_type == SOCK_DGRAM) readdress(a, kNameServer, 53, INADDR_LOOPBACK, name_server_port());
}
void from_name_server(sockaddr_storage& a, int sock_type) {
    if (sock_type == SOCK_DGRAM) readdress(a, INADDR_LOOPBACK, name_server_port(), kNameServer, 53);
}

u32 address_out(const sockaddr_storage& a, u64 p, u32 room) {
    u32 n = a.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    sockaddr_storage b = a;
    b.ss_family = a.ss_family == AF_INET6 ? kWinInet6 : 2;
    if (a.ss_family != AF_INET6) std::memset(reinterpret_cast<char*>(&b) + 8, 0, 8);
    if (p) std::memcpy(gp<void>(p), &b, std::min(n, room));
    return std::min(n, room);
}

std::string address_text(const sockaddr_storage& a) {
    char buf[80];
    if (a.ss_family == AF_INET6) return "[v6]:" + std::to_string(ntohs(reinterpret_cast<const sockaddr_in6&>(a).sin6_port));
    auto& v4 = reinterpret_cast<const sockaddr_in&>(a);
    auto* b = reinterpret_cast<const u8*>(&v4.sin_addr);
    std::snprintf(buf, sizeof buf, "%u.%u.%u.%u:%u", b[0], b[1], b[2], b[3], ntohs(v4.sin_port));
    return buf;
}

// Whom a datagram socket sends something may answer (netguard.hpp).
void expect_answers(Endpoint& ep, const sockaddr_storage& from) {
    if (ep.type != SOCK_DGRAM) return;
    std::lock_guard lk(net().mu);
    ep.peers.sends_to(ep.fd, from);
}

// ---- completion ---------------------------------------------------------------------------

void finish(Request& r, NTSTATUS s, u64 info) {  // net_mutex may be held, wait_mutex not
    auto f = r.file.lock();
    std::lock_guard lk(wait_mutex());
    put_iosb(r.iosb, s, info);
    if (r.event) r.event->set(true);
    if (f) f->io_done = true;
    if (r.apc) {
        if (auto th = r.thread.lock()) th->apcs.push_back(Apc{r.apc, r.apc_ctx, block_address(r.iosb), 0});
    } else if (r.port && r.apc_ctx) {
        iocp_post(r.port.get(), r.port_key, r.apc_ctx, s, info);
    }
    r.done = true;
    r.result = s;
    wake_waiters();
}

// ---- state of a socket as events ------------------------------------------------------------

// What is true of the socket now, out of `want`.
u32 current_events(Endpoint& ep, u32 want, NTSTATUS& status) {
    status = st::SUCCESS;
    if (ep.closed) return EV_LOCAL_CLOSE;
    u32 got = 0;
    if (ep.connect_status) {
        if (want & EV_CONNECT_FAIL) {
            status = ep.connect_status;
            return EV_CONNECT_FAIL;
        }
        return 0;
    }
    if (ep.stream() && !ep.listening && !ep.connected) return 0;
    if (ep.connected && ep.stream()) got |= want & EV_CONNECT;
    pollfd p{ep.fd, POLLIN | POLLOUT | POLLPRI | POLLRDHUP, 0};
    if (::poll(&p, 1, 0) < 0) return got;
    if (ep.listening) {
        if ((p.revents & POLLIN) || !ep.accepted.empty()) got |= want & EV_ACCEPT;
        return got;
    }
    if ((p.revents & POLLOUT) && !(p.revents & POLLERR)) got |= want & EV_SEND;
    if (p.revents & POLLPRI) got |= want & EV_OOB;
    if (p.revents & (POLLIN | POLLHUP | POLLERR | POLLRDHUP)) {
        char b;
        ssize_t n = ep.stream() ? ::recv(ep.fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) : 1;
        if (n > 0 && (p.revents & POLLIN)) got |= want & EV_RECEIVE;
        else if (n == 0) got |= want & EV_DISCONNECT;
        else if (n < 0 && errno != EAGAIN) {
            status = net_status(errno);
            got |= want & EV_ABORT;
        }
    }
    return got;
}

short poll_bits(const Endpoint& ep, u32 events) {
    if (ep.closed || ep.fd < 0) return 0;
    if (ep.stream() && !ep.listening && !ep.connected) return 0;  // Linux calls an idle socket hung up
    short b = 0;
    if (events & (EV_RECEIVE | EV_DISCONNECT | EV_ABORT | EV_ACCEPT)) b |= POLLIN | POLLRDHUP;
    if (events & EV_SEND) b |= POLLOUT;
    if (events & EV_OOB) b |= POLLPRI;
    return b;
}

int event_bit(u32 e) { return __builtin_ctz(e); }

// Records what happened for WSAEventSelect. net().mu held.
bool update_select(Endpoint& ep) {
    if (!ep.mask || !ep.event || ep.closed) return false;
    u32 open = ep.mask & ~ep.silenced;
    if (!open) return false;
    NTSTATUS s;
    u32 now = current_events(ep, open, s) & open;
    if (!now) return false;
    for (u32 e = now; e; e &= e - 1) ep.status[event_bit(e)] = (e & -e) & (EV_ABORT | EV_CONNECT_FAIL) ? s : st::SUCCESS;
    ep.recorded |= now;
    ep.silenced |= now;
    std::lock_guard lk(wait_mutex());
    ep.event->set(true);
    return true;
}

void rearm(Endpoint& ep, u32 events);

// ---- the network thread --------------------------------------------------------------------

void wake_net() {
    if (net().wake >= 0) eventfd_write(net().wake, 1);
}

void* net_main(void*) {
    Net& n = net();
    std::vector<pollfd> fds;
    for (;;) {
        fds.assign(1, pollfd{n.wake, POLLIN, 0});
        bool timed = false;
        Clock::time_point next;
        {
            std::lock_guard lk(n.mu);
            for (auto& r : n.requests) {
                if (r->ep && r->events && r->ep->fd >= 0) fds.push_back({r->ep->fd, r->events, 0});
                for (auto& [ep, ev] : r->others)
                    if (short b = poll_bits(*ep, static_cast<u16>(ev))) fds.push_back({ep->fd, b, 0});
                if (r->timed && (!timed || r->deadline < next)) next = r->deadline, timed = true;
            }
            std::erase_if(n.selects, [](auto& w) { auto e = w.lock(); return !e || !e->mask || e->closed; });
            for (auto& w : n.selects)
                if (auto e = w.lock())
                    if (short b = poll_bits(*e, e->mask & ~e->silenced)) fds.push_back({e->fd, b, 0});
        }
        int ms = -1;
        if (timed) {
            auto left = std::chrono::duration_cast<std::chrono::milliseconds>(next - Clock::now()).count();
            ms = static_cast<int>(std::clamp<int64_t>(left + 1, 0, 3600000));
        }
        int ready = ::poll(fds.data(), fds.size(), ms);
        bool woken = fds[0].revents != 0;
        if (woken) {
            eventfd_t v;
            eventfd_read(n.wake, &v);
        }
        bool progress = false;
        // Released outside the lock. A program may close a file while its request is looked at here, and the last to
        // let go of it takes the lock (afd_closed).
        std::vector<std::shared_ptr<Request>> gone;
        std::vector<std::shared_ptr<File>> files;
        {
            std::lock_guard lk(n.mu);
            auto now = Clock::now();
            std::vector<std::pair<Endpoint*, short>> blocked;  // requests of one direction keep their order
            for (auto it = n.requests.begin(); it != n.requests.end();) {
                auto& r = *it;
                files.push_back(r->file.lock());
                // AcceptEx ends with each of its two sockets, whichever of them it waits for.
                bool closed = !files.back() || (r->ep && r->ep->closed);
                if (r->accepting) files.push_back(r->accepts.lock()), closed |= !files.back();
                NTSTATUS s = st::SUCCESS;
                u64 info = 0;
                NTSTATUS end = closed ? S_CANCELLED : r->timed && now >= r->deadline ? st::TIMEOUT : 0;
                std::pair<Endpoint*, short> key{r->ep.get(), r->events};
                bool wait = !end && r->ep && r->events && std::find(blocked.begin(), blocked.end(), key) != blocked.end();
                if (!wait && r->attempt(s, info, end)) {
                    finish(*r, s, info);
                    gone.push_back(r);
                    it = n.requests.erase(it);
                    progress = true;
                    continue;
                }
                if (r->ep.get() != key.first) progress = true;  // it waits for another socket now
                else if (r->ep && r->events) blocked.push_back(key);
                ++it;
            }
            for (auto& w : n.selects)
                if (auto e = w.lock()) progress |= update_select(*e);
        }
        gone.clear();
        files.clear();
        // Something the host calls ready and nobody could use: do not spin on it.
        if (ready > 0 && !woken && !progress) ::usleep(5000);
    }
    return nullptr;
}

void start_net() {  // net().mu held
    Net& n = net();
    if (!n.started) {
        n.started = true;
        n.wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_t t;
        if (pthread_create(&t, &attr, net_main, nullptr) != 0) fatal("cannot start the network thread");
        pthread_attr_destroy(&attr);
    }
    wake_net();
}

void rearm(Endpoint& ep, u32 events) {
    if (!(ep.silenced & events)) return;
    ep.silenced &= ~events;
    if (ep.mask) wake_net();
}

// ---- requests -----------------------------------------------------------------------------

struct Io {
    Call& c;
    const std::shared_ptr<File>& f;
    u64 event, apc, apc_ctx, iosb;
    std::shared_ptr<Request> make() const {
        auto r = std::make_shared<Request>();
        r->ep = f->sock;
        r->file = f;
        r->port = f->port;
        r->port_key = f->port_key;
        r->apc = apc;
        r->apc_ctx = apc_ctx;
        r->iosb = iosb;
        if (c.th) r->thread = std::static_pointer_cast<Thread>(c.th->shared_from_this());
        NTSTATUS s;
        if (event) r->event = ref_as<Event>(event, ObjType::Event, s);
        return r;
    }
};

// Tries a request at once and queues it if it has to wait. may_wait false: "not ready" instead.
NTSTATUS submit(const Io& io, const std::shared_ptr<Request>& r, bool may_wait) {
    Net& n = net();
    {
        std::unique_lock lk(n.mu);
        {
            std::lock_guard g(wait_mutex());
            if (r->event) r->event->set(false);
            io.f->io_done = false;
        }
        bool behind = r->events && std::any_of(n.requests.begin(), n.requests.end(), [&](auto& o) {
            return o->ep == r->ep && o->events == r->events;
        });
        NTSTATUS s = st::SUCCESS;
        u64 info = 0;
        if (!behind && r->attempt(s, info, 0)) {
            lk.unlock();
            // Errors that come back at once complete nothing; the caller has the status.
            if (s >= 0xC0000000) return s;
            if (r->port && (io.f->port_flags & 1)) r->port.reset();  // no packet when it succeeds at once
            finish(*r, s, info);
            return s;
        }
        if (!may_wait) return S_NOT_READY;
        if (!r->ep) io.f->waits = true;
        n.requests.push_back(r);
        start_net();
    }
    if (!io.f->synchronous()) return S_PENDING;
    std::unique_lock lk(wait_mutex());
    while (!r->done) {
        Waiting w(&lk);
        wait_cv().wait(lk);
    }
    return r->result;
}

NTSTATUS done(const Io& io, NTSTATUS s, u64 info = 0) {
    if (s >= 0xC0000000) return s;
    auto r = io.make();
    if (io.f->port_flags & 1) r->port.reset();
    finish(*r, s, info);
    return s;
}

struct Buffers {
    std::vector<iovec> v;
    size_t total = 0;
    void skip(size_t n) {
        size_t i = 0;
        while (i < v.size() && n >= v[i].iov_len) n -= v[i++].iov_len;
        v.erase(v.begin(), v.begin() + static_cast<long>(i));
        if (n && !v.empty()) {
            v[0].iov_base = static_cast<char*>(v[0].iov_base) + n;
            v[0].iov_len -= n;
        }
    }
};

Buffers buffers_of(u64 array, u32 count) {  // WSABUF {ULONG len; CHAR* buf}
    Buffers b;
    const bool narrow = wow::active();
    const u32 word = narrow ? 4 : 8;
    for (u32 i = 0; i < count && i < IOV_MAX; ++i) {
        const u64 at = array + 2ull * word * i;
        u32 len = *gp<u32>(at);
        b.v.push_back({gp<void>(read_word(at + word, narrow)), len});
        b.total += len;
    }
    return b;
}

constexpr u32 AFD_OVERLAPPED = 2;
constexpr u32 TDI_EXPEDITED = 0x40, TDI_PEEK = 0x80;

struct Receive {
    Buffers b;
    u32 flags = 0;
    u64 address = 0, address_len = 0, control = 0, control_len = 0, flags_out = 0;
};

NTSTATUS receive(const Io& io, Receive rx, bool may_wait) {
    auto r = io.make();
    Endpoint& ep0 = *r->ep;
    if (ep0.receive_closed) return S_SHUT_DOWN;
    if (ep0.stream() && !ep0.connected) return S_INVALID_CONNECTION;
    if (!ep0.stream() && !ep0.bound && !ep0.connected) return st::INVALID_PARAMETER;
    bool oob = rx.flags & TDI_EXPEDITED;
    r->events = oob ? POLLPRI : POLLIN;
    bool wait = may_wait;
    r->attempt = [ep = r->ep, rx, oob](NTSTATUS& s, u64& info, NTSTATUS end) mutable {
        if (end) {
            s = end;
            return true;
        }
        if (ep->stream() && rx.b.total == 0) {  // only asks to be told about data
            pollfd p{ep->fd, POLLIN, 0};
            return ::poll(&p, 1, 0) > 0;
        }
        sockaddr_storage from{};
        msghdr m{};
        m.msg_iov = rx.b.v.data();
        m.msg_iovlen = rx.b.v.size();
        m.msg_name = &from;
        m.msg_namelen = sizeof from;
        alignas(cmsghdr) char control[256];
        if (rx.control_len) m.msg_control = control, m.msg_controllen = sizeof control;
        ssize_t n = ::recvmsg(ep->fd, &m, MSG_DONTWAIT | (rx.flags & TDI_PEEK ? MSG_PEEK : 0) | (oob ? MSG_OOB : 0));
        if (n < 0) {
            if (errno == EAGAIN || errno == EINTR) return false;
            s = net_status(errno);
            return true;
        }
        info = static_cast<u64>(n);
        if (m.msg_flags & MSG_TRUNC) s = S_BUFFER_OVERFLOW;
        if (rx.address && m.msg_namelen) {
            from_name_server(from, ep->type);
            u32 room = rx.address_len ? *gp<u32>(rx.address_len) : 28;
            u32 len = address_out(from, rx.address, room);
            if (rx.address_len) *gp<u32>(rx.address_len) = len;
        }
        if (!ep->stream()) PN_TRACE("    fd %d receives %zd bytes from %s", ep->fd, n, address_text(from).c_str());
        u32 used = 0, room = rx.control_len ? *gp<u32>(rx.control_len) : 0;
        const bool narrow = wow::active();
        const u32 head = narrow ? 12 : 16, align = narrow ? 3 : 7;
        for (cmsghdr* h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
            // WSACMSGHDR {SIZE_T length; INT level, type}, then the data; the index is a ULONG in both.
            u32 level, n;
            u8 data[20];
            if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO) {
                auto* i = reinterpret_cast<in_pktinfo*>(CMSG_DATA(h));
                level = 0, n = 8;
                std::memcpy(data, &i->ipi_addr, 4), std::memcpy(data + 4, &i->ipi_ifindex, 4);
            } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_PKTINFO) {
                level = 41, n = 20;
                std::memcpy(data, CMSG_DATA(h), 20);
            } else {
                continue;
            }
            if (used + head + n > room) {
                s = S_BUFFER_OVERFLOW;
                break;
            }
            u64 at = rx.control + used;
            write_word(at, head + n, narrow);
            *gp<u32>(at + head - 8) = level, *gp<u32>(at + head - 4) = 19;
            std::memcpy(gp<void>(at + head), data, n);
            used = std::min((used + head + n + align) & ~align, room);
        }
        if (rx.control_len) *gp<u32>(rx.control_len) = used;
        if (rx.flags_out) *gp<u32>(rx.flags_out) = s == S_BUFFER_OVERFLOW ? 0x100 : 0;  // MSG_TRUNC
        rearm(*ep, EV_RECEIVE | EV_OOB);
        return true;
    };
    NTSTATUS s = submit(io, r, wait);
    if (s == S_NOT_READY) {
        std::lock_guard lk(net().mu);
        rearm(ep0, EV_RECEIVE);
    }
    return s;
}

NTSTATUS transmit(const Io& io, Buffers b, u32 flags, u64 to, bool may_wait) {
    auto r = io.make();
    Endpoint& ep0 = *r->ep;
    if (ep0.send_closed) return S_SHUT_DOWN;
    if (ep0.stream() && !ep0.connected) return S_INVALID_CONNECTION;
    sockaddr_storage a{};
    socklen_t len = 0;
    if (to && !address_in(to, a, len)) return 0xC0000207;
    to_name_server(a, ep0.type);
    if (len) expect_answers(ep0, a);
    r->events = POLLOUT;
    // A socket that does not wait takes what fits.
    r->attempt = [ep = r->ep, b, flags, a, len, sent = u64{0}, left = u64{b.total}, may_wait](NTSTATUS& s, u64& info, NTSTATUS end) mutable {
        if (end) {
            s = end;
            info = sent;
            return true;
        }
        for (;;) {
            msghdr m{};
            m.msg_iov = b.v.data();
            m.msg_iovlen = b.v.size();
            if (len) m.msg_name = &a, m.msg_namelen = len;
            const bool kept = len && offline(&a);
            if (kept) PN_INFO("[net] offline: nothing is sent to %s", address_text(a).c_str());
            errno = ENETUNREACH;
            ssize_t n = kept ? -1 : ::sendmsg(ep->fd, &m, MSG_DONTWAIT | MSG_NOSIGNAL | (flags & 0x20 ? MSG_OOB : 0));
            if (len) PN_TRACE("    fd %d sends to %s: %zd", ep->fd, address_text(a).c_str(), n);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) {
                if (errno == EAGAIN) {
                    if (sent && !may_wait) break;
                    return false;
                }
                s = net_status(errno);
                return true;
            }
            sent += static_cast<u64>(n);
            left -= static_cast<u64>(n);
            ep->bound = true;
            if (!ep->stream() || !left) break;
            b.skip(static_cast<size_t>(n));
        }
        info = sent;
        return true;
    };
    NTSTATUS s = submit(io, r, may_wait);
    if (s == S_NOT_READY) {
        std::lock_guard lk(net().mu);
        rearm(ep0, EV_SEND);
    }
    return s;
}

NTSTATUS connect_to(const Io& io, const std::shared_ptr<Endpoint>& ep, u64 address, Buffers first) {
    sockaddr_storage a;
    socklen_t len;
    if (!address_in(address, a, len)) return 0xC0000207;
    PN_INFO("[net] connect to %s", address_text(a).c_str());
    to_name_server(a, ep->type);
    expect_answers(*ep, a);
    auto r = io.make();
    r->ep = ep;
    r->events = POLLOUT;
    r->attempt = [ep, a, len, first, begun = false](NTSTATUS& s, u64& info, NTSTATUS end) mutable {
        int e = 0;
        if (end) {
            s = end;
            return true;
        }
        if (!begun) {
            begun = true;
            ep->connect_status = 0;
            if (offline(&a) || ::connect(ep->fd, reinterpret_cast<sockaddr*>(&a), len) != 0) {
                if (errno == EINPROGRESS) {
                    ep->connecting = true;
                    return false;
                }
                e = errno;
            }
        } else {
            pollfd p{ep->fd, POLLOUT, 0};
            if (::poll(&p, 1, 0) <= 0) return false;
            socklen_t el = sizeof e;
            getsockopt(ep->fd, SOL_SOCKET, SO_ERROR, &e, &el);
        }
        ep->connecting = false;
        ep->silenced &= ~(EV_CONNECT | EV_CONNECT_FAIL);
        s = net_status(e);
        if (e) {
            PN_INFO("[net] connect to %s: %s", address_text(a).c_str(), strerror(e));
            ep->connect_status = s;
            return true;
        }
        ep->connected = ep->bound = true;
        if (first.total) {  // ConnectEx's data
            msghdr m{};
            m.msg_iov = first.v.data();
            m.msg_iovlen = first.v.size();
            ssize_t n = ::sendmsg(ep->fd, &m, MSG_NOSIGNAL);
            info = n > 0 ? static_cast<u64>(n) : 0;
        }
        return true;
    };
    NTSTATUS s = submit(io, r, true);
    if (ep->mask) wake_net();
    return s;
}

int accept_one(Endpoint& ep, sockaddr_storage& from) {
    for (;;) {
        socklen_t len = sizeof from;
        const int fd = ::accept4(ep.fd, reinterpret_cast<sockaddr*>(&from), &len, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0 || !ep.check_peers || from_this_device(fd, from)) return fd;
        PN_INFO("[net] a connection from %s is turned away", address_text(from).c_str());
        ::close(fd);
    }
}

void give_connection(File& f, int fd) {  // the socket that was opened for it becomes the connection
    Endpoint& e = *f.sock;
    if (e.fd < 0) {
        e.fd = fd;
    } else {
        dup3(fd, e.fd, O_CLOEXEC);
        ::close(fd);
    }
    f.fd = e.fd;
    e.connected = e.bound = true;
}

// ---- options ------------------------------------------------------------------------------

struct Option {
    u32 level, name;
    int host_level, host_name;
};
const Option kOptions[] = {
    {0xFFFF, 0x0004, SOL_SOCKET, SO_REUSEADDR}, {0xFFFF, 0x0008, SOL_SOCKET, SO_KEEPALIVE},
    {0xFFFF, 0x0010, SOL_SOCKET, SO_DONTROUTE}, {0xFFFF, 0x0020, SOL_SOCKET, SO_BROADCAST},
    {0xFFFF, 0x0100, SOL_SOCKET, SO_OOBINLINE}, {0xFFFF, 0x1001, SOL_SOCKET, SO_SNDBUF},
    {0xFFFF, 0x1002, SOL_SOCKET, SO_RCVBUF},    {0xFFFF, 0x1007, SOL_SOCKET, SO_ERROR},
    {0, 3, IPPROTO_IP, IP_TOS},                 {0, 4, IPPROTO_IP, IP_TTL},
    {0, 10, IPPROTO_IP, IP_MULTICAST_TTL},      {0, 11, IPPROTO_IP, IP_MULTICAST_LOOP},
    {0, 12, IPPROTO_IP, IP_ADD_MEMBERSHIP},     {0, 13, IPPROTO_IP, IP_DROP_MEMBERSHIP},
    {6, 1, IPPROTO_TCP, TCP_NODELAY},           {6, 3, IPPROTO_TCP, TCP_KEEPIDLE},
    {6, 4, IPPROTO_TCP, TCP_MAXSEG},            {6, 16, IPPROTO_TCP, TCP_KEEPCNT},
    {6, 17, IPPROTO_TCP, TCP_KEEPINTVL},        {41, 4, IPPROTO_IPV6, IPV6_UNICAST_HOPS},
    {41, 10, IPPROTO_IPV6, IPV6_MULTICAST_HOPS}, {41, 11, IPPROTO_IPV6, IPV6_MULTICAST_LOOP},
    {41, 12, IPPROTO_IPV6, IPV6_JOIN_GROUP},    {41, 13, IPPROTO_IPV6, IPV6_LEAVE_GROUP},
    {41, 27, IPPROTO_IPV6, IPV6_V6ONLY},          {0, 19, IPPROTO_IP, IP_PKTINFO},
    {41, 19, IPPROTO_IPV6, IPV6_RECVPKTINFO},   {41, 9, IPPROTO_IPV6, IPV6_MULTICAST_IF},
};

const Option* option_of(u32 level, u32 name) {
    for (auto& o : kOptions)
        if (o.level == level && o.name == name) return &o;
    return nullptr;
}

// SIO_ADDRESS_LIST_SORT. SOCKET_ADDRESS_LIST {INT count; {SOCKADDR* address; INT length}[]} in and out, which may be the
// same buffer; the entries go on pointing to the caller's addresses.
NTSTATUS sort_addresses(const Io& io, u64 data, u64 data_len, u64 out, u32 out_len) {
    const bool narrow = wow::active();
    const u32 word = narrow ? 4 : 8, entry = 2 * word;
    if (data_len < word) return st::INVALID_PARAMETER;
    const u32 count = *gp<u32>(data);
    const u64 size = word + u64{count} * entry;
    if (count > 4096 || data_len < size) return st::INVALID_PARAMETER;
    if (out_len < size) return st::BUFFER_TOO_SMALL;
    const std::vector<u8> entries(gp<u8>(data + word), gp<u8>(data + size));
    std::vector<sockaddr_storage> addresses(count);
    socklen_t len;
    for (u32 i = 0; i < count; ++i) {
        const u64 e = reinterpret_cast<u64>(&entries[entry * i]);
        const u32 length = *gp<u32>(e + word);
        if (length < 16 || !address_in(read_word(e, narrow), addresses[i], len) || length < len) return st::INVALID_PARAMETER;
    }
    write_word(out, count, narrow);
    u64 at = out + word;
    for (unsigned i : address_order(addresses)) {
        std::memcpy(gp<void>(at), &entries[entry * i], entry);
        at += entry;
    }
    return done(io, st::SUCCESS, static_cast<u32>(size));
}

NTSTATUS transport_ioctl(const Io& io, Endpoint& ep, u64 in, u32 in_len, u64 out, u32 out_len) {
    // {Type, Level, IoControlCode, BOOLEAN EndpointIoctl, InputBuffer, InputBufferLength}
    if (in_len < 0x20) return st::INVALID_PARAMETER;
    u32 kind = *gp<u32>(in), level = *gp<u32>(in + 4), code = *gp<u32>(in + 8);
    u64 data = *gp<u64>(in + 16), data_len = *gp<u64>(in + 24);
    const Option* o = option_of(level, code);
    if (kind == 1) {  // setsockopt
        if (!o) {
            PN_INFO("[net] setsockopt %x:%x ignored", level, code);
            return done(io, st::SUCCESS);
        }
        int v = data_len >= 4 ? *gp<int>(data) : data_len ? *gp<u8>(data) : 0;
        const void* p = data_len > 4 ? gp<void>(data) : &v;
        socklen_t n = data_len > 4 ? static_cast<socklen_t>(data_len) : sizeof v;
        if (setsockopt(ep.fd, o->host_level, o->host_name, p, n) != 0) return net_status(errno);
        return done(io, st::SUCCESS);
    }
    if (kind == 2) {  // getsockopt
        if (!o) {
            PN_REFUSED("[net] getsockopt %x:%x not supported", level, code);
            return st::NOT_SUPPORTED;
        }
        int v = 0;
        socklen_t n = sizeof v;
        if (getsockopt(ep.fd, o->host_level, o->host_name, &v, &n) != 0) return net_status(errno);
        if (o->host_name == SO_SNDBUF || o->host_name == SO_RCVBUF)
            if (o->host_level == SOL_SOCKET) v /= 2;  // Linux reports twice what was set
        u32 w = std::min<u32>(out_len, 4);
        std::memcpy(gp<void>(out), &v, w);
        return done(io, st::SUCCESS, w);
    }
    switch (code) {
        case 0x98000004: {  // SIO_KEEPALIVE_VALS {onoff, time, interval} in ms
            if (data_len < 12) return st::INVALID_PARAMETER;
            int on = *gp<u32>(data) != 0;
            int idle = std::max<int>(1, *gp<u32>(data + 4) / 1000), every = std::max<int>(1, *gp<u32>(data + 8) / 1000);
            setsockopt(ep.fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
            setsockopt(ep.fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
            setsockopt(ep.fd, IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof every);
            return done(io, st::SUCCESS);
        }
        case 0xC8000014: {  // SIO_ROUTING_INTERFACE_QUERY: the local address that reaches another
            sockaddr_storage a;
            socklen_t len;
            if (data_len < 16 || !address_in(data, a, len)) return st::INVALID_PARAMETER;
            int s = ::socket(a.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (!reinterpret_cast<sockaddr_in&>(a).sin_port) reinterpret_cast<sockaddr_in&>(a).sin_port = htons(9);
            int rc = ::connect(s, reinterpret_cast<sockaddr*>(&a), len), e = errno;
            len = sizeof a;
            if (rc == 0) getsockname(s, reinterpret_cast<sockaddr*>(&a), &len);
            ::close(s);
            if (rc != 0) return net_status(e);
            reinterpret_cast<sockaddr_in&>(a).sin_port = 0;
            return done(io, st::SUCCESS, address_out(a, out, out_len));
        }
        case 0xC8000019: return sort_addresses(io, data, data_len, out, out_len);
        case 0x4004747B: {  // SIO_IDEAL_SEND_BACKLOG_QUERY
            if (out_len < 4) return st::BUFFER_TOO_SMALL;
            *gp<u32>(out) = 0x10000;
            return done(io, st::SUCCESS, 4);
        }
        case 0x9800000C: case 0x98000010: case 0x9800000F: case 0x88000009:  // UDP reset reports, loopback fast path
            return done(io, st::SUCCESS);
        case 0x98000012:  // the connection broker (NcbService) marks its one socket as the owner of the channels that wake the
            return done(io, st::SUCCESS);  // device; it does not start without, and Android decides about sleep here
        default: break;
    }
    PN_REFUSED("[net] ioctl kind %u level %x code %x not supported", kind, level, code);
    return st::INVALID_DEVICE_REQUEST;
}

NTSTATUS poll_request(const Io& io, u64 in, u32 in_len, u64 out, u32 out_len) {
    // {LARGE_INTEGER Timeout; ULONG NumberOfHandles; BOOLEAN Unique; {HANDLE, ULONG events, NTSTATUS}[]}
    if (in_len < 16) return st::INVALID_PARAMETER;
    const bool narrow = wow::active();
    const u32 word = narrow ? 4 : 8, each = word + 8;
    u32 n = *gp<u32>(in + 8);
    if (in_len < 16 + u64{each} * n || out_len < 16) return st::INVALID_PARAMETER;
    struct Item {
        u64 handle;
        u32 want;
        std::shared_ptr<Endpoint> ep;
    };
    std::vector<Item> items;
    auto r = io.make();
    r->ep.reset();
    for (u32 i = 0; i < n; ++i) {
        const u64 e = in + 16 + u64{each} * i, handle = read_word(e, narrow);
        const u32 want = *gp<u32>(e + word);
        NTSTATUS s;
        auto f = ref_as<File>(handle, ObjType::File, s);
        if (!f || !f->sock) return st::INVALID_HANDLE;
        items.push_back({handle, want, f->sock});
        r->others.emplace_back(f->sock, static_cast<short>(want));
    }
    if (*gp<int64_t>(in) != INT64_MAX) r->timed = deadline_of(in, r->deadline);
    r->attempt = [items, out, out_len, narrow, word, each, deadline = r->deadline, timed = r->timed](NTSTATUS& s, u64& info, NTSTATUS end) {
        u32 got = 0;
        if (end != S_CANCELLED)
            for (auto& i : items) {
                NTSTATUS es;
                u32 ev = current_events(*i.ep, i.want, es);
                if (!ev || out_len < 16 + u64{each} * (got + 1)) continue;
                u64 e = out + 16 + u64{each} * got++;
                write_word(e, i.handle, narrow);
                *gp<u32>(e + word) = ev;
                *gp<u32>(e + word + 4) = es;
            }
        if (!got && !end && !(timed && Clock::now() >= deadline)) return false;
        *gp<u32>(out + 8) = got;
        info = 16 + u64{each} * got;
        s = end == S_CANCELLED ? end : got ? st::SUCCESS : st::TIMEOUT;
        return true;
    };
    return submit(io, r, true);
}

}  // namespace

// ---- the device ---------------------------------------------------------------------------

NTSTATUS afd_open(const std::u16string& name, u64 ea, u32 ea_len, std::shared_ptr<File>& out) {
    auto ep = std::make_shared<Endpoint>();
    // FILE_FULL_EA_INFORMATION {Next, Flags, NameLength, ValueLength, Name...} "AfdOpenPacketXX"
    bool packet = ea && ea_len >= 8 + 16 + 24 && gp<u8>(ea)[5] == 15;
    if (packet) {
        u64 v = ea + 8 + 16;  // {EndpointFlags, GroupID, AddressFamily, SocketType, Protocol, NameLength, ...}
        int fam = *gp<int>(v + 8), type = *gp<int>(v + 12), proto = *gp<int>(v + 16);
        ep->family = fam == kWinInet6 ? AF_INET6 : fam == 2 ? AF_INET : -1;
        ep->type = type == 1 ? SOCK_STREAM : type == 2 ? SOCK_DGRAM : type == 3 ? SOCK_RAW : -1;
        ep->proto = proto;
        if (ep->family < 0 || ep->type < 0) {
            PN_REFUSED("[net] socket family %d type %d not supported", fam, type);
            return st::NOT_SUPPORTED;
        }
        // Raw sockets need rights nobody has here; for pings the host has a kind that does not.
        bool icmp = proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6;
        ep->fd = ::socket(ep->family, (ep->type == SOCK_RAW && icmp ? SOCK_DGRAM : ep->type) | SOCK_CLOEXEC | SOCK_NONBLOCK, proto);
        if (ep->fd < 0) {
            PN_INFO("[net] socket(%d, %d, %d): %s", fam, type, proto, strerror(errno));
            return net_status(errno);
        }
        int on = 1;
        if (ep->family == AF_INET6) setsockopt(ep->fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
        // Windows does not keep a port busy for old connections.
        if (ep->type == SOCK_STREAM) setsockopt(ep->fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
        if (ep->type == SOCK_DGRAM && !ep->peers.guard(ep->fd)) {
            PN_INFO("[net] no filter for a new socket: %s", strerror(errno));
            return net_status(errno);
        }
    }
    out = std::make_shared<File>();
    out->dev = Device::Afd;
    out->fd = ep->fd;
    out->owns_fd = false;  // the endpoint does
    out->sock = ep;
    PN_TRACE("    afd %s: fd %d", narrow(name).c_str(), ep->fd);
    return st::SUCCESS;
}

void afd_closed(File& f) {
    // Whoever still waits on the socket, or on a device without one, learns about it from the network thread, which
    // drops it then. A program that closes a file may well wait for the end of its request before it goes on.
    if (f.sock && f.sock.use_count() == 1 && f.sock->fd < 0) return;
    Net& n = net();
    std::lock_guard lk(n.mu);
    if (f.sock) f.sock->closed = true;
    if (n.started) wake_net();
}

bool afd_cancel(const std::shared_ptr<File>& f, u64 iosb, Thread* thread) {
    std::vector<std::shared_ptr<Request>> found;
    {
        std::lock_guard lk(net().mu);
        auto& all = net().requests;
        for (auto it = all.begin(); it != all.end();) {
            auto& r = *it;
            if (r->file.lock() == f && (!iosb || block_address(r->iosb) == iosb) && (!thread || r->thread.lock().get() == thread)) {
                found.push_back(r);
                it = all.erase(it);
            } else {
                ++it;
            }
        }
        for (auto& r : found) {
            NTSTATUS s = S_CANCELLED;
            u64 info = 0;
            r->attempt(s, info, S_CANCELLED);
            finish(*r, S_CANCELLED, info);
        }
    }
    return !found.empty();
}

NTSTATUS afd_read_write(Call& c, const std::shared_ptr<File>& f, bool write) {
    if (!f->sock || f->fd < 0) return st::INVALID_DEVICE_REQUEST;
    Io io{c, f, c.arg(1), c.arg(2), c.arg(3), c.arg(4)};
    Buffers b;
    b.v.push_back({gp<void>(c.arg(5)), c.arg32(6)});
    b.total = c.arg32(6);
    if (write) return transmit(io, b, 0, 0, true);
    Receive rx;
    rx.b = b;
    return receive(io, rx, true);
}

// The requests with addresses or handles in them, as the 32-bit mswsock.dll makes them (widen.hpp). Lists of buffers, of
// sockets and of addresses have entries of their own size and are read where they are used.
static const char* fields_of(u32 op) {
    switch (op) {
        case 1: return "upp";                 // then a SOCKADDR
        case 4: return "uup";
        case 5: case 7: return "puuu";
        case 6: return "puuupp";
        case 8: return "puupppupupupup";      // with a TDI_REQUEST and a TDI_CONNECTION_INFORMATION
        case 32: return "upuuu";
        case 33: return "pu";
        case 47: return "uuuupp";
        case 51: return "puuuppppp";
        case 52: return "puuupupuu";
        default: return nullptr;
    }
}

NTSTATUS afd_ioctl(Call& c, const std::shared_ptr<File>& f, u64 event, u64 apc, u64 apc_ctx, u64 iosb, u32 code, u64 in,
                   u32 in_len, u64 out, u32 out_len) {
    Io io{c, f, event, apc, apc_ctx, iosb};
    auto ep = f->sock;
    u32 op = (code >> 2) & 0x3FF;
    if ((code >> 12) != 0x12) return st::INVALID_DEVICE_REQUEST;
    bool needs_socket = op != 1 && op != 9 && op != 49;
    if (needs_socket && ep->fd < 0) return st::INVALID_PARAMETER;
    const bool narrow = wow::active();
    std::optional<Widened> wide;
    if (const char* fields = narrow ? fields_of(op) : nullptr) {
        wide.emplace(in, in_len, fields);
        if (!*wide) return st::INVALID_PARAMETER;
        in = wide->at(), in_len = wide->size();
    }
    switch (op) {
        case 0: {  // AFD_BIND {ULONG ShareAccess; SOCKADDR}
            sockaddr_storage a;
            socklen_t len;
            if (in_len < 4 + 16 || !address_in(in + 4, a, len)) return 0xC0000207;
            if (*gp<u32>(in) == 1 && !ep->stream()) {
                int on = 1;
                setsockopt(ep->fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
            }
            if (::bind(ep->fd, reinterpret_cast<sockaddr*>(&a), len) != 0) {
                PN_INFO("[net] bind to %s: %s", address_text(a).c_str(), strerror(errno));
                return net_status(errno);
            }
            ep->bound = true;
            len = sizeof a;
            getsockname(ep->fd, reinterpret_cast<sockaddr*>(&a), &len);
            return done(io, st::SUCCESS, out ? address_out(a, out, out_len) : 0);
        }
        case 1: {  // AFD_CONNECT {BOOLEAN SanActive; HANDLE RootEndpoint; HANDLE ConnectEndpoint; SOCKADDR}
            if (in_len < 24 + 16) return st::INVALID_PARAMETER;
            std::shared_ptr<Endpoint> target = ep;
            if (ep->fd < 0) {  // through the helper device, for a socket that does not wait
                NTSTATUS s;
                auto t = ref_as<File>(*gp<u64>(in + 16), ObjType::File, s);
                if (!t || !t->sock) return st::INVALID_HANDLE;
                target = t->sock;
            }
            return connect_to(io, target, in + 24, {});
        }
        // AFD_SUPER_CONNECT {BOOLEAN SanActive; SOCKADDR}: ConnectEx, with data to send. For some sockets (WinHTTP's in a
        // service) mswsock.dll puts a TRANSPORT_ADDRESS there: a count, a length, and then what a SOCKADDR has.
        case 49: {
            if (in_len < 4 + 16) return st::INVALID_PARAMETER;
            Buffers b;
            if (out && out_len) b.v.push_back({gp<void>(out), out_len}), b.total = out_len;
            const bool transport = (in_len == 10 + 16 || in_len == 10 + 28) && *gp<u32>(in + 4) == 1 && *gp<u16>(in + 8) + 12u == in_len;
            u64 at = in + (transport ? 10 : *gp<u16>(in + 2) == 2 || *gp<u16>(in + 2) == kWinInet6 ? 2 : 4);
            return connect_to(io, ep, at, b);
        }
        case 2: {  // AFD_START_LISTEN {BOOLEAN SanActive; ULONG Backlog; BOOLEAN DelayedAcceptance}
            if (in_len < 8) return st::INVALID_PARAMETER;
            ep->check_peers = !guard_listener(ep->fd);
            if (::listen(ep->fd, static_cast<int>(std::min<u32>(*gp<u32>(in + 4), 4096))) != 0) return net_status(errno);
            std::lock_guard lk(net().mu);
            ep->listening = true;
            if (ep->mask) wake_net();
            return done(io, st::SUCCESS);
        }
        case 3: case 36: {  // AFD_WAIT_FOR_LISTEN -> {LONG Sequence; SOCKADDR}
            if (!ep->listening) return st::INVALID_PARAMETER;
            auto r = io.make();
            r->events = POLLIN;
            r->attempt = [ep, out, out_len](NTSTATUS& s, u64& info, NTSTATUS end) {
                if (end) {
                    s = end;
                    return true;
                }
                sockaddr_storage from{};
                int fd = accept_one(*ep, from);
                if (fd < 0) {
                    if (errno == EAGAIN || errno == EINTR || errno == ECONNABORTED) return false;
                    s = net_status(errno);
                    return true;
                }
                u32 seq = ep->next_sequence++;
                ep->accepted[seq] = fd;
                *gp<u32>(out) = seq;
                info = 4 + address_out(from, out + 4, out_len - 4);
                rearm(*ep, EV_ACCEPT);
                return true;
            };
            return submit(io, r, !ep->nonblocking);
        }
        case 4: {  // AFD_ACCEPT {BOOLEAN SanActive; LONG Sequence; HANDLE AcceptHandle}
            if (in_len < 16) return st::INVALID_PARAMETER;
            NTSTATUS s;
            auto t = ref_as<File>(*gp<u64>(in + 8), ObjType::File, s);
            if (!t || !t->sock) return st::INVALID_HANDLE;
            std::lock_guard lk(net().mu);
            auto it = ep->accepted.find(*gp<u32>(in + 4));
            if (it == ep->accepted.end()) return st::INVALID_PARAMETER;
            give_connection(*t, it->second);
            ep->accepted.erase(it);
            return done(io, st::SUCCESS);
        }
        case 32: {  // AFD_SUPER_ACCEPT {BOOLEAN, BOOLEAN, HANDLE; ULONG data, local, remote}: AcceptEx
            if (in_len < 28 || !ep->listening) return st::INVALID_PARAMETER;
            NTSTATUS s;
            auto t = ref_as<File>(*gp<u64>(in + 8), ObjType::File, s);
            if (!t || !t->sock) return st::INVALID_HANDLE;
            u32 data = *gp<u32>(in + 16), local = *gp<u32>(in + 20), remote = *gp<u32>(in + 24);
            if (out_len < static_cast<u64>(data) + local + remote) return st::BUFFER_TOO_SMALL;
            auto r = io.make();
            r->events = POLLIN;
            r->accepts = t, r->accepting = true;
            r->attempt = [self = r.get(), ep, out, data, local, remote, have = false](NTSTATUS& s, u64& info, NTSTATUS end) mutable {
                if (end) {
                    s = end;
                    return true;
                }
                const auto t = self->accepts.lock();  // never the last reference: that one takes net().mu when it goes
                if (!have) {
                    sockaddr_storage from{}, here{};
                    int fd = accept_one(*ep, from);
                    if (fd < 0) return false;
                    give_connection(*t, fd);
                    socklen_t len = sizeof here;
                    getsockname(t->fd, reinterpret_cast<sockaddr*>(&here), &len);
                    // GetAcceptExSockaddrs finds the length of each address in the last two bytes of its place.
                    auto put = [](const sockaddr_storage& a, u64 at, u32 size) {
                        if (size > 2) *gp<u16>(at + size - 2) = static_cast<u16>(address_out(a, at, size - 2));
                    };
                    put(here, out + data, local), put(from, out + data + local, remote);
                    have = true;
                    self->ep = t->sock;  // from now on it waits for the first data, if at all
                }
                if (data) {
                    const ssize_t n = ::recv(t->fd, gp<void>(out), data, MSG_DONTWAIT);
                    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return false;
                    info = n > 0 ? static_cast<u64>(n) : 0;
                }
                return true;
            };
            return submit(io, r, true);
        }
        case 5: {  // AFD_RECEIVE {WSABUF*, count, AfdFlags, TdiFlags}
            if (in_len < 20) return st::INVALID_PARAMETER;
            Receive rx;
            rx.b = buffers_of(*gp<u64>(in), *gp<u32>(in + 8));
            rx.flags = *gp<u32>(in + 16);
            return receive(io, std::move(rx), !ep->nonblocking || (*gp<u32>(in + 12) & AFD_OVERLAPPED));
        }
        case 6: case 51: {  // AFD_RECEIVE_DATAGRAM {..., void* Address, ULONG* Length}, _MESSAGE {..., control, length, flags}
            if (in_len < 40) return st::INVALID_PARAMETER;
            Receive rx;
            rx.b = buffers_of(*gp<u64>(in), *gp<u32>(in + 8));
            rx.flags = *gp<u32>(in + 16);
            rx.address = *gp<u64>(in + 24);
            rx.address_len = *gp<u64>(in + 32);
            if (op == 51 && in_len >= 64) {
                rx.control = *gp<u64>(in + 40);
                rx.control_len = *gp<u64>(in + 48);
                rx.flags_out = *gp<u64>(in + 56);
            }
            return receive(io, std::move(rx), !ep->nonblocking || (*gp<u32>(in + 12) & AFD_OVERLAPPED));
        }
        case 7:  // AFD_SEND {WSABUF*, count, AfdFlags, TdiFlags}
            if (in_len < 20) return st::INVALID_PARAMETER;
            return transmit(io, buffers_of(*gp<u64>(in), *gp<u32>(in + 8)), *gp<u32>(in + 16), 0,
                            !ep->nonblocking || (*gp<u32>(in + 12) & AFD_OVERLAPPED));
        case 8: {  // AFD_SEND_DATAGRAM: ... the address' length at 88, itself at 96
            if (in_len < 104) return st::INVALID_PARAMETER;
            return transmit(io, buffers_of(*gp<u64>(in), *gp<u32>(in + 8)), 0, *gp<u64>(in + 96),
                            !ep->nonblocking || (*gp<u32>(in + 12) & AFD_OVERLAPPED));
        }
        case 52:  // AFD_SEND_MESSAGE {WSABUF*, count, AfdFlags, TdiFlags, address, length, control, length}
            if (in_len < 56) return st::INVALID_PARAMETER;
            return transmit(io, buffers_of(*gp<u64>(in), *gp<u32>(in + 8)), *gp<u32>(in + 16), *gp<u64>(in + 24),
                            !ep->nonblocking || (*gp<u32>(in + 12) & AFD_OVERLAPPED));
        case 9: return poll_request(io, in, in_len, out, out_len);
        case 10: {  // AFD_PARTIAL_DISCONNECT {ULONG Mode; LARGE_INTEGER Timeout}
            u32 mode = *gp<u32>(in);
            std::lock_guard lk(net().mu);
            if (mode & 4) {  // abort: the other side gets a reset
                linger l{1, 0};
                setsockopt(ep->fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
                ep->send_closed = ep->receive_closed = true;
            }
            if (mode & 1) {
                ::shutdown(ep->fd, SHUT_WR);
                ep->send_closed = true;
            }
            if (mode & 2) ep->receive_closed = true;
            if (mode & 8) {
                sockaddr none{};
                none.sa_family = AF_UNSPEC;
                ::connect(ep->fd, &none, sizeof none);
                ep->connected = false;
            }
            return done(io, st::SUCCESS);
        }
        case 11: case 15: {  // the socket's address, the other side's
            sockaddr_storage a{};
            socklen_t len = sizeof a;
            int rc = op == 11 ? getsockname(ep->fd, reinterpret_cast<sockaddr*>(&a), &len)
                              : getpeername(ep->fd, reinterpret_cast<sockaddr*>(&a), &len);
            if (rc != 0) return net_status(errno);
            if (op == 15) from_name_server(a, ep->type);
            return done(io, st::SUCCESS, address_out(a, out, out_len));
        }
        case 12: {  // AFD_QUERY_RECEIVE_INFO -> {BytesAvailable, ExpeditedBytesAvailable}
            int n = 0;
            ::ioctl(ep->fd, FIONREAD, &n);
            if (out_len < 8) return st::BUFFER_TOO_SMALL;
            *gp<u32>(out) = static_cast<u32>(n);
            *gp<u32>(out + 4) = 0;
            return done(io, st::SUCCESS, 8);
        }
        case 13:  // AFD_QUERY_HANDLES -> {address, connection}: handles to a TDI transport, which there is not
            if (out_len < (narrow ? 8 : 16)) return st::BUFFER_TOO_SMALL;
            std::memset(gp<void>(out), 0, narrow ? 8 : 16);
            return done(io, st::SUCCESS, narrow ? 8 : 16);
        case 14: {  // AFD_SET_INFORMATION {ULONG Type; pad; value}
            u32 type = *gp<u32>(in);
            if (type == 2) ep->nonblocking = gp<u8>(in + 8)[0] != 0;
            else if (type == 6 || type == 7) {
                int v = *gp<int>(in + 8);
                setsockopt(ep->fd, SOL_SOCKET, type == 6 ? SO_RCVBUF : SO_SNDBUF, &v, sizeof v);
            }
            return done(io, st::SUCCESS);
        }
        case 30: {  // AFD_GET_INFORMATION
            u32 type = *gp<u32>(in);
            if (out_len < 16) return st::BUFFER_TOO_SMALL;
            u64 v = 0;
            int n = 0;
            socklen_t nl = sizeof n;
            if (type == 2) v = ep->nonblocking;
            else if (type == 3 || type == 5) v = ep->stream() ? 0xFFFFFFFF : 65507;
            else if (type == 6 || type == 7) {
                getsockopt(ep->fd, SOL_SOCKET, type == 6 ? SO_RCVBUF : SO_SNDBUF, &n, &nl);
                v = static_cast<u32>(n / 2);
            } else if (type == 8) {
                v = ep->connected ? 0 : 0xFFFFFFFF;  // seconds connected
            }
            *gp<u32>(out) = type;
            *gp<u64>(out + 8) = v;
            return done(io, st::SUCCESS, 16);
        }
        case 16: {  // AFD_GET_CONTEXT
            u32 n = std::min<u32>(out_len, ep->context.size());
            if (n) std::memcpy(gp<void>(out), ep->context.data(), n);
            return done(io, n < ep->context.size() ? S_BUFFER_OVERFLOW : st::SUCCESS, ep->context.size());
        }
        case 17:  // AFD_SET_CONTEXT
            ep->context.assign(gp<char>(in), in_len);
            return done(io, st::SUCCESS);
        case 33: {  // AFD_EVENT_SELECT {HANDLE Event; ULONG Events}
            NTSTATUS s;
            std::shared_ptr<Event> ev;
            if (u64 h = *gp<u64>(in)) {
                ev = ref_as<Event>(h, ObjType::Event, s);
                if (!ev) return s;
            }
            std::lock_guard lk(net().mu);
            ep->event = ev;
            ep->mask = ev ? *gp<u32>(in + 8) : 0;
            ep->recorded = ep->silenced = 0;
            if (ep->mask) {
                net().selects.push_back(ep);
                start_net();
            }
            return done(io, st::SUCCESS);
        }
        case 34: {  // AFD_ENUM_NETWORK_EVENTS -> {ULONG Events; NTSTATUS[13]}; the input "buffer" is an event to reset
            if (out_len < 4 + 13 * 4) return st::BUFFER_TOO_SMALL;
            std::lock_guard lk(net().mu);
            if (in) {
                NTSTATUS s;
                if (auto ev = ref_as<Event>(in, ObjType::Event, s)) {
                    std::lock_guard g(wait_mutex());
                    ev->set(false);
                }
            }
            *gp<u32>(out) = ep->recorded;
            for (int i = 0; i < 13; ++i) *gp<u32>(out + 4 + 4 * i) = ep->status[i];
            ep->recorded = 0;
            return done(io, st::SUCCESS, 56);
        }
        case 47: return transport_ioctl(io, *ep, in, in_len, out, out_len);
        case 50: {  // AFD_SUPER_DISCONNECT: DisconnectEx
            ::shutdown(ep->fd, SHUT_WR);
            ep->send_closed = true;
            return done(io, st::SUCCESS);
        }
        case 39: return done(io, st::SUCCESS);
        case 44: {  // AFD_ADDRESS_LIST_QUERY {USHORT family} -> {ULONG count; {USHORT length, family; address}...}
            if (in_len < 2 || out_len < 4) return st::INVALID_PARAMETER;
            const bool v6 = *gp<u16>(in) == kWinInet6;
            const u32 size = v6 ? 28 : 16;  // of a SOCKADDR, which begins with the family
            u32 count = 0, used = 4;
            bool fits = true;
            for (auto& i : interfaces())
                for (auto& a : i.addresses) {
                    if (i.type == 24 || (a.a.sin6_family == AF_INET6) != v6) continue;  // not those of the loopback
                    ++count;
                    if (!(fits = fits && used + 2 + size <= out_len)) continue;
                    *gp<u16>(out + used) = static_cast<u16>(size - 2);
                    sockaddr_storage whole{};
                    std::memcpy(&whole, &a.a, sizeof a.a);
                    address_out(whole, out + used + 2, size);
                    used += 2 + size;
                }
            *gp<u32>(out) = count;
            return done(io, fits ? st::SUCCESS : st::BUFFER_OVERFLOW, fits ? used : 4);
        }
        case 43: case 45: {  // address and routing changes: there are none to report
            auto r = io.make();
            r->attempt = [](NTSTATUS& s, u64&, NTSTATUS end) {
                s = end;
                return end != 0;
            };
            return submit(io, r, !ep->nonblocking || apc_ctx);
        }
        default: break;
    }
    PN_REFUSED("[net] afd request %u (0x%x) not supported", op, code);
    if (g_verbose >= 2)
        for (u32 i = 0; i + 8 <= in_len && i < 0x90; i += 16)
            logf("    +%02x: %016llx %016llx", i, (unsigned long long)*gp<u64>(in + i), i + 16 <= in_len ? (unsigned long long)*gp<u64>(in + i + 8) : 0);
    return st::INVALID_DEVICE_REQUEST;
}

void attach_endpoint(File& f, int fd) {
    auto ep = std::make_shared<Endpoint>();
    ep->fd = fd;
    ep->connected = true;
    f.fd = fd;
    f.owns_fd = false;
    f.sock = ep;
}

NTSTATUS submit_io(Call& c, const std::shared_ptr<File>& f, short events, IoAttempt attempt) {
    Io io{c, f, c.arg(1), c.arg(2), c.arg(3), c.arg(4)};
    auto r = io.make();
    r->events = events;
    r->attempt = std::move(attempt);
    return submit(io, r, true);
}

void retry_io() { wake_net(); }

std::string afd_encode(const File& f) {
    const Endpoint& e = *f.sock;
    char head[8] = {static_cast<char>(e.family), static_cast<char>(e.type), static_cast<char>(e.proto),
                    static_cast<char>(e.bound | e.listening << 1 | e.connected << 2 | e.nonblocking << 3 | e.check_peers << 4)};
    return std::string(head, sizeof head) + e.peers.encode() + e.context;
}

void afd_decode(File& f, const std::string& s) {
    auto ep = std::make_shared<Endpoint>();
    ep->fd = f.fd;
    f.owns_fd = false;
    if (s.size() >= 8) {
        ep->family = s[0], ep->type = s[1], ep->proto = static_cast<u8>(s[2]);
        ep->bound = s[3] & 1, ep->listening = s[3] & 2, ep->connected = s[3] & 4, ep->nonblocking = s[3] & 8;
        ep->check_peers = s[3] & 16;
        ep->context = s.substr(8 + ep->peers.decode(s.substr(8)));
    }
    f.sock = ep;
}

}  // namespace pn
