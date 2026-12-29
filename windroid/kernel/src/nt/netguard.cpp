#include "netguard.hpp"

#include <linux/filter.h>
#include <linux/if_ether.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>

#include "../log.hpp"

namespace pn {

in_addr* v4_of(sockaddr_storage& a) {
    if (a.ss_family == AF_INET) return &reinterpret_cast<sockaddr_in&>(a).sin_addr;
    auto& v6 = reinterpret_cast<sockaddr_in6&>(a).sin6_addr;
    if (a.ss_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED(&v6)) return nullptr;
    return reinterpret_cast<in_addr*>(&v6.s6_addr[12]);
}

bool offline(const sockaddr_storage* to) {
    static const bool on = [] {
        const char* v = ::getenv("POCKETNT_OFFLINE");
        const bool set = v && *v && *v != '0';
        if (set) PN_INFO("[net] POCKETNT_OFFLINE: nothing is sent to other devices");
        return set;
    }();
    if (!on) return false;
    if (to) {
        sockaddr_storage a = *to;
        const in_addr* v4 = v4_of(a);
        const auto& v6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
        if (v4 ? ntohl(v4->s_addr) >> 24 == 127 || !v4->s_addr : a.ss_family != AF_INET6 || IN6_IS_ADDR_LOOPBACK(&v6) || IN6_IS_ADDR_UNSPECIFIED(&v6)) return false;
    }
    errno = ENETUNREACH;
    return true;
}

namespace {

// Linux gives this number to the loopback interface of every network namespace. What the device sends to any address
// of its own comes in there, and nothing else does.
constexpr u32 kLoopback = 1;
constexpr u32 kAccept = 0xFFFFFFFF, kDrop = 0;
constexpr u16 kMdns = 5353, kLlmnr = 5355;

bool open_to_all() {
    static const bool open = [] {
        const char* v = ::getenv("POCKETNT_NET_OPEN");
        const bool on = v && *v && *v != '0';
        if (on) PN_INFO("[net] POCKETNT_NET_OPEN: sockets take what comes from other devices");
        return on;
    }();
    return open;
}

// A program for the host's packet filter. Offsets below 0 are the kernel's special ones (SKF_*). A datagram begins
// with its UDP header: the port it comes from at 0, the data at 8. A load past the end drops it.
struct Filter {
    std::vector<sock_filter> code;
    void add(u16 op, u32 k, u8 yes = 0, u8 no = 0) { code.push_back({op, yes, no, k}); }
    void load(u16 size, int at) { add(BPF_LD | BPF_ABS | size, static_cast<u32>(at)); }
    void unless(u32 value, u8 skip) { add(BPF_JMP | BPF_JEQ | BPF_K, value, 0, skip); }  // skips so many
    void end(u32 verdict) { add(BPF_RET | BPF_K, verdict); }

    void from_this_device() {
        load(BPF_W, SKF_AD_OFF + SKF_AD_IFINDEX);
        unless(kLoopback, 1);
        end(kAccept);
    }
    void from(const Peer& p) {
        const u8 words = p.kind == Peer::V4 ? 1 : p.kind == Peer::V6 ? 4 : 0;
        // DNS over multicast: others ask at the port they answer from. The top bit of the flags marks an answer.
        const bool answer_only = p.kind == Peer::Group && (p.port == kMdns || p.port == kLlmnr);
        const u8 rest = answer_only ? 5 : 3;  // instructions after the address
        for (u8 i = 0; i < words; ++i) {
            u32 w;
            std::memcpy(&w, p.address + 4 * i, 4);
            load(BPF_W, SKF_NET_OFF + (p.kind == Peer::V4 ? 12 : 8) + 4 * i);
            unless(ntohl(w), static_cast<u8>(2 * (words - 1 - i) + rest));
        }
        load(BPF_H, 0);
        unless(p.port, static_cast<u8>(rest - 2));
        if (answer_only) {
            load(BPF_B, 8 + 2);
            add(BPF_JMP | BPF_JSET | BPF_K, 0x80, 0, 1);
        }
        end(kAccept);
    }
    bool attach(int fd) {
        const sock_fprog program{static_cast<unsigned short>(code.size()), code.data()};
        return ::setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof program) == 0;
    }
};

bool is_loopback(sockaddr_storage& a) {
    if (const in_addr* v4 = v4_of(a)) return ntohl(v4->s_addr) >> 24 == 127;
    return IN6_IS_ADDR_LOOPBACK(&reinterpret_cast<sockaddr_in6&>(a).sin6_addr);
}

Peer peer_of(sockaddr_storage& a) {
    Peer p;
    p.port = ntohs(reinterpret_cast<sockaddr_in&>(a).sin_port);  // at the same place in both
    if (const in_addr* v4 = v4_of(a)) {
        const u32 ip = ntohl(v4->s_addr);
        if (IN_MULTICAST(ip) || ip == INADDR_BROADCAST) p.kind = Peer::Group;
        else std::memcpy(p.address, v4, 4);
        return p;
    }
    auto& v6 = reinterpret_cast<sockaddr_in6&>(a).sin6_addr;
    p.kind = IN6_IS_ADDR_MULTICAST(&v6) ? Peer::Group : Peer::V6;
    if (p.kind == Peer::V6) std::memcpy(p.address, &v6, 16);
    return p;
}

}  // namespace

// Not a filter as for datagrams: the host may refuse those for TCP (seen: Linux 6.12.97, EPERM).
bool guard_listener(int fd) {
    static const char lo[] = "lo";
    if (open_to_all() || ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, lo, sizeof lo) == 0) return true;
    PN_INFO("[net] a listening socket cannot be held to the loopback interface (%s): others are turned away on accept", strerror(errno));
    return false;
}

bool from_this_device(int connection, sockaddr_storage peer) {
    sockaddr_storage own{};
    socklen_t len = sizeof own;
    if (::getsockname(connection, reinterpret_cast<sockaddr*>(&own), &len) != 0) return false;
    if (is_loopback(peer) || is_loopback(own)) return true;
    // Who connects from here to an address that this device has in the network comes from the same one.
    const Peer a = peer_of(own), b = peer_of(peer);
    return a.kind == b.kind && std::memcmp(a.address, b.address, sizeof a.address) == 0;
}

bool Peers::guard(int fd) const {
    if (open_to_all()) return true;
    Filter f;
    f.from_this_device();
    auto all_of = [&](Peer::Kind kind) {
        for (const Peer& p : peers)
            if (p.kind == kind) f.from(p);
    };
    all_of(Peer::Group);
    // A socket for IPv6 may get IPv4 as well. A jump over all of one kind can be longer than a condition's.
    f.load(BPF_H, SKF_AD_OFF + SKF_AD_PROTOCOL);
    f.unless(ETH_P_IPV6, 1);
    const size_t jump = f.code.size();
    f.add(BPF_JMP | BPF_JA, 0);
    all_of(Peer::V4);
    f.end(kDrop);
    f.code[jump].k = static_cast<u32>(f.code.size() - jump - 1);
    all_of(Peer::V6);
    f.end(kDrop);
    return f.attach(fd);
}

void Peers::sends_to(int fd, sockaddr_storage to) {
    if (is_loopback(to)) return;
    const Peer p = peer_of(to);
    auto it = std::find(peers.begin(), peers.end(), p);
    if (it != peers.end()) {
        std::rotate(it, it + 1, peers.end());
        return;
    }
    if (peers.size() == kMost) peers.erase(peers.begin());
    peers.push_back(p);
    if (!guard(fd)) PN_INFO("[net] fd %d: no filter for a new peer (%s), its answers will not arrive", fd, strerror(errno));
}

std::string Peers::encode() const {
    std::string s(1, static_cast<char>(peers.size()));
    s.append(reinterpret_cast<const char*>(peers.data()), peers.size() * sizeof(Peer));
    return s;
}

size_t Peers::decode(const std::string& s) {
    if (s.empty()) return 0;
    peers.resize(std::min<size_t>(static_cast<u8>(s[0]), (s.size() - 1) / sizeof(Peer)));
    if (!peers.empty()) std::memcpy(peers.data(), s.data() + 1, peers.size() * sizeof(Peer));
    return 1 + peers.size() * sizeof(Peer);
}

}  // namespace pn
