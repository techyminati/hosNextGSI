// A name server for the programs in here. Android keeps its name servers to itself and answers
// through its resolver, so the questions Windows' resolver sends are answered with getaddrinfo.
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstring>

#include "../log.hpp"
#include "netguard.hpp"
#include "nsi.hpp"

namespace pn {

namespace {

struct Question {
    int sock;
    sockaddr_in from;
    std::string packet;
};

void put16(std::string& s, u32 v) { s.push_back(static_cast<char>(v >> 8)), s.push_back(static_cast<char>(v)); }

void put_name(std::string& s, const std::string& name) {
    for (size_t i = 0; i < name.size();) {
        size_t j = std::min(name.find('.', i), name.size());
        if (j > i && j - i < 64) {
            s.push_back(static_cast<char>(j - i));
            s.append(name, i, j - i);
        }
        i = j + 1;
    }
    s.push_back(0);
}

// Hands the packet to Android's resolver as it is: "resnsend <network> <flags> <base64>" on its
// socket, answered by a code (or -errno) and the reply's length, both big-endian, and the reply.
bool ask_android(const std::string& packet, std::string& reply) {
    int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return false;
    timeval limit{15, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    std::strcpy(to.sun_path, "/dev/socket/dnsproxyd");
    std::string line = "resnsend 0 0 ";
    static const char kDigits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < packet.size(); i += 3) {
        u32 v = 0;
        size_t n = std::min<size_t>(3, packet.size() - i);
        for (size_t k = 0; k < 3; ++k) v = v << 8 | (k < n ? static_cast<u8>(packet[i + k]) : 0);
        for (size_t k = 0; k < 4; ++k) line += k <= n ? kDigits[v >> (18 - 6 * k) & 63] : '=';
    }
    auto read_all = [&](void* at, size_t n) {
        for (size_t got = 0; got < n;) {
            ssize_t k = ::recv(s, static_cast<char*>(at) + got, n - got, 0);
            if (k <= 0 && !(k < 0 && errno == EINTR)) return false;
            if (k > 0) got += static_cast<size_t>(k);
        }
        return true;
    };
    u32 code = 0, size = 0;
    bool ok = ::connect(s, reinterpret_cast<sockaddr*>(&to), sizeof to) == 0 &&
              ::send(s, line.c_str(), line.size() + 1, MSG_NOSIGNAL) == static_cast<ssize_t>(line.size() + 1) && read_all(&code, 4) &&
              static_cast<i32>(ntohl(code)) >= 0 && read_all(&size, 4) && (size = ntohl(size)) >= 12 && size <= 65535;
    if (ok) {
        reply.resize(size);
        ok = read_all(reply.data(), size);
        if (ok) reply.replace(0, 2, packet, 0, 2);
    }
    ::close(s);
    return ok;
}

void* answer(void* arg) {
    Question* q = static_cast<Question*>(arg);
    const std::string& p = q->packet;
    size_t at = 12;
    std::string name;
    while (at < p.size() && p[at]) {
        u8 n = static_cast<u8>(p[at]);
        if (n > 63 || at + 1 + n >= p.size()) break;
        if (!name.empty()) name += '.';
        name.append(p, at + 1, n);
        at += 1 + n;
    }
    if (at + 5 <= p.size()) {
        u32 type = static_cast<u8>(p[at + 1]) << 8 | static_cast<u8>(p[at + 2]);
        size_t end = at + 5;
        std::string whole;
        if (!offline(nullptr) && ask_android(p, whole)) {
            PN_INFO("[net] name %s type %u: %zu bytes, code %u", name.c_str(), type, whole.size(), static_cast<u8>(whole[3]) & 15);
            sendto(q->sock, whole.data(), whole.size(), 0, reinterpret_cast<sockaddr*>(&q->from), sizeof q->from);
            delete q;
            return nullptr;
        }
        std::string records;
        u32 count = 0, rcode = 0;
        auto record = [&](u32 t, const std::string& data) {
            put16(records, 0xC00C);  // the name of the question
            put16(records, t);
            put16(records, 1);
            put16(records, 0);
            put16(records, 60);  // seconds to keep it
            put16(records, static_cast<u32>(data.size()));
            records += data;
            ++count;
        };
        if (offline(nullptr)) {
            rcode = 2;
        } else if (type == 1 || type == 28) {
            addrinfo hints{}, *res = nullptr;
            hints.ai_family = type == 1 ? AF_INET : AF_INET6;
            hints.ai_socktype = SOCK_STREAM;
            int rc = getaddrinfo(name.c_str(), nullptr, &hints, &res);
            if (rc == 0) {
                for (addrinfo* a = res; a && count < 16; a = a->ai_next) {
                    if (type == 1) record(1, std::string(reinterpret_cast<char*>(&reinterpret_cast<sockaddr_in*>(a->ai_addr)->sin_addr), 4));
                    else record(28, std::string(reinterpret_cast<char*>(&reinterpret_cast<sockaddr_in6*>(a->ai_addr)->sin6_addr), 16));
                }
                freeaddrinfo(res);
            } else if (rc == EAI_NONAME || rc == EAI_NODATA) {
                // The name may still have an address of the other kind; then there is just no answer.
                hints.ai_family = AF_UNSPEC;
                if (getaddrinfo(name.c_str(), nullptr, &hints, &res) == 0) freeaddrinfo(res);
                else rcode = 3;
            } else {
                rcode = 2;
            }
        } else if (type == 12) {
            unsigned b[4];
            char host[NI_MAXHOST];
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            if (std::sscanf(name.c_str(), "%u.%u.%u.%u.in-addr", &b[3], &b[2], &b[1], &b[0]) == 4) {
                sa.sin_addr.s_addr = htonl(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
                std::string d;
                if (ntohl(sa.sin_addr.s_addr) == kNameServer) put_name(d, "android");
                else if (getnameinfo(reinterpret_cast<sockaddr*>(&sa), sizeof sa, host, sizeof host, nullptr, 0, NI_NAMEREQD) == 0) put_name(d, host);
                if (d.empty()) rcode = 3;
                else record(12, d);
            } else {
                rcode = 3;
            }
        }
        std::string r = p.substr(0, 2);
        put16(r, 0x8080 | (static_cast<u8>(p[2]) & 1) << 8 | rcode);
        put16(r, 1);
        put16(r, count);
        put16(r, 0);
        put16(r, 0);
        r.append(p, 12, end - 12);
        r += records;
        PN_INFO("[net] name %s type %u: %u answers, code %u", name.c_str(), type, count, rcode);
        sendto(q->sock, r.data(), r.size(), 0, reinterpret_cast<sockaddr*>(&q->from), sizeof q->from);
    }
    delete q;
    return nullptr;
}

void* serve(void* arg) {
    int sock = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    char buf[1500];
    for (;;) {
        sockaddr_in from{};
        socklen_t len = sizeof from;
        ssize_t n = recvfrom(sock, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &len);
        if (n < 17) continue;
        auto* q = new Question{sock, from, std::string(buf, static_cast<size_t>(n))};
        pthread_t t;  // one that takes long holds up nobody else
        if (pthread_create(&t, &attr, answer, q) != 0) delete q;
    }
    return nullptr;
}

}  // namespace

u16 name_server_port() {
    static const u16 port = [] {
        int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof a;
        if (s < 0 || ::bind(s, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) return u16{53};
        getsockname(s, reinterpret_cast<sockaddr*>(&a), &len);
        pthread_t t;
        if (pthread_create(&t, nullptr, serve, reinterpret_cast<void*>(static_cast<intptr_t>(s))) == 0) pthread_detach(t);
        return ntohs(a.sin_port);
    }();
    return port;
}

}  // namespace pn
