// SPDX-License-Identifier: GPL-3.0-or-later
#include "download.h"

#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef __APPLE__  // host tests
#include <CommonCrypto/CommonDigest.h>
using Sha = CC_SHA256_CTX;
#define SHA_INIT CC_SHA256_Init
#define SHA_ADD(c, p, n) CC_SHA256_Update(c, p, static_cast<CC_LONG>(n))
#define SHA_END CC_SHA256_Final
#else
#include <openssl/sha.h>
using Sha = SHA256_CTX;
#define SHA_INIT SHA256_Init
#define SHA_ADD(c, p, n) SHA256_Update(c, p, n)
#define SHA_END SHA256_Final
#endif

namespace {

constexpr int kTimeoutMs = 30000;

enum class Result { kDone, kRetry, kFatal };

struct Fd {
    int fd = -1;
    ~Fd() {
        if (fd >= 0) close(fd);
    }
};

bool wait_for(int fd, short events) {
    for (int waited = 0; waited < kTimeoutMs && !g_stop; waited += 500) {
        pollfd p{fd, events, 0};
        if (poll(&p, 1, 500) > 0) return true;
    }
    return false;
}

ssize_t receive(int fd, char* buf, size_t n) {
    if (!wait_for(fd, POLLIN)) return -1;
    return recv(fd, buf, n, 0);
}

int dial(const std::string& host, const std::string& port, std::string& why) {
    addrinfo hints{}, *list = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (int e = getaddrinfo(host.c_str(), port.c_str(), &hints, &list)) {
        why = gai_strerror(e);
        return -1;
    }
    int fd = -1;
    for (addrinfo* a = list; a && !g_stop; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        fcntl(fd, F_SETFL, O_NONBLOCK);
        int err = 0;
        socklen_t len = sizeof err;
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0 ||
            (errno == EINPROGRESS && wait_for(fd, POLLOUT) && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && !err))
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    if (fd < 0) why = "cannot connect";
    return fd;
}

std::string header(const std::string& head, const char* name) {
    const size_t n = std::strlen(name);
    for (size_t at = head.find("\r\n"); at != std::string::npos; at = head.find("\r\n", at + 2)) {
        if (head.size() <= at + 2 + n || strncasecmp(head.c_str() + at + 2, name, n) != 0 || head[at + 2 + n] != ':') continue;
        const size_t end = head.find("\r\n", at + 2);
        const size_t a = head.find_first_not_of(" \t", at + 3 + n);
        return a < end ? head.substr(a, end - a) : "";
    }
    return "";
}

// One request. url changes when redirected; size is filled in once the server says it.
Result fetch(std::string url, int out, uint64_t& size, std::string& why) {
    for (int hops = 0; hops <= 5; ++hops) {
        if (url.compare(0, 7, "http://") != 0) {
            why = "not an http URL: " + url;
            return Result::kFatal;
        }
        const size_t slash = url.find('/', 7);
        const std::string authority = url.substr(7, slash == std::string::npos ? slash : slash - 7);
        const std::string path = slash == std::string::npos ? "/" : url.substr(slash);
        std::string host = authority, port = "80";
        if (const size_t c = authority.rfind(':'); c != std::string::npos && authority.find(']', c) == std::string::npos)
            host = authority.substr(0, c), port = authority.substr(c + 1);
        if (host.size() > 1 && host.front() == '[') host = host.substr(1, host.size() - 2);

        struct stat st{};
        if (fstat(out, &st) != 0) {
            why = "cannot read the partial file";
            return Result::kFatal;
        }
        uint64_t have = static_cast<uint64_t>(st.st_size);
        if (size && have == size) return Result::kDone;
        if (size && have > size) {
            if (ftruncate(out, 0) != 0) return why = "cannot truncate", Result::kFatal;
            have = 0;
        }

        Fd s{dial(host, port, why)};
        if (s.fd < 0) return Result::kRetry;
        std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + authority + "\r\nUser-Agent: hosnext-setup\r\nConnection: close\r\n";
        if (have) req += "Range: bytes=" + std::to_string(have) + "-\r\n";
        req += "\r\n";
        for (size_t k = 0; k < req.size();) {
            if (!wait_for(s.fd, POLLOUT)) return why = "send timed out", Result::kRetry;
            const ssize_t w = send(s.fd, req.data() + k, req.size() - k, 0);
            if (w <= 0) return why = "send failed", Result::kRetry;
            k += static_cast<size_t>(w);
        }

        std::string head;
        size_t end;
        char buf[1 << 16];
        while ((end = head.find("\r\n\r\n")) == std::string::npos) {
            const ssize_t r = head.size() < sizeof buf ? receive(s.fd, buf, sizeof buf) : -1;
            if (r <= 0) return why = "no answer", Result::kRetry;
            head.append(buf, static_cast<size_t>(r));
        }
        std::string body = head.substr(end + 4);
        head.resize(end + 2);
        int status = 0;
        if (std::sscanf(head.c_str(), "HTTP/%*s %d", &status) != 1) return why = "bad answer", Result::kRetry;

        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            const std::string to = header(head, "Location");
            if (to.empty()) return why = "redirect without a location", Result::kFatal;
            url = to[0] == '/' ? "http://" + authority + to : to;
            continue;
        }
        if (status == 416 && have) {
            if (ftruncate(out, 0) != 0) return why = "cannot truncate", Result::kFatal;
            return why = "range refused", Result::kRetry;
        }
        if (status != 200 && status != 206) {
            why = "server said " + std::to_string(status);
            return status >= 500 || status == 408 || status == 429 ? Result::kRetry : Result::kFatal;
        }
        if (!header(head, "Transfer-Encoding").empty()) return why = "unsupported transfer encoding", Result::kFatal;

        uint64_t total = 0;
        if (status == 206) {
            unsigned long long from = 0, to = 0, all = 0;
            if (std::sscanf(header(head, "Content-Range").c_str(), "bytes %llu-%llu/%llu", &from, &to, &all) != 3 || from != have ||
                to + 1 != all)
                return why = "bad Content-Range", Result::kRetry;
            total = all;
        } else {
            total = std::strtoull(header(head, "Content-Length").c_str(), nullptr, 10);
        }
        if (!total) total = size;
        if (!total) return why = "server did not say the size", Result::kFatal;
        if (size && total != size) return why = "server has a file of another size", Result::kFatal;
        size = total;
        // The server sends everything: start over.
        if (status == 200 && have) {
            if (ftruncate(out, 0) != 0) return why = "cannot truncate", Result::kFatal;
            have = 0;
        }

        auto last = std::chrono::steady_clock::time_point{};
        while (true) {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(body.size(), total - have));
            for (size_t k = 0; k < n;) {
                const ssize_t w = pwrite(out, body.data() + k, n - k, static_cast<off_t>(have + k));
                if (w <= 0) return why = std::string("cannot write: ") + std::strerror(errno), Result::kFatal;
                k += static_cast<size_t>(w);
            }
            have += n;
            const auto now = std::chrono::steady_clock::now();
            if (have == total || now - last >= std::chrono::milliseconds(250)) {
                last = now;
                std::printf("download %llu %llu\n", static_cast<unsigned long long>(have), static_cast<unsigned long long>(total));
                std::fflush(stdout);
            }
            if (have == total) return Result::kDone;
            const ssize_t r = receive(s.fd, buf, sizeof buf);
            if (r <= 0) return why = "connection lost", Result::kRetry;
            body.assign(buf, static_cast<size_t>(r));
        }
    }
    why = "too many redirects";
    return Result::kFatal;
}

}  // namespace

bool download(const std::string& url, const std::string& part, uint64_t size, std::string& error) {
    Fd out{open(part.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644)};
    if (out.fd < 0) return error = "cannot write " + part, false;
    int delay = 1;
    while (!g_stop) {
        struct stat before{}, after{};
        fstat(out.fd, &before);
        std::string why;
        const Result r = fetch(url, out.fd, size, why);
        if (r == Result::kDone) return true;
        if (r == Result::kFatal) return error = why, false;
        if (g_stop) break;
        fstat(out.fd, &after);
        if (after.st_size > before.st_size) delay = 1;
        std::printf("retry %d %s\n", delay, why.c_str());
        std::fflush(stdout);
        for (int i = 0; i < delay && !g_stop; ++i) sleep(1);
        delay = std::min(delay * 2, 60);
    }
    return error = "stopped", false;
}

std::string sha256_file(const std::string& path) {
    Fd in{open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    if (in.fd < 0) return "";
    Sha sha;
    SHA_INIT(&sha);
    static char buf[1 << 20];
    ssize_t r = 0;
    while (!g_stop && (r = read(in.fd, buf, sizeof buf)) > 0) SHA_ADD(&sha, buf, static_cast<size_t>(r));
    if (g_stop || r < 0) return "";
    unsigned char sum[32];
    SHA_END(sum, &sha);
    std::string hex;
    for (unsigned char b : sum) {
        hex += "0123456789abcdef"[b >> 4];
        hex += "0123456789abcdef"[b & 15];
    }
    return hex;
}
