// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's Firmware.kt.
// The server gives each connection about 4 MB/s, however fast the line is; so a long read is made
// of many small parts that are fetched side by side and handed over in order. A part that breaks
// is fetched again from where it was, for some minutes, as long as the file is still the same.
#include "download.h"

#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "util.h"

namespace hosnext {

void Stream::full(uint8_t* to, size_t n) {
    for (size_t k = 0; k < n;) {
        const size_t r = read(to + k, n - k);
        if (!r) die("the package is cut off");
        k += r;
    }
}

std::string Source::bytes(uint64_t at, size_t n) {
    if (at > size || n > size - at) die("the package is cut off");
    std::string s(n, 0);
    open(at)->full(reinterpret_cast<uint8_t*>(s.data()), n);
    return s;
}

namespace {

constexpr int kLines = 8, kSpare = 4;
constexpr size_t kPart = 2 << 20, kFirst = 256 << 10;
constexpr int64_t kPatienceMs = 300'000;

int64_t now() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
}

// ---- a file ----

class FileStream : public Stream {
public:
    FileStream(int fd, uint64_t at) : mFd(fd), mAt(at) {}
    size_t read(uint8_t* to, size_t n) override {
        const ssize_t r = pread(mFd, to, n, static_cast<off_t>(mAt));
        if (r < 0) die("the zip cannot be read");
        mAt += static_cast<uint64_t>(r);
        return static_cast<size_t>(r);
    }

private:
    int mFd;
    uint64_t mAt;
};

class FileSource : public Source {
public:
    explicit FileSource(const std::string& path) {
        mFd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        struct stat st{};
        if (mFd < 0 || fstat(mFd, &st) != 0 || !S_ISREG(st.st_mode)) die("cannot read " + path);
        size = static_cast<uint64_t>(st.st_size);
    }
    ~FileSource() override { close(mFd); }
    std::unique_ptr<Stream> open(uint64_t at) override {
        return std::make_unique<FileStream>(mFd, at);
    }

private:
    int mFd;
};

// ---- https ----

struct Address {
    std::string host, path;
};

// The address as it will be used: always encrypted, or an error in words.
Address clean(const std::string& a) {
    size_t from = 0;
    if (a.rfind("https://", 0) == 0) from = 8;
    else if (a.rfind("http://", 0) == 0) from = 7;
    else die("not an address");
    const size_t slash = a.find('/', from);
    Address out{a.substr(from, slash == std::string::npos ? slash : slash - from),
                slash == std::string::npos ? "/" : a.substr(slash)};
    for (const char* h : {"dbankcdn.com", "dbankcdn.cn", "hicloud.com", "huawei.com"}) {
        const std::string tail = std::string(".") + h;
        const bool under = out.host.size() > tail.size() &&
                           !strcasecmp(out.host.c_str() + out.host.size() - tail.size(), tail.c_str());
        if ((under || !strcasecmp(out.host.c_str(), h)) &&
            out.host.find_first_of("@:?#\\ ") == std::string::npos &&
            out.path.find_first_of("\r\n ") == std::string::npos)
            return out;
    }
    die("not one of HUAWEI's servers");
}

// Android keeps each certificate authority in a file of its own, under names that BoringSSL's
// own lookup does not use; so all are loaded.
SSL_CTX* context() {
    static SSL_CTX* ctx = [] {
        SSL_CTX* c = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_verify(c, SSL_VERIFY_PEER, nullptr);
        for (const char* dir :
             {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"}) {
            DIR* d = opendir(dir);
            if (!d) continue;
            while (const dirent* e = readdir(d)) {
                FILE* f = std::fopen((std::string(dir) + "/" + e->d_name).c_str(), "re");
                if (!f) continue;
                if (X509* x = PEM_read_X509(f, nullptr, nullptr, nullptr)) {
                    X509_STORE_add_cert(SSL_CTX_get_cert_store(c), x);
                    X509_free(x);
                }
                std::fclose(f);
            }
            closedir(d);
            return c;
        }
        SSL_CTX_set_default_verify_paths(c);  // not on Android
        return c;
    }();
    return ctx;
}

std::string header(const std::string& head, const char* name) {
    const size_t n = strlen(name);
    for (size_t at = head.find("\r\n"); at != std::string::npos; at = head.find("\r\n", at + 2)) {
        if (head.size() <= at + 2 + n || strncasecmp(head.c_str() + at + 2, name, n) != 0 ||
            head[at + 2 + n] != ':')
            continue;
        const size_t end = head.find("\r\n", at + 2);
        const size_t a = head.find_first_not_of(" \t", at + 3 + n);
        return a < end ? head.substr(a, end - a) : "";
    }
    return "";
}

// One connection, used again for the next part.
class Connection {
public:
    explicit Connection(const std::atomic<bool>* over) : mOver(over) {}
    ~Connection() { drop(); }

    void drop() {
        if (mSsl) SSL_free(mSsl);
        if (mFd >= 0) close(mFd);
        mSsl = nullptr;
        mFd = -1;
        mMore.clear();
    }

    // Asks for bytes from..to; the head of the answer comes back, or "" with why.
    std::string ask(const Address& a, uint64_t from, uint64_t to, std::string& why) {
        if (mFd < 0 && !dial(a.host, why)) return "";
        const std::string request = "GET " + a.path + " HTTP/1.1\r\nHost: " + a.host +
                                    "\r\nUser-Agent: hosnext-setup\r\nAccept-Encoding: identity" +
                                    "\r\nRange: bytes=" + std::to_string(from) + "-" +
                                    std::to_string(to) + "\r\n\r\n";
        if (!whole([&] { return SSL_write(mSsl, request.data(), static_cast<int>(request.size())); }))
            return why = "send failed", "";
        std::string head;
        char buf[4096];
        size_t end;
        while ((end = head.find("\r\n\r\n")) == std::string::npos) {
            const int r = head.size() < 65536 ? whole([&] { return SSL_read(mSsl, buf, sizeof buf); }) : 0;
            if (r <= 0) return why = "no answer", "";
            head.append(buf, static_cast<size_t>(r));
        }
        mMore = head.substr(end + 4);
        head.resize(end + 2);
        return head;
    }

    // Some of the body, at most n; 0: the connection broke.
    size_t body(uint8_t* to, size_t n) {
        if (!mMore.empty()) {
            const size_t k = std::min(n, mMore.size());
            memcpy(to, mMore.data(), k);
            mMore.erase(0, k);
            return k;
        }
        const int r = whole([&] { return SSL_read(mSsl, to, static_cast<int>(n)); });
        return r > 0 ? static_cast<size_t>(r) : 0;
    }

private:
    bool wait(short events) {
        for (int waited = 0; waited < 20000 && !g_stop && !(mOver && *mOver); waited += 200) {
            pollfd p{mFd, events, 0};
            if (poll(&p, 1, 200) > 0) return true;
        }
        return false;
    }

    // Repeats a call of the non-blocking connection until it has something.
    template <class F>
    int whole(F call) {
        for (;;) {
            const int r = call();
            if (r > 0) return r;
            const int e = SSL_get_error(mSsl, r);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return 0;
            if (!wait(e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT)) return 0;
        }
    }

    bool dial(const std::string& host, std::string& why) {
        addrinfo hints{}, *list = nullptr;
        hints.ai_socktype = SOCK_STREAM;
        if (int e = getaddrinfo(host.c_str(), "443", &hints, &list)) return why = gai_strerror(e), false;
        for (addrinfo* a = list; a && !g_stop; a = a->ai_next) {
            mFd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
            if (mFd < 0) continue;
            fcntl(mFd, F_SETFL, O_NONBLOCK);
            fcntl(mFd, F_SETFD, FD_CLOEXEC);
            int err = 0;
            socklen_t len = sizeof err;
            if (connect(mFd, a->ai_addr, a->ai_addrlen) == 0 ||
                (errno == EINPROGRESS && wait(POLLOUT) &&
                 getsockopt(mFd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && !err))
                break;
            close(mFd);
            mFd = -1;
        }
        freeaddrinfo(list);
        if (mFd < 0) return why = "cannot connect", false;
        mSsl = SSL_new(context());
        SSL_set_fd(mSsl, mFd);
        SSL_set_tlsext_host_name(mSsl, host.c_str());
        SSL_set1_host(mSsl, host.c_str());
        if (!whole([&] { return SSL_connect(mSsl); })) {
            why = "no secure connection (is the clock right?)";
            drop();
            return false;
        }
        return true;
    }

    const std::atomic<bool>* mOver;
    SSL* mSsl = nullptr;
    int mFd = -1;
    std::string mMore;
};

struct Piece {
    uint64_t from;
    std::vector<uint8_t> data;
    size_t have = 0;
    std::string bad;
};

class NetStream : public Stream {
public:
    NetStream(const Address& a, const std::string& tag, uint64_t size, uint64_t at)
        : mAddress(a), mTag(tag), mSize(size), mAhead(at) {}

    ~NetStream() override {
        {
            std::lock_guard<std::mutex> l(mLock);
            mClosed = true;
        }
        mChanged.notify_all();
        for (auto& t : mThreads) t.join();
    }

    size_t read(uint8_t* to, size_t n) override {
        std::unique_lock<std::mutex> l(mLock);
        if (mOrder.empty()) {
            if (mAhead >= mSize) return 0;
            plan();
        }
        const std::shared_ptr<Piece> p = mOrder.front();
        for (int64_t since = now(); p->have <= mGiven;) {
            if (!p->bad.empty()) die(p->bad);
            if (g_stop) die("stopped");
            mChanged.wait_for(l, std::chrono::milliseconds(200));
            if (p->have <= mGiven && mTroubled > 0 && now() - since > 1000) {
                since = now();
                say("retry 1 " + mWhy);
            }
        }
        const size_t k = std::min(n, p->have - mGiven);
        memcpy(to, p->data.data() + mGiven, k);
        mGiven += k;
        if (mGiven == p->data.size()) {
            mOrder.pop_front();
            mGiven = 0;
            plan();
        }
        return k;
    }

private:
    // Under the lock: as many parts as may lie in memory. It begins with one small part alone, so
    // that a look at a table does not start a flood.
    void plan() {
        while (mAhead < mSize && mOrder.size() < (mPlanned < 2 ? 1u : kLines + kSpare)) {
            const size_t n = std::min<uint64_t>(mSize - mAhead, mPlanned < 2 ? kFirst : kPart);
            auto p = std::make_shared<Piece>();
            p->from = mAhead;
            p->data.resize(n);
            mAhead += n;
            mPlanned++;
            mOrder.push_back(p);
            mTodo.push_back(p);
            if (mThreads.size() < kLines && mThreads.size() < mOrder.size())
                mThreads.emplace_back([this] { work(); });
        }
        mChanged.notify_all();
    }

    void work() {
        Connection c(&mClosed);
        for (;;) {
            std::shared_ptr<Piece> p;
            {
                std::unique_lock<std::mutex> l(mLock);
                mChanged.wait(l, [this] { return mClosed || !mTodo.empty(); });
                if (mClosed) return;
                p = mTodo.front();
                mTodo.pop_front();
            }
            fetch(c, *p);
        }
    }

    void fetch(Connection& c, Piece& p) {
        int64_t since = 0, rest = 1000;
        std::string bad;
        while (p.have < p.data.size() && !mClosed && !g_stop) {
            std::string why;
            bool final = false;
            const uint64_t from = p.from + p.have, to = p.from + p.data.size() - 1;
            const std::string head = c.ask(mAddress, from, to, why);
            if (!head.empty()) {
                int code = 0;
                sscanf(head.c_str(), "HTTP/%*s %d", &code);
                const std::string range = header(head, "Content-Range");
                if (code != 206) {
                    why = "the server answered " + std::to_string(code);
                    final = (code >= 200 && code < 500 && code != 408 && code != 429);
                } else if (!mTag.empty() && header(head, "ETag") != mTag) {
                    why = "the file on the server has changed";
                    final = true;
                } else if (range.rfind("bytes " + std::to_string(from) + "-", 0) != 0) {
                    why = "the server sent another part";
                } else {
                    while (p.have < p.data.size() && !mClosed) {
                        const size_t k = c.body(p.data.data() + p.have,
                                                std::min(p.data.size() - p.have, size_t{1} << 16));
                        if (!k) {
                            why = "the connection ended early";
                            break;
                        }
                        std::lock_guard<std::mutex> l(mLock);
                        p.have += k;
                        if (since) since = 0, rest = 1000, mTroubled--;
                        mChanged.notify_all();
                    }
                    if (strcasecmp(header(head, "Connection").c_str(), "close") == 0) c.drop();
                    if (p.have >= p.data.size()) break;
                }
            }
            c.drop();
            if (final) {
                bad = why;
                break;
            }
            {
                std::lock_guard<std::mutex> l(mLock);
                mWhy = why.empty() ? "the connection broke" : why;
                if (!since) since = now(), mTroubled++;
            }
            if (now() - since > kPatienceMs) {
                bad = why;
                break;
            }
            for (int64_t w = rest; w > 0 && !mClosed && !g_stop; w -= 200) usleep(200'000);
            rest = std::min<int64_t>(rest * 2, 15000);
        }
        std::lock_guard<std::mutex> l(mLock);
        if (since) mTroubled--;
        p.bad = bad;
        mChanged.notify_all();
    }

    const Address mAddress;
    const std::string mTag;
    const uint64_t mSize;
    uint64_t mAhead;
    size_t mGiven = 0;
    int mPlanned = 0, mTroubled = 0;
    std::string mWhy;
    std::atomic<bool> mClosed{false};
    std::mutex mLock;
    std::condition_variable mChanged;
    std::deque<std::shared_ptr<Piece>> mOrder, mTodo;
    std::vector<std::thread> mThreads;
};

class NetSource : public Source {
public:
    explicit NetSource(const std::string& url) : mAddress(clean(url)) {
        const int64_t since = now();
        for (;;) {
            std::string why;
            Connection c(nullptr);
            const std::string head = c.ask(mAddress, 0, 0, why);
            if (!head.empty()) {
                const std::string range = header(head, "Content-Range");
                const size_t slash = range.rfind('/');
                if (slash != std::string::npos) size = strtoull(range.c_str() + slash + 1, nullptr, 10);
                if (!size) die("the server does not send parts of a file");
                mTag = header(head, "ETag");
                return;
            }
            if (g_stop || now() - since > kPatienceMs) die(why);
            say("retry 5 " + why);
            for (int i = 0; i < 25 && !g_stop; i++) usleep(200'000);
        }
    }
    std::unique_ptr<Stream> open(uint64_t at) override {
        return std::make_unique<NetStream>(mAddress, mTag, size, at);
    }

private:
    const Address mAddress;
    std::string mTag;
};

}  // namespace

std::unique_ptr<Source> fileSource(const std::string& path) {
    return std::make_unique<FileSource>(path);
}

std::unique_ptr<Source> netSource(const std::string& url) {
    return std::make_unique<NetSource>(url);
}

}  // namespace hosnext
