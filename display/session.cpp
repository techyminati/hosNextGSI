// SPDX-License-Identifier: GPL-3.0-or-later
#include "session.h"

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>

namespace wingsi {

void Box::add(const Box& b) {
    if (b.empty()) return;
    if (empty()) {
        *this = b;
        return;
    }
    left = std::min(left, b.left), top = std::min(top, b.top);
    right = std::max(right, b.right), bottom = std::max(bottom, b.bottom);
}

Box Box::within(int width, int height) const {
    return {std::max(left, 0), std::max(top, 0), std::min(right, width), std::min(bottom, height)};
}

bool Session::open(const std::string& name, uid_t uid) {
    close();
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (name.size() + 1 >= sizeof a.sun_path) return false;
    memcpy(a.sun_path + 1, name.data(), name.size());
    const socklen_t length = offsetof(sockaddr_un, sun_path) + 1 + name.size();
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    // The bare system call changes this thread's credentials, not the process's.
    const uid_t self = geteuid();
    const bool change = uid != uid_t(-1) && uid != self;
    if (change && syscall(SYS_setresuid, -1, uid, -1) != 0) {
        ::close(fd);
        return false;
    }
    bool ok = connect(fd, reinterpret_cast<sockaddr*>(&a), length) == 0;
    if (change && syscall(SYS_setresuid, -1, self, -1) != 0) _exit(1);  // init starts this again
    ucred peer{};
    socklen_t size = sizeof peer;
    ok = ok && getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 &&
         (uid == uid_t(-1) || peer.uid == uid);
    if (!ok) {
        ::close(fd);
        return false;
    }
    const timeval timeout{1, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    mFd = fd;
    return true;
}

void Session::close() {
    if (mFd >= 0) ::close(mFd);
    if (mMemory >= 0) ::close(mMemory);
    if (mSound >= 0) ::close(mSound);
    mFd = mMemory = mSound = -1;
    unmap();
    mIn.clear();
    mLines.clear();
    mDirty = {};
}

void Session::unmap() {
    if (mMap) munmap(mMap, mMapped);
    mMap = nullptr;
    mPixels = nullptr;
    mWidth = mHeight = mStride = 0;
}

void Session::send(const std::string& line) {
    if (mFd < 0) return;
    const std::string s = line + "\n";
    for (size_t at = 0; at < s.size();) {
        const ssize_t n = ::send(mFd, s.data() + at, s.size() - at, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            shutdown(mFd, SHUT_RDWR);  // receive() finds it closed
            return;
        }
        at += size_t(n);
    }
}

bool Session::receive() {
    // One turn reads a bounded amount, so that input gets its turn too.
    for (int turn = 0; turn < 16; turn++) {
        char data[16384];
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int) * 4)];
        iovec v{data, sizeof data};
        msghdr m{};
        m.msg_iov = &v, m.msg_iovlen = 1;
        m.msg_control = control, m.msg_controllen = sizeof control;
        const ssize_t n = recvmsg(mFd, &m, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return true;
        if (n <= 0) return false;
        for (cmsghdr* c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
            const size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            for (size_t i = 0; i < count; i++) {
                int fd;
                memcpy(&fd, CMSG_DATA(c) + i * sizeof fd, sizeof fd);
                if (mMemory >= 0) ::close(mMemory);
                mMemory = fd;
            }
        }
        mIn.append(data, size_t(n));
        size_t from = 0;
        for (size_t end; (end = mIn.find('\n', from)) != std::string::npos; from = end + 1) {
            const std::string line = mIn.substr(from, end - from);
            int x, y, w, h;
            // What is sent with a descriptor ends what one read gives: it is the last line's.
            if (line.rfind("a ", 0) == 0 && mMemory >= 0 && end + 1 == mIn.size()) {
                if (mSound >= 0) ::close(mSound);
                mSound = mMemory;
                mMemory = -1;
            }
            // A camera's is of no use here, and must not be taken for the next line's.
            if (line.rfind("c ", 0) == 0 && mMemory >= 0 && end + 1 == mIn.size()) {
                ::close(mMemory);
                mMemory = -1;
            }
            if (line.rfind("f ", 0) == 0) {
                picture(line);
            } else if (sscanf(line.c_str(), "d %d %d %d %d", &x, &y, &w, &h) == 4) {
                mDirty.add(Box{x, y, x + w, y + h}.within(mWidth, mHeight));
            } else {
                mLines.push_back(line);
            }
        }
        mIn.erase(0, from);
        if (mIn.size() > (16u << 20)) return false;  // no line is this long
    }
    return true;
}

void Session::picture(const std::string& line) {
    unmap();
    int width, height, stride, offset;
    const int fd = mMemory;
    mMemory = -1;
    if (fd < 0) return;
    struct stat s{};
    if (sscanf(line.c_str(), "f %d %d %d %d", &width, &height, &stride, &offset) == 4 &&
        width > 0 && height > 0 && width <= 16384 && height <= 16384 && stride >= width * 4 &&
        stride <= 16384 * 8 && stride % 4 == 0 && offset >= 0 && offset % 4 == 0 &&
        fstat(fd, &s) == 0 && s.st_size >= off_t(offset) + off_t(stride) * height) {
        mMapped = size_t(offset) + size_t(stride) * height;
        void* map = mmap(nullptr, mMapped, PROT_READ, MAP_SHARED, fd, 0);
        if (map != MAP_FAILED) {
            mMap = map;
            mPixels = reinterpret_cast<const uint32_t*>(static_cast<const char*>(map) + offset);
            mWidth = width, mHeight = height, mStride = stride / 4;
        }
    }
    ::close(fd);
    // All of it is drawn next, and said so by "d".
    mDirty = {};
}

bool Session::next(std::string* line) {
    if (mLines.empty()) return false;
    *line = std::move(mLines.front());
    mLines.pop_front();
    return true;
}

int Session::takeSound() {
    const int fd = mSound;
    mSound = -1;
    return fd;
}

Box Session::takeDirty() {
    const Box b = mDirty;
    mDirty = {};
    return b;
}

}  // namespace wingsi
