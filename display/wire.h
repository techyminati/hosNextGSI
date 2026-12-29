// SPDX-License-Identifier: AGPL-3.0-only
// Messages between HarmonyOS' drivers and hosnext-display (droidmony/protocol/disp.h), each with
// the files that travel along. From Droidmony's native/screen.cc.
#pragma once

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "disp.h"

namespace hosnext {

inline bool sendMessage(int s, const DMsg& m, size_t length, int fd = -1, int flags = MSG_NOSIGNAL) {
    iovec v{const_cast<DMsg*>(&m), length};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    msghdr h{};
    h.msg_iov = &v, h.msg_iovlen = 1;
    if (fd >= 0) {
        h.msg_control = control, h.msg_controllen = sizeof control;
        cmsghdr* c = CMSG_FIRSTHDR(&h);
        c->cmsg_level = SOL_SOCKET, c->cmsg_type = SCM_RIGHTS, c->cmsg_len = CMSG_LEN(sizeof fd);
        memcpy(CMSG_DATA(c), &fd, sizeof fd);
    }
    ssize_t n;
    do n = sendmsg(s, &h, flags | MSG_NOSIGNAL);
    while (n < 0 && errno == EINTR);
    return n == ssize_t(length);
}

// The next message and up to `most` files with it, which are the caller's then. How many files, or
// -1 when the connection is over.
inline int receiveMessage(int s, DMsg* m, int* fds, int most) {
    iovec v{m, sizeof *m};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int) * 32)];
    msghdr h{};
    h.msg_iov = &v, h.msg_iovlen = 1;
    h.msg_control = control, h.msg_controllen = sizeof control;
    ssize_t n;
    do n = recvmsg(s, &h, MSG_CMSG_CLOEXEC);
    while (n < 0 && errno == EINTR);
    int count = 0;
    if (n >= 0) {
        for (cmsghdr* c = CMSG_FIRSTHDR(&h); c; c = CMSG_NXTHDR(&h, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
            for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); i++) {
                int fd;
                memcpy(&fd, CMSG_DATA(c) + i * sizeof fd, sizeof fd);
                if (count < most && n >= ssize_t(D_HEAD)) fds[count++] = fd;
                else close(fd);
            }
        }
    }
    return n < ssize_t(D_HEAD) ? -1 : count;
}

}  // namespace hosnext
