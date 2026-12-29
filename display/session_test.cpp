// SPDX-License-Identifier: GPL-3.0-or-later
// Session against a stand-in for PocketNT's session, on Linux or Android.
#include "session.h"

#include <assert.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#undef NDEBUG

static void give(int to, const std::string& line, int fd) {
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    iovec v{const_cast<char*>(line.data()), line.size()};
    msghdr m{};
    m.msg_iov = &v, m.msg_iovlen = 1;
    if (fd >= 0) {
        m.msg_control = control, m.msg_controllen = sizeof control;
        cmsghdr* c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET, c->cmsg_type = SCM_RIGHTS, c->cmsg_len = CMSG_LEN(sizeof fd);
        memcpy(CMSG_DATA(c), &fd, sizeof fd);
    }
    assert(sendmsg(to, &m, 0) == ssize_t(line.size()));
}

int main() {
    const std::string name = "wingsi.test." + std::to_string(getpid());
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    memcpy(a.sun_path + 1, name.data(), name.size());
    const int server = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(bind(server, reinterpret_cast<sockaddr*>(&a),
                offsetof(sockaddr_un, sun_path) + 1 + name.size()) == 0);
    assert(listen(server, 1) == 0);

    wingsi::Session s;
    assert(!s.open(name + ".none", uid_t(-1)));
    assert(s.open(name, getuid()));
    const int peer = accept(server, nullptr, nullptr);

    s.send("z 4 3");
    char got[16] = {};
    assert(read(peer, got, sizeof got) == 6 && !strcmp(got, "z 4 3\n"));

    // A picture of 4 by 3 behind 64 bytes, in memory.
    const int memory = int(syscall(SYS_memfd_create, "test", 0));
    assert(ftruncate(memory, 4096) == 0);
    auto* p = static_cast<uint32_t*>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, memory, 0));
    p[16 + 4 * 2 + 1] = 0x112233;
    give(peer, "f 4 3 16 64\nd 0 0 4 1\nd 1 2 2 9\nh ", memory);
    assert(s.receive() && s.width() == 4 && s.height() == 3 && s.stride() == 4);
    assert(s.pixels()[4 * 2 + 1] == 0x112233);
    wingsi::Box b = s.takeDirty();
    assert(b.left == 0 && b.top == 0 && b.right == 4 && b.bottom == 3);
    assert(s.takeDirty().empty());

    std::string line;
    assert(!s.next(&line));  // "h " has not ended
    give(peer, "1\ny 1\n", -1);
    assert(s.receive() && s.next(&line) && line == "h 1" && s.next(&line) && line == "y 1");

    // A picture larger than its memory is refused.
    give(peer, "f 4000 3000 16000 64\nd 0 0 4000 3000\n", memory);
    assert(s.receive() && !s.pixels() && s.takeDirty().empty());

    // The memory for sound comes with its line, and is no picture.
    assert(s.takeSound() == -1);
    give(peer, "d 0 0 1 1\n", -1);
    give(peer, "a 1\n", memory);
    assert(s.receive() && s.next(&line) && line == "a 1");
    const int sound = s.takeSound();
    assert(sound >= 0 && s.takeSound() == -1);
    close(sound);

    close(peer);
    assert(!s.receive());
    printf("ok\n");
}
