// Named pipes, anonymous ones included (CreatePipe makes a named pipe with a made-up name).
//
// A pipe is a pair of connected Unix sockets, so an end handed to another process is just a
// descriptor. Names are the host's abstract socket names, which every process of the session sees and
// which go away with the process that holds them. The n-th instance of a pipe has two:
//   pocketnt-pipe.<session>.<hash of the name>.<n>    taken as long as the instance exists
//   the same with "+" at the end                      listened on while a client may connect
// A pipe whose type is "message" uses SOCK_SEQPACKET, which keeps messages apart.
//
// Lock order: PipeInstance::mu is a leaf, taken inside the network thread's.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <map>
#include <mutex>
#include <vector>

#include "../file.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../thread.hpp"
#include "../win32k/session.hpp"
#include "afd.hpp"
#include "token.hpp"

namespace pn {

constexpr NTSTATUS PIPE_NOT_AVAILABLE = 0xC00000AC, PIPE_CONNECTED = 0xC00000B2,
                   PIPE_LISTENING = 0xC00000B3, PIPE_DISCONNECTED = 0xC00000B0, PIPE_CLOSING = 0xC00000B1,
                   PIPE_IS_BROKEN = 0xC000014B, INSTANCE_NOT_AVAILABLE = 0xC00000AB, WAIT_TIMED_OUT = 0xC00000B5,
                   MESSAGE_CUT = 0x80000005;

enum class PipeState : u8 { Disconnected = 1, Listening = 2, Connected = 3 };  // as FilePipeLocalInformation has them

struct PipeInstance {
    std::mutex mu;
    PipeState state = PipeState::Listening;
    std::string address;   // of the instance; empty for an anonymous pipe
    int marker = -1;       // holds that address
    int client_fd = -1;    // an anonymous pipe's other end, until it is opened
    bool messages = false;
    u32 max_instances = 0;
    u32 in_quota = 0, out_quota = 0;

    ~PipeInstance() {
        if (client_fd >= 0) ::close(client_fd);
        if (marker >= 0) ::close(marker);
    }
};

namespace {

constexpr const char16_t* kRoot = u"\\Device\\NamedPipe\\";
constexpr u32 kMaxInstances = 254;
std::atomic<u32> g_serial{0};
// Anonymous pipes are opened by the process that made them, by the name we made up.
std::mutex g_anonymous_mu;
std::map<std::u16string, std::weak_ptr<PipeInstance>> g_anonymous;

// Other names of two pipes, as the pipe driver takes them from its key (Services\Npfs\Aliases), which says this in every
// Windows: dsrole.dll asks lsass by the pipe lsarpc, and WlanSvc does not start without its answer.
std::u16string real_name(const std::u16string& name) {
    std::u16string n = upcase(name);
    for (auto* other : {u"PROTECTED_STORAGE", u"NETLOGON", u"LSARPC", u"SAMR"})
        if (n == other) return u"LSASS";
    return n == u"SVCCTL" ? u"NTSVCS" : n;
}

std::string address_base(const std::u16string& name) {
    static const u64 session = [] {
        struct stat sb;
        return fstat(win32k::kSessionFd, &sb) == 0 ? static_cast<u64>(sb.st_ino) : static_cast<u64>(getpid());
    }();
    u64 h = 0xCBF29CE484222325;
    for (char16_t ch : real_name(name)) h = (h ^ ch) * 0x100000001B3;
    char buf[80];
    std::snprintf(buf, sizeof buf, "pocketnt-pipe.%llx.%016llx.", static_cast<unsigned long long>(session),
                  static_cast<unsigned long long>(h));
    return buf;
}

socklen_t fill_address(sockaddr_un& a, const std::string& name) {
    std::memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path + 1, name.data(), name.size());
    return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + name.size());
}

// The address of a client's own end tells the server as whom it can act, which a socket has no other place for: who opened
// the pipe, and how far the server may act for them.
constexpr char kClient[] = "pocketnt-client.";

void sign(int fd, u64 token) {
    static std::atomic<u32> serial{0};
    char name[64];
    std::snprintf(name, sizeof name, "%s%d.%x.%llx", kClient, getpid(), ++serial, static_cast<unsigned long long>(token));
    sockaddr_un a;
    socklen_t n = fill_address(a, name);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&a), n) != 0) PN_INFO("[pipe] a client does not say who it is: %s", std::strerror(errno));
}

bool signed_by(int fd, u64& token) {
    sockaddr_un a{};
    socklen_t n = sizeof a - 1;  // a zero stays at the end
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&a), &n) != 0 || std::strncmp(a.sun_path + 1, kClient, sizeof kClient - 1)) return false;
    const char* last = std::strrchr(a.sun_path + 1, '.');
    token = std::strtoull(last + 1, nullptr, 16);
    return true;
}

// A socket with that address, or -1 with errno.
int bound_socket(int type, const std::string& name) {
    int s = ::socket(AF_UNIX, type | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    sockaddr_un a;
    socklen_t n = fill_address(a, name);
    if (::bind(s, reinterpret_cast<sockaddr*>(&a), n) == 0) return s;
    int e = errno;
    ::close(s);
    errno = e;
    return -1;
}
bool address_taken(const std::string& name) {
    int s = bound_socket(SOCK_DGRAM, name);
    if (s >= 0) ::close(s);
    return s < 0 && errno == EADDRINUSE;
}

void size_buffers(int fd, bool messages) {
    if (!messages) return;  // a message has to fit
    int n = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &n, sizeof n);
}

int listener(const std::string& address, bool messages) {
    // A client that waits for the name may hold it for a moment.
    for (int i = 0; i < 200; ++i) {
        int s = bound_socket((messages ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_NONBLOCK, address + "+");
        if (s >= 0) {
            ::listen(s, 0);
            return s;
        }
        if (errno != EADDRINUSE) return -1;
        ::usleep(500);
    }
    return -1;
}

std::shared_ptr<File> pipe_file(int fd, const std::u16string& name, u32 options, bool messages) {
    auto f = make_fd_file(-1, false, Device::Pipe);
    attach_endpoint(*f, fd);
    f->nt_path = kRoot + name;
    f->options = options;
    f->messages = messages;
    return f;
}

// Takes the client that waits at a listening server end, if there is one.
bool accept_client(File& f) {
    if (!f.pipe) return true;
    std::lock_guard lk(f.pipe->mu);
    if (f.pipe->state != PipeState::Listening) return f.pipe->state == PipeState::Connected;
    int s = ::accept4(f.fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (s < 0) return false;
    fcntl(s, F_SETFL, 0);
    size_buffers(s, f.messages);
    ::dup3(s, f.fd, O_CLOEXEC);  // which stops the listening
    ::close(s);
    f.pipe->state = PipeState::Connected;
    return true;
}

NTSTATUS not_connected(File& f) {
    if (accept_client(f)) return st::SUCCESS;
    std::lock_guard lk(f.pipe->mu);
    return f.pipe->state == PipeState::Listening ? PIPE_LISTENING : PIPE_DISCONNECTED;
}

// How many bytes the next message has, -1 for none yet, -2 for a broken pipe.
long next_message(int fd) {
    char ch;
    for (;;) {
        ssize_t n = ::recv(fd, &ch, 1, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
        if (n > 0) return n;
        if (n == 0) return -2;
        if (errno != EINTR) return errno == EAGAIN ? -1 : -2;
    }
}

bool read_once(File& f, u64 buf, u32 len, NTSTATUS& s, u64& info) {
    std::lock_guard lk(f.mu);
    s = st::SUCCESS;
    if (!f.rest.empty()) {
        info = std::min<size_t>(len, f.rest.size());
        std::memcpy(gp<void>(buf), f.rest.data(), info);
        f.rest.erase(0, info);
        if (!f.rest.empty() && f.read_messages) s = MESSAGE_CUT;
        return true;
    }
    if (f.messages) {
        long size = next_message(f.fd);
        if (size == -1) return false;
        if (size == -2) return s = PIPE_IS_BROKEN, true;
        if (static_cast<u64>(size) > len) {
            std::string whole(static_cast<size_t>(size), 0);
            ssize_t n = ::recv(f.fd, whole.data(), whole.size(), MSG_DONTWAIT);
            if (n < static_cast<ssize_t>(len)) return n < 0 && errno == EAGAIN ? false : (s = PIPE_IS_BROKEN, true);
            std::memcpy(gp<void>(buf), whole.data(), len);
            f.rest.assign(whole, len, static_cast<size_t>(n) - len);
            info = len;
            if (f.read_messages) s = MESSAGE_CUT;
            return true;
        }
    } else if (!len) {  // asks whether there is anything
        long size = next_message(f.fd);
        if (size == -2) s = PIPE_IS_BROKEN;
        return size != -1;
    }
    for (;;) {
        ssize_t n = ::recv(f.fd, gp<void>(buf), len, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return false;
        if (n <= 0) s = n < 0 && errno == EFAULT ? st::ACCESS_VIOLATION : PIPE_IS_BROKEN;
        else info = static_cast<u64>(n);
        return true;
    }
}

bool write_once(File& f, u64 buf, u32 len, u64& sent, NTSTATUS& s) {
    s = st::SUCCESS;
    while (sent < len) {
        ssize_t n = ::send(f.fd, gp<void>(buf + sent), len - sent, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return false;
        if (n < 0) return s = errno == EFAULT ? st::ACCESS_VIOLATION : errno == EMSGSIZE ? 0xC0000206u : PIPE_CLOSING, true;
        sent += static_cast<u64>(n);
        if (f.messages) break;
    }
    return true;
}

void wait_ready(int fd, short events) {
    pollfd p{fd, events, 0};
    Waiting w;
    ::poll(&p, 1, -1);
}

NTSTATUS finish_now(Call& c, const std::shared_ptr<File>& f, NTSTATUS s, u64 info) {
    if (s >= 0xC0000000) return s;
    return submit_io(c, f, 0, [s, info](NTSTATUS& rs, u64& ri, NTSTATUS) { return rs = s, ri = info, true; });
}

}  // namespace

NTSTATUS pipe_open(const std::u16string& name, u32 access, u32 options, u64 qos, std::shared_ptr<File>& out) {
    // The file system root, which CreatePipe creates its pipe relative to, and the directories that app containers
    // have for their pipes: those are not kept, any name can have a \ in it.
    if (name.empty() || options & 1 /*FILE_DIRECTORY_FILE*/) {
        out = make_fd_file(-1, false, Device::Pipe);
        out->pipe_dir = true;
        out->nt_path = kRoot + name;
        if (!name.empty()) out->nt_path += u'\\';
        out->options = options;
        return st::SUCCESS;
    }
    {
        std::lock_guard lk(g_anonymous_mu);
        if (auto it = g_anonymous.find(name); it != g_anonymous.end()) {
            auto inst = it->second.lock();
            g_anonymous.erase(it);
            if (!inst || inst->client_fd < 0) return PIPE_NOT_AVAILABLE;
            out = pipe_file(std::exchange(inst->client_fd, -1), name, options, inst->messages);
            out->access = access;
            return st::SUCCESS;
        }
    }
    std::string base = address_base(name);
    bool any = false;
    u32 missing = 0;
    for (u32 i = 0; i < kMaxInstances && missing < 4; ++i) {
        std::string address = base + std::to_string(i);
        for (int type : {SOCK_STREAM, SOCK_SEQPACKET}) {
            int s = ::socket(AF_UNIX, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            if (s < 0) return st::INSUFFICIENT_RESOURCES;
            sign(s, sender_now(qos ? static_cast<u8>(*gp<u32>(qos + 4) & 3) : 2));
            sockaddr_un a;
            socklen_t n = fill_address(a, address + "+");
            if (::connect(s, reinterpret_cast<sockaddr*>(&a), n) == 0) {
                fcntl(s, F_SETFL, 0);
                size_buffers(s, type == SOCK_SEQPACKET);
                out = pipe_file(s, name, options, type == SOCK_SEQPACKET);
                out->access = access;
                return st::SUCCESS;
            }
            ::close(s);
        }
        if (address_taken(address)) any = true, missing = 0;
        else ++missing;
    }
    return any ? PIPE_NOT_AVAILABLE : st::OBJECT_NAME_NOT_FOUND;  // all busy: WaitNamedPipe, then again
}

// NtCreateNamedPipeFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess,
//   CreateDisposition, CreateOptions, NamedPipeType, ReadMode, CompletionMode, MaximumInstances,
//   InboundQuota, OutboundQuota, DefaultTimeout)
NTSYS(NtCreateNamedPipeFile) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    std::u16string up = upcase(path);
    std::u16string root = upcase(std::u16string(kRoot));
    std::u16string name;
    if (up.compare(0, root.size(), root) == 0) name = path.substr(root.size());
    else if (up.compare(0, 9, u"\\??\\PIPE\\") == 0) name = path.substr(9);
    else return st::OBJECT_NAME_INVALID;

    bool messages = c.arg32(7) & 1;
    auto inst = std::make_shared<PipeInstance>();
    inst->messages = messages;
    inst->max_instances = c.arg32(10);
    inst->in_quota = c.arg32(11);
    inst->out_quota = c.arg32(12);
    int fd = -1;
    if (name.empty()) {  // only who has this handle can open the other end
        char buf[48];
        std::snprintf(buf, sizeof buf, "Anonymous.%d.%u", static_cast<int>(getpid()), ++g_serial);
        name = widen(buf);
        int sv[2];
        if (socketpair(AF_UNIX, (messages ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC, 0, sv) != 0) return st::INSUFFICIENT_RESOURCES;
        fd = sv[0];
        inst->client_fd = sv[1];
        inst->state = PipeState::Connected;
        std::lock_guard lk(g_anonymous_mu);
        std::erase_if(g_anonymous, [](auto& e) { return e.second.expired(); });
        g_anonymous[name] = inst;
    } else {
        std::string base = address_base(name);
        bool only = c.arg32(5) == 2;  // FILE_CREATE: the first instance or none
        u32 limit = only ? 1 : std::min(inst->max_instances, kMaxInstances);
        for (u32 i = 0; i < limit && inst->marker < 0; ++i) {
            inst->address = base + std::to_string(i);
            inst->marker = bound_socket(SOCK_DGRAM, inst->address);
            if (inst->marker < 0 && errno != EADDRINUSE) return st::INSUFFICIENT_RESOURCES;
        }
        if (inst->marker < 0) return only ? st::ACCESS_DENIED : INSTANCE_NOT_AVAILABLE;
        if (c.arg32(1) & 0xF2000003) {
            fd = listener(inst->address, messages);
        } else {
            // No client can come to an instance that neither reads nor writes (npfs.sys, NpCreateNewNamedPipe). RPC makes
            // the first one of an address like that, only to have the name, and never listens on it.
            fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            inst->state = PipeState::Disconnected;
        }
        if (fd < 0) return st::INSUFFICIENT_RESOURCES;
    }
    auto f = pipe_file(fd, name, c.arg32(6), messages);
    f->read_messages = c.arg32(8) & 1;
    f->no_wait = c.arg32(9) & 1;
    f->pipe = inst;
    f->access = c.arg32(1);
    u64 attrs = c.arg(2);
    *gp<u64>(c.arg(0)) = handles().insert(f, c.arg32(1), attrs ? gp<ObjectAttributes>(attrs)->Attributes : 0);
    put_iosb(c.arg(3), st::SUCCESS, 2 /* FILE_CREATED */);
    PN_TRACE("    pipe %s", narrow(name).c_str());
    return st::SUCCESS;
}

NTSTATUS pipe_read(Call& c, const std::shared_ptr<File>& f, u64 buf, u32 len) {
    if (f->pipe)
        if (NTSTATUS s = not_connected(*f)) return s;
    NTSTATUS s = st::SUCCESS;
    u64 info = 0;
    if (f->no_wait) {
        if (!read_once(*f, buf, len, s, info)) return 0xC00000D9;  // STATUS_PIPE_EMPTY
        return finish_now(c, f, s, info);
    }
    if (f->synchronous()) {
        while (!read_once(*f, buf, len, s, info)) wait_ready(f->fd, POLLIN);
        return finish_now(c, f, s, info);
    }
    return submit_io(c, f, POLLIN, [w = std::weak_ptr<File>(f), buf, len](NTSTATUS& rs, u64& ri, NTSTATUS end) {
        auto file = w.lock();
        if (end || !file) return rs = end ? end : 0xC0000120, true;
        return read_once(*file, buf, len, rs, ri);
    });
}

NTSTATUS pipe_write(Call& c, const std::shared_ptr<File>& f, u64 buf, u32 len) {
    if (f->pipe)
        if (NTSTATUS s = not_connected(*f)) return s;
    if (f->synchronous() || f->no_wait) {
        NTSTATUS s = st::SUCCESS;
        u64 sent = 0;  // as much as there is room for, when nothing waits
        while (!write_once(*f, buf, len, sent, s) && !f->no_wait) wait_ready(f->fd, POLLOUT);
        return finish_now(c, f, s, sent);
    }
    return submit_io(c, f, POLLOUT, [w = std::weak_ptr<File>(f), buf, len, sent = u64{0}](NTSTATUS& rs, u64& ri, NTSTATUS end) mutable {
        auto file = w.lock();
        bool ok = end || !file ? (rs = end ? end : 0xC0000120, true) : write_once(*file, buf, len, sent, rs);
        ri = sent;
        return ok;
    });
}

std::string pipe_encode(const File& f) {
    if (!f.sock) return "";
    char head[3] = {'p', static_cast<char>('0' + f.messages), static_cast<char>('0' + f.read_messages + 2 * f.no_wait)};
    // A server's end: which instance it is, and whether a client is there.
    std::string server = "-";
    if (f.pipe) {
        std::lock_guard lk(f.pipe->mu);
        server = std::string(1, static_cast<char>('0' + static_cast<int>(f.pipe->state))) + f.pipe->address;
    }
    return std::string(head, 3) + server + '\n' + f.rest;
}

void pipe_decode(File& f, const std::string& s) {
    if (s.size() < 3 || s[0] != 'p') return;  // a descriptor of the host's
    attach_endpoint(f, f.fd);
    f.messages = s[1] == '1';
    f.read_messages = (s[2] - '0') & 1;
    f.no_wait = (s[2] - '0') & 2;
    size_t end = s.find('\n', 3);
    if (end == std::string::npos) return;
    if (s[3] != '-') {
        f.pipe = std::make_shared<PipeInstance>();
        f.pipe->state = static_cast<PipeState>(s[3] - '0');
        f.pipe->address = s.substr(4, end - 4);
        f.pipe->messages = f.messages;
        // Whoever made it keeps the name taken for as long as they have it. After that, "+" does while it listens.
    }
    f.rest = s.substr(end + 1);
}

bool pipe_file_info(File* f, u32 cls, u64 buf, u32 len, u32& written, NTSTATUS& s) {
    switch (cls) {
        case 23: {  // FilePipeInformation {ReadMode, CompletionMode}
            written = 8;
            if (len < 8) return s = st::INFO_LENGTH_MISMATCH, true;
            gp<u32>(buf)[0] = f->read_messages;
            gp<u32>(buf)[1] = f->no_wait;
            return s = st::SUCCESS, true;
        }
        case 24: {  // FilePipeLocalInformation
            written = 40;
            if (len < 40) return s = st::INFO_LENGTH_MISMATCH, true;
            int avail = 0;
            PipeState state = PipeState::Connected;
            if (f->pipe) {
                accept_client(*f);
                std::lock_guard lk(f->pipe->mu);
                state = f->pipe->state;
            }
            if (f->fd >= 0 && state == PipeState::Connected) ioctl(f->fd, FIONREAD, &avail);
            auto* p = gp<u32>(buf);
            p[0] = f->messages;                              // NamedPipeType
            p[1] = 2;                                        // NamedPipeConfiguration: full duplex
            p[2] = f->pipe ? f->pipe->max_instances : 1;
            p[3] = 1;                                        // CurrentInstances
            p[4] = f->pipe ? f->pipe->in_quota : 4096;
            p[5] = static_cast<u32>(avail) + static_cast<u32>(f->rest.size());  // ReadDataAvailable
            p[6] = f->pipe ? f->pipe->out_quota : 4096;
            p[7] = 4096;                                     // WriteQuotaAvailable
            p[8] = static_cast<u32>(state);                  // NamedPipeState
            p[9] = f->pipe ? 1 : 0;                          // NamedPipeEnd: 0 client, 1 server
            return s = st::SUCCESS, true;
        }
    }
    return false;
}

namespace {

NTSTATUS peek(File& f, u64 out, u32 out_len, u64& info) {
    // -> {NamedPipeState, ReadDataAvailable, NumberOfMessages, MessageLength, Data[]}
    if (out_len < 16) return st::BUFFER_TOO_SMALL;
    std::lock_guard lk(f.mu);
    std::string data = f.rest;
    u32 room = out_len - 16;
    int avail = 0;
    long message = f.rest.empty() ? 0 : static_cast<long>(f.rest.size());
    if (f.fd >= 0) {
        if (ioctl(f.fd, FIONREAD, &avail) != 0) avail = 0;
        if (f.rest.empty() || (!f.messages && data.size() < room)) {
            long n = f.sock ? next_message(f.fd) : avail;
            if (n == -2 && data.empty()) return PIPE_IS_BROKEN;
            if (f.messages && n > 0) message = n;
            if (n > 0 && room > data.size() && f.sock) {
                size_t had = data.size();
                data.resize(room);
                ssize_t got = ::recv(f.fd, data.data() + had, room - had, MSG_PEEK | MSG_DONTWAIT);
                data.resize(had + (got > 0 ? static_cast<size_t>(got) : 0));
            }
        }
    }
    u32 total = static_cast<u32>(avail) + static_cast<u32>(f.rest.size());
    if (f.messages && message > static_cast<long>(total)) total = static_cast<u32>(message);
    u32 copy = std::min<u32>(room, static_cast<u32>(data.size()));
    auto* p = gp<u32>(out);
    p[0] = 3;
    p[1] = total;
    p[2] = f.messages && message ? 1 : 0;
    p[3] = f.messages ? static_cast<u32>(message) : 0;
    std::memcpy(gp<void>(out + 16), data.data(), copy);
    info = 16 + copy;
    u32 whole = f.messages ? static_cast<u32>(message) : total;
    return room && copy < whole ? st::BUFFER_OVERFLOW : st::SUCCESS;
}

// {Timeout, NameLength, TimeoutSpecified, Padding, Name[]}
NTSTATUS wait_for_instance(u64 in, u32 in_len) {
    if (in_len < 14) return st::INVALID_PARAMETER;
    std::u16string name(gp<char16_t>(in + 14), std::min<u32>(*gp<u32>(in + 8), in_len - 14) / 2);
    int64_t timeout = *gp<u8>(in + 12) ? *gp<int64_t>(in) : -500000;  // else the pipe's own: 50 ms
    auto start = std::chrono::steady_clock::now();
    std::string base = address_base(name);
    for (;;) {
        bool any = false;
        for (u32 i = 0, missing = 0; i < kMaxInstances && missing < 4; ++i) {
            std::string address = base + std::to_string(i);
            if (!address_taken(address)) {
                ++missing;
                continue;
            }
            any = true;
            // Not one with somebody at the door already; there is no asking, so the client tries.
            int s = bound_socket(SOCK_STREAM, address + "+");
            if (s < 0 && errno == EADDRINUSE) return st::SUCCESS;
            if (s >= 0) ::close(s);
        }
        if (!any) return st::OBJECT_NAME_NOT_FOUND;
        auto passed = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - start).count() / 100;
        if (timeout > -0x7FFFFFFFFFFFFFFF && passed >= -timeout) return WAIT_TIMED_OUT;
        ::usleep(5000);
    }
}

}  // namespace

constexpr u32 FSCTL_PIPE_DISCONNECT = 0x110004, FSCTL_PIPE_LISTEN = 0x110008,
              FSCTL_PIPE_PEEK = 0x11400C, FSCTL_PIPE_TRANSCEIVE = 0x11C017, FSCTL_PIPE_WAIT = 0x110018,
              FSCTL_PIPE_IMPERSONATE = 0x11001C, FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE = 0x110030;

static u64 peer_pid(const File& f) {
    ucred who{};
    socklen_t n = sizeof who;
    getsockopt(f.fd, SOL_SOCKET, SO_PEERCRED, &who, &n);
    return static_cast<u64>(who.pid) * 8;
}

NTSTATUS pipe_fsctl(Call& c, const std::shared_ptr<File>& file, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info,
                    bool& completed) {
    File& f = *file;
    switch (code) {
        case FSCTL_PIPE_PEEK:
            if (f.pipe)
                if (NTSTATUS s = not_connected(f)) return s;
            return peek(f, out, out_len, info);
        case FSCTL_PIPE_LISTEN: {  // ConnectNamedPipe: wait for a client
            if (!f.pipe) return st::INVALID_DEVICE_REQUEST;
            {
                std::lock_guard lk(f.pipe->mu);
                if (f.pipe->state == PipeState::Disconnected) {
                    int s = listener(f.pipe->address, f.messages);
                    if (s < 0) return st::INSUFFICIENT_RESOURCES;
                    ::dup3(s, f.fd, O_CLOEXEC);
                    ::close(s);
                    f.pipe->state = PipeState::Listening;
                } else if (f.pipe->state == PipeState::Connected) {
                    return next_message(f.fd) == -2 ? PIPE_CLOSING : PIPE_CONNECTED;
                }
            }
            if (accept_client(f)) return PIPE_CONNECTED;
            if (f.no_wait) return PIPE_LISTENING;  // it is asked again and again until there is one
            completed = true;
            if (f.synchronous()) {
                while (!accept_client(f)) wait_ready(f.fd, POLLIN);
                return finish_now(c, file, st::SUCCESS, 0);
            }
            return submit_io(c, file, POLLIN, [w = std::weak_ptr<File>(file)](NTSTATUS& rs, u64&, NTSTATUS end) {
                auto p = w.lock();
                if (end || !p) return rs = end ? end : 0xC0000120, true;
                return accept_client(*p);
            });
        }
        case FSCTL_PIPE_DISCONNECT: {
            if (!f.pipe || f.pipe->address.empty()) return st::INVALID_DEVICE_REQUEST;
            std::lock_guard lk(f.pipe->mu);
            if (f.pipe->state == PipeState::Disconnected) return PIPE_DISCONNECTED;
            int s = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);  // something for the descriptor to be
            if (f.pipe->state == PipeState::Connected) shutdown(f.fd, SHUT_RDWR);
            ::dup3(s, f.fd, O_CLOEXEC);
            ::close(s);
            f.pipe->state = PipeState::Disconnected;
            f.rest.clear();
            return st::SUCCESS;
        }
        case FSCTL_PIPE_TRANSCEIVE: {  // a message there, one back
            if (f.pipe)
                if (NTSTATUS s = not_connected(f)) return s;
            u64 sent = 0;
            NTSTATUS s;
            while (!write_once(f, in, in_len, sent, s)) wait_ready(f.fd, POLLOUT);
            if (!nt_success(s)) return s;
            completed = true;
            if (f.synchronous()) {
                while (!read_once(f, out, out_len, s, info)) wait_ready(f.fd, POLLIN);
                return finish_now(c, file, s, info);
            }
            return submit_io(c, file, POLLIN, [w = std::weak_ptr<File>(file), out, out_len](NTSTATUS& rs, u64& ri, NTSTATUS end) {
                auto p = w.lock();
                if (end || !p) return rs = end ? end : 0xC0000120, true;
                return read_once(*p, out, out_len, rs, ri);
            });
        }
        case FSCTL_PIPE_WAIT: return wait_for_instance(in, in_len);
        case FSCTL_PIPE_IMPERSONATE: {
            if (!f.pipe) return st::INVALID_DEVICE_REQUEST;
            u64 token;
            if (!signed_by(f.fd, token)) {  // an anonymous pipe: the program at the other end
                auto p = ke::open_process(peer_pid(f));
                token = with_level(p && p->cell ? p->cell->token : user_token_state(), 2);
            }
            auto t = make_token(token);
            t->impersonation = true;
            set_thread_token(*c.th, t);
            return st::SUCCESS;
        }
        case FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE: {  // "ClientProcessId" and the like
            std::string what(gp<char>(in), strnlen(gp<char>(in), in_len));
            if (what != "ClientProcessId" && what != "ServerProcessId") return st::OBJECT_NAME_NOT_FOUND;
            if (out_len < 4) return st::BUFFER_TOO_SMALL;
            u64 pid = peer_pid(f);
            info = std::min<u32>(out_len, 8);
            std::memcpy(gp<void>(out), &pid, info);
            return st::SUCCESS;
        }
    }
    return st::INVALID_DEVICE_REQUEST;
}

}  // namespace pn
