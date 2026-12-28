// Sockets: what \Device\Afd does for ws2_32 and mswsock, over the host's sockets.
#pragma once
#include <functional>
#include <memory>
#include <string>

#include "../file.hpp"
#include "../syscall.hpp"

namespace pn {

// `name` follows \Device\Afd\; `ea` is the open packet that says what socket to make.
NTSTATUS afd_open(const std::u16string& name, u64 ea, u32 ea_len, std::shared_ptr<File>& out);
// Every NtDeviceIoControlFile on such a file. Completes the request itself unless it fails at once.
NTSTATUS afd_ioctl(Call& c, const std::shared_ptr<File>& f, u64 event, u64 apc, u64 apc_ctx, u64 iosb, u32 code, u64 in,
                   u32 in_len, u64 out, u32 out_len);
NTSTATUS afd_read_write(Call& c, const std::shared_ptr<File>& f, bool write);
// iosb: only that request; thread: only what it asked for. False if there was none.
bool afd_cancel(const std::shared_ptr<File>& f, u64 iosb, Thread* thread);
void afd_closed(File& f);

// The same machinery for other files whose descriptor can be polled (pipes). `attempt` tries once and
// says whether the request is finished; with `end` set it has to be, with that status.
using IoAttempt = std::function<bool(NTSTATUS& s, u64& info, NTSTATUS end)>;
void attach_endpoint(File& f, int fd);  // the file's descriptor from now on
// For requests that end when something else happens: `fd` is polled for them, and the file keeps its own.
void attach_watch(File& f, int fd);
void drain_watch(File& f);
NTSTATUS submit_io(Call& c, const std::shared_ptr<File>& f, short events, IoAttempt attempt);

// For a child that inherits the socket.
std::string afd_encode(const File& f);
void afd_decode(File& f, const std::string& s);

}  // namespace pn
