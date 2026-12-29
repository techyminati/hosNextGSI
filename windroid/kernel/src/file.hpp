// File objects.
#pragma once
#include <unistd.h>

#include <mutex>
#include <string>
#include <vector>

#include "object.hpp"

namespace pn {

constexpr u32 FILE_SYNCHRONOUS_IO_ALERT = 0x10;
constexpr u32 FILE_SYNCHRONOUS_IO_NONALERT = 0x20;
constexpr u32 FILE_DIRECTORY_FILE = 0x1;
constexpr u32 FILE_NON_DIRECTORY_FILE = 0x40;
constexpr u32 FILE_WRITE_THROUGH = 0x2;
constexpr u32 FILE_COMPLETE_IF_OPLOCKED = 0x100;
constexpr u32 FILE_DELETE_ON_CLOSE = 0x1000;
constexpr u32 FILE_OPEN_FOR_BACKUP_INTENT = 0x4000;
constexpr u32 FILE_OPEN_REPARSE_POINT = 0x200000;

enum class Device : u8 { Disk, Null, Pipe, Console, Random, Ksec, Afd, Nsi, Mount, CmNotify, Pcw, ConDrv, Sound, Camera, Android, Mmcss, SecMgr, CmApi, SwDevice, DevQuery, RawDisk, Wfp, Wmi, Ndis, Wifi, Ril };

struct Call;
struct PipeInstance;
struct Endpoint;
struct Thread;
struct Event;
struct File;

// An overlapped request that is not finished when its call returns. The arguments 1 to 4 of the call say who is to be
// told of the end: event, APC, its context (or the completion packet's), status block (put_iosb).
struct PendingIo {
    std::weak_ptr<File> file;
    std::weak_ptr<Thread> thread;
    std::shared_ptr<Event> event;
    std::shared_ptr<Object> port;
    u64 port_key = 0, apc = 0, context = 0, iosb = 0;
    bool done = false;
    NTSTATUS begin(Call& c, const std::shared_ptr<File>& f);
    void finish(NTSTATUS s, u64 info);  // wait_mutex() not held
};
struct Oplock;

struct File : Object {
    File() : Object(ObjType::File) {}
    ~File() override;
    int fd = -1;
    bool owns_fd = true;
    Device dev = Device::Disk;
    u8 part = 0;  // which part of its device: ConKind for the console's, DiskPart for the disk's
    std::string host_path;
    std::u16string nt_path;
    bool directory = false;
    u32 access = 0;
    u32 options = 0;
    bool delete_on_close = false;
    bool pipe_dir = false;               // \Device\NamedPipe\ itself
    std::shared_ptr<PipeInstance> pipe;  // the server end of a named pipe instance
    bool messages = false;               // a pipe that keeps messages apart
    bool read_messages = false;          // ... and shows it to who reads from this end
    bool no_wait = false;                // a pipe on which nothing waits (PIPE_NOWAIT)
    std::string rest;                    // of a message that did not fit
    bool sparse = false;                 // the program said that what it does not write needs no room on the disk

    std::shared_ptr<Endpoint> sock;      // nt/afd.cpp
    std::shared_ptr<Oplock> oplock;      // nt/oplock.cpp
    std::atomic<bool> had_oplock = false;  // or has one now
    std::shared_ptr<void> state;         // what a driver keeps for a handle (nt/pcw.cpp)
    bool waits = false;                  // no socket, but requests have waited on it (submit_io)

    // Overlapped requests (under wait_mutex()): the completion port their packets go to, and whether
    // the last one is finished, which is what a wait on the file itself waits for.
    std::shared_ptr<Object> port;
    u64 port_key = 0;
    u8 port_flags = 0;  // 1: no packet for a request that succeeds at once
    bool io_done = true;
    std::shared_ptr<Object> wait_on;     // a console input handle: the event of its console host
    bool waitable() const override { return wait_on || directory || dev == Device::Afd || dev == Device::Pipe; }
    bool signaled(Thread*) const override { return wait_on ? wait_on->signaled(nullptr) : io_done; }
    bool shared() const override { return wait_on != nullptr || Object::shared(); }

    std::mutex mu;
    // The current offset is the host descriptor's, which duplicates share, in other processes too.
    u64 pos() const { off_t p = ::lseek(fd, 0, SEEK_CUR); return p < 0 ? 0 : static_cast<u64>(p); }
    void set_pos(u64 p) { ::lseek(fd, static_cast<off_t>(p), SEEK_SET); }

    // Byte ranges locked through this handle (nt/lock.cpp).
    struct Locked { u64 at, len; bool exclusive; };
    std::vector<Locked> locks;

    // Directory enumeration state.
    bool listed = false;
    std::vector<std::string> entries;
    size_t next_entry = 0;
    std::u16string mask;

    bool synchronous() const { return options & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT); }
};

NTSTATUS errno_status(int e);
struct FileStat {
    u64 created, written, changed, accessed, allocated, size, id;
    u32 attributes;
};
bool file_stat(const std::string& path, FileStat& out);
// Directory change requests (nt/notify.cpp); true if there was one to end.
bool notify_cancel(File& f, u64 iosb, Thread* th, bool closing);
// Opportunistic locks (nt/oplock.cpp)
NTSTATUS oplock_request(Call& c, const std::shared_ptr<File>& f, u64 in, u32 in_len, u64 out, u32 out_len);
bool oplock_cancel(File& f, u64 iosb, Thread* th, bool closing);
void look_at_oplocks();
void oplock_closed(std::shared_ptr<Object> f);
// Every service that takes (file, event, APC, its context, status block, ...) calls this before anything else, for the
// status block of a 32-bit program (nt/file.cpp).
NTSTATUS own_status_block(Call& c, const File& f);
// Ends a request that finished within its call: IOSB, event, APC or completion packet.
void complete_io(Call& c, u64 event, u64 iosb, NTSTATUS s, u64 info);
std::shared_ptr<File> make_fd_file(int fd, bool owns, Device dev);
// Makes a file longer or shorter. The disk has to have room for all of a longer one unless it may be sparse.
NTSTATUS set_file_size(int fd, u64 size, bool sparse = false);

// Share modes and sections of files, across processes (nt/lock.cpp). share_open() asks whether a file may
// be opened like this next to those who have it open, and if so takes note of it on fd. If somebody has an oplock on it,
// it waits until he has let go; or it does not wait, and the answer is OPLOCK_BREAK_IN_PROGRESS, which is a success.
NTSTATUS share_open(int fd, u32 access, u32 share, bool wait);
constexpr NTSTATUS OPLOCK_BREAK_IN_PROGRESS = 0x108;
void section_open(int fd, bool image);   // fd is a section's own open file
void section_closed(int fd);
void release_files();                    // the process ends: before anyone hears of it
bool file_has_section(int fd);           // a file that has one cannot be deleted
bool oplock_mark(int fd, bool alone);    // false if others have it open: at all, or if not `alone`, to change it
void oplock_unmark(int fd);
bool oplock_unwanted(int fd);            // somebody waits for its end
bool file_can_be_replaced(const std::string& host_path);

// Named pipes (nt/pipe.cpp). `name` is what follows \Device\NamedPipe\.
// qos: of the client, a SECURITY_QUALITY_OF_SERVICE or 0.
NTSTATUS pipe_open(const std::u16string& name, u32 access, u32 options, u64 qos, std::shared_ptr<File>& out);
bool pipe_file_info(File* f, u32 cls, u64 buf, u32 len, u32& written, NTSTATUS& s);
std::string pipe_encode(const File& f);  // for a child that inherits it
void pipe_decode(File& f, const std::string& s);

}  // namespace pn
