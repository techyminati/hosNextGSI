// Byte-range locks on files. The host's open-file-description locks do the work, so they hold
// between processes; they are advisory, unlike Windows': reads and writes do not check them.
#include <errno.h>
#include <fcntl.h>
#include <time.h>

#include "../file.hpp"
#include "../image.hpp"
#include "../ke.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"

namespace pn {

namespace {

constexpr NTSTATUS kNotGranted = 0xC0000055, kNotLocked = 0xC000007E, kInvalidRange = 0xC00001A1;

// Share modes. What a handle was opened for, and what it denies to others, is a shared lock on one of
// these bytes, past those that programs can lock. The locks belong to the open file: they go with the
// handle to other processes and end with its last copy, however that comes about.
constexpr u64 kMarks = 0x7FFFFFFFFFFFFF00ull;
enum Mark : u32 { Uses = 0, Denies = 3, HasSection = 6, HasImage = 7 };  // Uses, Denies: + 0 read, 1 write, 2 delete

bool set_mark(int fd, u32 mark, u32 count = 1) {
    struct flock l = {};
    l.l_type = F_RDLCK;
    l.l_whence = SEEK_SET;
    l.l_start = static_cast<off_t>(kMarks + mark);
    l.l_len = count;
    return fcntl(fd, F_OFD_SETLK, &l) == 0;
}

// Whether another open file has the mark.
bool marked(int fd, u32 mark, u32 count = 1) {
    struct flock l = {};
    l.l_type = F_WRLCK;
    l.l_whence = SEEK_SET;
    l.l_start = static_cast<off_t>(kMarks + mark);
    l.l_len = count;
    return fcntl(fd, F_OFD_GETLK, &l) == 0 && l.l_type != F_UNLCK;
}

// Host offsets are signed: programs do lock ranges near 2^64, which all end up at the last bytes.
bool host_range(u64 at, u64 len, struct flock& l) {
    constexpr u64 kMax = kMarks - 1;
    if (len && at + (len - 1) < at) return false;
    l.l_whence = SEEK_SET;
    l.l_start = static_cast<off_t>(std::min(at, kMax));
    l.l_len = static_cast<off_t>(std::min(len, kMax - static_cast<u64>(l.l_start) + 1));
    return true;
}

int set_lock(int fd, struct flock l) {
    int r;
    do r = fcntl(fd, F_OFD_SETLK, &l); while (r < 0 && errno == EINTR);
    if (r < 0 && errno == EBADF && l.l_type == F_WRLCK) {  // opened for reading only
        l.l_type = F_RDLCK;
        r = fcntl(fd, F_OFD_SETLK, &l);
    }
    return r;
}

}  // namespace

NTSTATUS share_open(int fd, u32 access, u32 share) {
    constexpr u32 kAll = 0x10000000, kMaximum = 0x02000000;
    u32 uses = 0;  // FILE_SHARE_READ 1, WRITE 2, DELETE 4
    if (access & (0x80000000 | 0x20000000 | kAll | kMaximum | 0x1 | 0x20)) uses |= 1;  // READ_DATA, EXECUTE
    if (access & (0x40000000 | kAll | 0x2 | 0x4)) uses |= 2;                           // WRITE_DATA, APPEND_DATA
    if (access & (0x00010000 | kAll)) uses |= 4;                                       // DELETE
    if (!uses) return st::SUCCESS;  // one that only looks at attributes neither denies nor minds
    // Each bit represents one byte in the lock table. A single OFD lock
    // operation can check or set a contiguous run, even across Uses and Denies.
    auto ranges = [fd](u32 bits, auto op) {
        while (bits) {
            const u32 first = __builtin_ctz(bits);
            const u32 count = __builtin_ctz(~(bits >> first));
            if (op(fd, first, count)) return true;
            bits &= bits + (1u << first);
        }
        return false;
    };
    const u32 denies = ~share & 7;
    ke::Guard g;
    if (ranges((uses << Denies) | denies | ((uses & 2) ? 1u << HasImage : 0), marked))
        return st::SHARING_VIOLATION;
    ranges(uses | (denies << Denies), [](int fd, u32 first, u32 count) {
        set_mark(fd, first, count);
        return false;
    });
    return st::SUCCESS;
}

void section_open(int fd, bool image) {
    set_mark(fd, HasSection);
    if (image) set_mark(fd, HasImage);
}

void section_closed(int fd) {
    struct flock l = {};
    l.l_type = F_UNLCK;
    l.l_whence = SEEK_SET;
    l.l_start = static_cast<off_t>(kMarks);
    l.l_len = 8;
    fcntl(fd, F_OFD_SETLK, &l);
}

void release_files() {
    for (auto& [h, e] : handles().snapshot())
        if (e.obj->type == ObjType::File && static_cast<File*>(e.obj.get())->dev == Device::Disk) handles().close(h);
    for (auto& s : AddressSpace::get().sections())  // the view keeps the host's file open until the very end
        if (s->fd >= 0 && !s->host_path.empty()) section_closed(s->fd);
}

bool file_has_section(int fd) { return marked(fd, HasSection); }

bool file_can_be_replaced(const std::string& host_path) {
    int fd = ::open(host_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return true;
    bool held = marked(fd, HasSection) || marked(fd, Denies + 2);
    ::close(fd);
    return !held;
}

// NtLockFile(file, event, apc, context, IOSB*, offset*, length*, key, failImmediately, exclusive)
NTSYS(NtLockFile) {
    NTSTATUS s;
    auto f = ref_as<File>(c.arg(0), ObjType::File, s);
    if (!f) return s;
    if (f->dev != Device::Disk || f->directory || !c.arg(5) || !c.arg(6)) return st::INVALID_PARAMETER;
    u64 at = *gp<u64>(c.arg(5)), len = *gp<u64>(c.arg(6));
    bool at_once = c.flag(8), exclusive = c.flag(9);
    struct flock l = {};
    if (!host_range(at, len, l)) return kInvalidRange;
    l.l_type = exclusive ? F_WRLCK : F_RDLCK;
    for (u32 wait_ms = 1;; wait_ms = std::min(wait_ms * 2, 20u)) {
        {
            std::lock_guard lk(f->mu);
            bool clash = false;  // the host lets one handle lock over its own locks, Windows does not
            for (auto& r : f->locks)
                if (len && r.len && (exclusive || r.exclusive) && at <= r.at + (r.len - 1) && r.at <= at + (len - 1))
                    clash = true;
            if (!clash && (!len || set_lock(f->fd, l) == 0)) {
                f->locks.push_back({at, len, exclusive});
                break;
            }
            if (!clash && errno != EAGAIN && errno != EACCES) return errno_status(errno);
        }
        if (at_once) return kNotGranted;
        timespec ts{0, long(wait_ms) * 1000000};
        nanosleep(&ts, nullptr);
    }
    complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, 0);
    return st::SUCCESS;
}

// NtUnlockFile(file, IOSB*, offset*, length*, key)
NTSYS(NtUnlockFile) {
    NTSTATUS s;
    auto f = ref_as<File>(c.arg(0), ObjType::File, s);
    if (!f) return s;
    if (!c.arg(2) || !c.arg(3)) return st::INVALID_PARAMETER;
    u64 at = *gp<u64>(c.arg(2)), len = *gp<u64>(c.arg(3));
    std::lock_guard lk(f->mu);
    auto it = std::find_if(f->locks.begin(), f->locks.end(), [&](auto& r) { return r.at == at && r.len == len; });
    if (it == f->locks.end()) return kNotLocked;
    f->locks.erase(it);
    struct flock l = {};
    if (len && host_range(at, len, l)) {
        l.l_type = F_UNLCK;
        set_lock(f->fd, l);
        // Shared locks of this handle that overlap the range still hold.
        for (auto& r : f->locks) {
            if (!r.len || at > r.at + (r.len - 1) || r.at > at + (len - 1)) continue;
            host_range(r.at, r.len, l);
            l.l_type = r.exclusive ? F_WRLCK : F_RDLCK;
            set_lock(f->fd, l);
        }
    }
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

}  // namespace pn
