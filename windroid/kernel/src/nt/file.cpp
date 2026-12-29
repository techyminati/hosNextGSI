// File and section services.
#include <filesystem>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/statvfs.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <algorithm>

#include "../debug.hpp"
#include "../boot.hpp"
#include "../console.hpp"
#include "../file.hpp"
#include "../fs.hpp"
#include "../image.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"
#include "../win32k/session.hpp"
#include "../win32k/win32k.hpp"
#include "afd.hpp"
#include "alpc.hpp"
#include "condrv.hpp"
#include "android.hpp"
#include "disk.hpp"
#include "ndis.hpp"
#include "mount.hpp"
#include "ril.hpp"
#include "wifi.hpp"
#include "nsi.hpp"
#include "pcw.hpp"
#include "mmcss.hpp"
#include "protection.hpp"
#include "security.hpp"
#include "token.hpp"
#include "sound.hpp"
#include "camera.hpp"
#include "widen.hpp"
#include "wmi.hpp"

namespace pn {

// nt/pipe.cpp. `completed`: the request's status block, event and so on are taken care of.
NTSTATUS pipe_read(Call& c, const std::shared_ptr<File>& f, u64 buf, u32 len);
NTSTATUS pipe_write(Call& c, const std::shared_ptr<File>& f, u64 buf, u32 len);
NTSTATUS pipe_fsctl(Call& c, const std::shared_ptr<File>& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info,
                    bool& completed);

File::~File() {
    if (sock || waits) afd_closed(*this);
    if (directory && state) notify_cancel(*this, 0, nullptr, true);
    if (oplock) oplock_cancel(*this, 0, nullptr, true);
    if (fd >= 0 && owns_fd) ::close(fd);
    if (delete_on_close && !host_path.empty()) {
        if ((directory ? rmdir(host_path.c_str()) : unlink(host_path.c_str())) != 0)
            PN_TRACE("    %s stays: %s", host_path.c_str(), std::strerror(errno));
    }
}

std::shared_ptr<File> make_fd_file(int fd, bool owns, Device dev) {
    auto f = std::make_shared<File>();
    f->fd = fd;
    f->owns_fd = owns;
    f->dev = dev;
    f->options = FILE_SYNCHRONOUS_IO_NONALERT;
    return f;
}

std::u16string file_nt_path(Object* o) { return static_cast<File*>(o)->nt_path; }

// \Device\HarddiskVolume3\Windows\... form, as ObjectNameInformation reports it.
std::u16string file_device_path(Object* o) {
    auto* f = static_cast<File*>(o);
    if (f->host_path.empty()) return f->dev == Device::Null ? u"\\Device\\Null" : u"";
    const Volume* v = volume_of(f->host_path);
    if (!v) return u"";
    return static_cast<DiskPart>(f->part) == DiskPart::Volume ? v->device() : v->device() + path_in_volume(f->host_path);
}

// ---- time and attributes --------------------------------------------------------------------

constexpr u32 FILE_ATTRIBUTE_READONLY = 0x1, FILE_ATTRIBUTE_HIDDEN = 0x2, FILE_ATTRIBUTE_SYSTEM = 0x4, FILE_ATTRIBUTE_DIRECTORY = 0x10,
              FILE_ATTRIBUTE_ARCHIVE = 0x20, FILE_ATTRIBUTE_NORMAL = 0x80, FILE_ATTRIBUTE_REPARSE_POINT = 0x400;

static u64 nt_time(const timespec& ts) {
    return static_cast<u64>(ts.tv_sec) * 10000000ull + ts.tv_nsec / 100 + 116444736000000000ull;
}

static std::string base_name(const std::string& p) {
    auto s = p.find_last_of('/');
    return s == std::string::npos ? p : p.substr(s + 1);
}

// Attributes that programs set are kept beside the file, in an extended attribute of the host's.
constexpr char kAttributes[] = "user.nt.attributes";
constexpr u32 kKeptAttributes = 0x1 | 0x2 | 0x4 | 0x20 | 0x100 | 0x2000;  // read-only, hidden, system, archive, temporary, not indexed

static u32 attributes_of(const struct stat& sb, const std::string& path) {
    const u32 type = S_ISDIR(sb.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : 0;
    u32 a = 0;
    if (getxattr(path.c_str(), kAttributes, &a, sizeof a) == sizeof a) a |= type;
    else {
        a = type ? type : FILE_ATTRIBUTE_ARCHIVE;
        std::string name = base_name(path);
        if (!name.empty() && name[0] == '.' && name != "." && name != "..") a |= FILE_ATTRIBUTE_HIDDEN;
        // Setup marks these, and the folders whose names and icons they give. The root is only a copy of the
        // files. Without the marks the shell shows the first and does not read the second.
        if (strcasecmp(name.c_str(), "desktop.ini") == 0) a |= FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
        if (type && ::access((path + "/desktop.ini").c_str(), F_OK) == 0) a |= FILE_ATTRIBUTE_READONLY;
    }
    if (!(sb.st_mode & S_IWUSR)) a |= FILE_ATTRIBUTE_READONLY;
    return a ? a : FILE_ATTRIBUTE_NORMAL;
}

static bool set_attributes(const std::string& path, u32 a) {
    a &= kKeptAttributes;
    return setxattr(path.c_str(), kAttributes, &a, sizeof a, 0) == 0;
}

struct BasicInfo {
    u64 CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    u32 FileAttributes, pad;
};

// mount_point: of a directory that a volume is mounted in, not of the volume's root.
static BasicInfo basic_of(const struct stat& sb, const std::string& path, bool mount_point) {
    return BasicInfo{nt_time(sb.st_mtim), nt_time(sb.st_atim), nt_time(sb.st_mtim), nt_time(sb.st_ctim),
                     attributes_of(sb, path) | (mount_point ? FILE_ATTRIBUTE_REPARSE_POINT : 0), 0};
}

bool file_stat(const std::string& path, FileStat& out) {
    struct stat sb;
    if (lstat(path.c_str(), &sb) != 0) return false;
    BasicInfo b = basic_of(sb, path, mounted_at(path));
    bool dir = S_ISDIR(sb.st_mode);
    out = {b.CreationTime, b.LastWriteTime, b.ChangeTime, b.LastAccessTime, dir ? 0 : u64(align_up(sb.st_size, 4096)),
           dir ? 0 : u64(sb.st_size), u64(sb.st_ino), b.FileAttributes};
    return true;
}

constexpr NTSTATUS DISK_FULL = 0xC000007F, USER_MAPPED_FILE = 0xC0000243;

NTSTATUS errno_status(int e) {
    switch (e) {
        case ENOENT: return st::OBJECT_NAME_NOT_FOUND;
        case ENOTDIR: return st::OBJECT_PATH_NOT_FOUND;
        case EEXIST: return st::OBJECT_NAME_COLLISION;
        case EACCES:
        case EBADF:  // only open to read, as the handle
        case EPERM: return st::ACCESS_DENIED;
        case EISDIR: return st::FILE_IS_A_DIRECTORY;
        case ENOTEMPTY: return st::DIRECTORY_NOT_EMPTY;
        case ENOSPC:
        case EDQUOT: return DISK_FULL;
        case EFAULT: return st::ACCESS_VIOLATION;
        case EPIPE: return st::PIPE_BROKEN;
    }
    return st::UNSUCCESSFUL;
}

NTSTATUS set_file_size(int fd, u64 size, bool sparse) {
    struct stat sb;
    if (fstat(fd, &sb) != 0) return errno_status(errno);
    const u64 now = static_cast<u64>(sb.st_size);
    if (static_cast<int64_t>(size) < 0) return st::INVALID_PARAMETER;
    if (size < now && file_has_section(fd)) return USER_MAPPED_FILE;
    if (size > now && !sparse) {
        // A program that makes a file longer, a database its log for instance, counts on the room then: one that writes
        // into a view of it has no way to be told later that there is none. The host would find that out only after it
        // has given away the rest of the disk, so it is asked first.
        struct statvfs v;
        if (fstatvfs(fd, &v) == 0 && (size - now) / v.f_frsize >= v.f_bavail) return DISK_FULL;
        if (fallocate(fd, 0, static_cast<off_t>(now), static_cast<off_t>(size - now)) == 0) return st::SUCCESS;
        if (errno != EOPNOTSUPP && errno != ENOSYS) return errno_status(errno);
    }
    return ftruncate(fd, static_cast<off_t>(size)) == 0 ? st::SUCCESS : errno_status(errno);
}

// ---- open/create ---------------------------------------------------------------------------

constexpr u32 FILE_SUPERSEDE = 0, FILE_OPEN = 1, FILE_CREATE = 2, FILE_OPEN_IF = 3, FILE_OVERWRITE = 4,
              FILE_OVERWRITE_IF = 5;
constexpr u32 FILE_SUPERSEDED = 0, FILE_OPENED = 1, FILE_CREATED = 2, FILE_OVERWRITTEN = 3,
              FILE_DOES_NOT_EXIST = 5;

static bool wants_write(u32 access) {
    return access & (0x2 | 0x4 | 0x40000000 | 0x10000000 | 0x02000000);  // WRITE/APPEND/GENERIC_WRITE/ALL/MAX
}

// FILE_APPEND_DATA without FILE_WRITE_DATA: whatever is written goes to the end, wherever the program wants it.
static bool only_appends(u32 access) { return (access & 6) == 4 && !(access & 0x52000000); }

std::shared_ptr<File> wfp_open(const std::u16string& device);

static NTSTATUS open_file(Call& c, u64 handle_out, u32 access, u64 attrs, u64 iosb, u32 disposition,
                          u32 options, u32 share, u64 ea = 0, u32 ea_len = 0, u32 attributes = 0) {
    std::u16string path;
    NTSTATUS s = object_path(attrs, path);
    if (!nt_success(s)) return s;
    if (is_console_path(upcase(path))) {
        std::shared_ptr<File> f;
        s = console_enabled() || !g_config.console_windows || console_broker() ? console_open(path, access, options, ea, ea_len, f)
                                                                               : condrv_open(path, attrs, access, options, ea, ea_len, f);
        if (!nt_success(s)) return s;
        *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
        put_iosb(iosb, st::SUCCESS, FILE_OPENED);
        return st::SUCCESS;
    }
    ResolvedPath rp;
    s = resolve_nt_path(path, rp);
    if (!nt_success(s)) {
        PN_TRACE("    open %s: 0x%x", narrow(path).c_str(), s);
        return s;
    }
    if (!rp.device.empty()) {
        std::u16string d = upcase(rp.device);
        std::shared_ptr<File> f;
        u64 opened = FILE_OPENED;
        if (d == u"NULL" || d == u"NUL") f = make_fd_file(::open("/dev/null", O_RDWR | O_CLOEXEC), true, Device::Null);
        // The Plug and Play manager: nt/pnp.cpp.
        else if (d == u"DEVICEAPI\\CMAPI") f = make_fd_file(-1, false, Device::CmApi);
        else if (d == u"DEVICEAPI\\SWDEVICE") f = make_fd_file(-1, false, Device::SwDevice);
        else if (d == u"DEVICEAPI\\DEV\\QUERY") f = make_fd_file(-1, false, Device::DevQuery);
        // Where it asks to hear of devices that come and go.
        else if (d == u"DEVICEAPI\\CMNOTIFY") f = make_fd_file(-1, false, Device::CmNotify);
        else if (d == u"PCWDRV") attach_endpoint(*(f = make_fd_file(-1, false, Device::Pcw)), -1);
        // The kernel crypto driver: bcryptprimitives seeds its generator from it.
        else if (d == u"CNG") f = make_fd_file(-1, false, Device::Random);
        // What bcrypt asks which provider implements an algorithm: nt/ksec.cpp.
        else if (d == u"KSECDD") f = make_fd_file(-1, false, Device::Ksec);
        else if (d == u"SECMGR" && windows_mobile()) f = make_fd_file(-1, false, Device::SecMgr);  // nt/secmgr.cpp
        else if (windows_mobile() && (f = wfp_open(d))) {}  // nt/wfp.cpp
        else if (console_enabled() && (d == u"CONIN$" || d == u"CONOUT$" || d == u"CONERR$" || d == u"CON"))
            f = console_file(d == u"CONIN$" || (d == u"CON" && !wants_write(access)) ? ConKind::CurrentIn
                                                                                       : ConKind::CurrentOut);
        else if (condrv_attached() && (d == u"CONIN$" || d == u"CONOUT$" || d == u"CONERR$" || d == u"CON")) {
            s = condrv_open(d == u"CONIN$" ? u"\\CurrentIn" : d == u"CON" ? u"\\Console" : u"\\CurrentOut", 0, access, options, 0, 0, f);
            if (!nt_success(s)) return s;
        }
        else if (d == u"CONOUT$" || d == u"CONERR$") f = make_fd_file(d == u"CONOUT$" ? 1 : 2, false, Device::Pipe);
        else if (d == u"CONIN$") f = make_fd_file(0, false, Device::Pipe);
        else if (d == u"NAMEDPIPE" || d.compare(0, 10, u"NAMEDPIPE\\") == 0) {
            s = pipe_open(rp.device.size() > 10 ? rp.device.substr(10) : u"", access, options, gp<ObjectAttributes>(attrs)->SecurityQualityOfService, f);
            if (!nt_success(s)) {
                PN_TRACE("    pipe open %s: 0x%x", narrow(path).c_str(), s);
                return s;
            }
        }
        else if (d == u"MOUNTPOINTMANAGER") f = make_fd_file(-1, false, Device::Mount);
        else if (d == u"PNTSPEAKER") f = make_fd_file(-1, false, Device::Sound);  // nt/sound.cpp
        else if (d == u"PNTCAMERA") f = make_fd_file(-1, false, Device::Camera);  // nt/camera.cpp
        else if (d == u"PNTANDROID") f = make_fd_file(-1, false, Device::Android);
        else if (d == u"MMCSS\\MMTHREAD" || d == u"MMCSS\\TASKINDEX")
            opened = mmcss_open(*(f = make_fd_file(-1, false, Device::Mmcss)), d == u"MMCSS\\MMTHREAD", ea, ea_len);
        else if (d == u"HARDDISK0\\DR0") f = make_fd_file(-1, false, Device::RawDisk);  // nt/disk.cpp
        else if (d == u"NSI") attach_endpoint(*(f = make_fd_file(-1, false, Device::Nsi)), -1);
        else if (d == u"WMIDATADEVICE" && windows_mobile()) attach_endpoint(*(f = make_fd_file(-1, false, Device::Wmi)), -1);  // nt/wmi.cpp
        else if (d == u"AFD" || d.compare(0, 4, u"AFD\\") == 0) {
            s = afd_open(rp.device.size() > 4 ? rp.device.substr(4) : u"", ea, ea_len, f);
            if (!nt_success(s)) return s;
        }
        else if (windows_mobile() && (f = ndis_open(d))) {}  // nt/ndis.cpp
        else if (windows_mobile() && (f = wifi_open(d))) {}  // nt/wifi.cpp
        else if (windows_mobile() && (f = ril_open(d))) {}   // nt/ril.cpp
        if (!f) {
            PN_INFO("[file] device %s is not available", narrow(rp.device).c_str());
            return st::OBJECT_NAME_NOT_FOUND;
        }
        f->nt_path = path;
        f->options = options;
        *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
        put_iosb(iosb, st::SUCCESS, opened);
        return st::SUCCESS;
    }
    if (!rp.parent_exists) {
        PN_TRACE("    open %s: no such directory", narrow(path).c_str());
        return st::OBJECT_PATH_NOT_FOUND;
    }

    struct stat sb;
    bool exists = rp.exists && stat(rp.host.c_str(), &sb) == 0;
    u32 info = FILE_OPENED;
    if (exists) {
        if (disposition == FILE_CREATE) return st::OBJECT_NAME_COLLISION;
        if (S_ISDIR(sb.st_mode) && (options & FILE_NON_DIRECTORY_FILE) && !rp.volume) {
            PN_TRACE("    open %s: a directory", narrow(path).c_str());
            return st::FILE_IS_A_DIRECTORY;
        }
        if (!S_ISDIR(sb.st_mode) && (options & FILE_DIRECTORY_FILE)) return st::NOT_A_DIRECTORY;
        bool replaces = disposition == FILE_SUPERSEDE || disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF;
        u32 needs = options & FILE_DELETE_ON_CLOSE ? 0x10000 /*DELETE*/ : 0;
        if (replaces && !S_ISDIR(sb.st_mode)) needs |= disposition == FILE_SUPERSEDE ? 0x10000 : 0x112;  // WRITE_DATA, _EA, _ATTRIBUTES
        if (s = may_open_file(rp.host, S_ISDIR(sb.st_mode), access, needs, options & FILE_OPEN_FOR_BACKUP_INTENT); !nt_success(s)) return s;
        // WRITE_DATA, APPEND_DATA, GENERIC_WRITE, GENERIC_ALL
        if (!S_ISDIR(sb.st_mode) && ((access & 0x50000006) || replaces) && (attributes_of(sb, rp.host) & FILE_ATTRIBUTE_READONLY))
            return st::ACCESS_DENIED;
    } else {
        if (disposition == FILE_OPEN || disposition == FILE_OVERWRITE) {
            PN_TRACE("    open %s: not found", narrow(path).c_str());
            return st::OBJECT_NAME_NOT_FOUND;
        }
        if (s = may_make_file(rp.host, options & FILE_DIRECTORY_FILE, gp<ObjectAttributes>(attrs)->SecurityDescriptor); !nt_success(s)) return s;
        if (options & FILE_DIRECTORY_FILE) {
            if (mkdir(rp.host.c_str(), 0755) != 0) return errno_status(errno);
        } else {
            int fd = ::open(rp.host.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644);
            if (fd < 0) return errno_status(errno);
            ::close(fd);
        }
        info = FILE_CREATED;
        if (attributes & kKeptAttributes & ~FILE_ATTRIBUTE_ARCHIVE)
            set_attributes(rp.host, attributes | (options & FILE_DIRECTORY_FILE ? 0 : FILE_ATTRIBUTE_ARCHIVE));
        if (!secure_file(rp.host, options & FILE_DIRECTORY_FILE, gp<ObjectAttributes>(attrs)->SecurityDescriptor)) {
            options & FILE_DIRECTORY_FILE ? rmdir(rp.host.c_str()) : unlink(rp.host.c_str());
            return DISK_FULL;
        }
        stat(rp.host.c_str(), &sb);
    }

    int fd;
    bool dir = S_ISDIR(sb.st_mode);
    if (dir) {
        fd = ::open(rp.host.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    } else {
        // ESE counts on it that its log is on the disk when such a write returns.
        const int through = options & FILE_WRITE_THROUGH ? O_DSYNC : 0;
        // Several programs may append to one file, each with its own handle: the host's kernel finds the end as it writes.
        const int append = only_appends(access) ? O_APPEND : 0;
        fd = wants_write(access) ? ::open(rp.host.c_str(), O_RDWR | O_CLOEXEC | through | append) : -1;
        if (fd < 0) fd = ::open(rp.host.c_str(), O_RDONLY | O_CLOEXEC);
    }
    if (fd < 0) return errno_status(errno);
    bool replaces = exists && !dir &&
                    (disposition == FILE_SUPERSEDE || disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF);
    const NTSTATUS opened = share_open(fd, access | (replaces ? 0x2u : 0u), share, !(options & FILE_COMPLETE_IF_OPLOCKED));
    s = opened;
    if (!nt_success(s)) {
        PN_TRACE("    open %s: in use (access %x, share %x)", narrow(path).c_str(), access, share);
        ::close(fd);
        return s;
    }
    if (replaces) {
        if (s = set_file_size(fd, 0); !nt_success(s)) {
            ::close(fd);
            return s;
        }
        if (attributes & kKeptAttributes) set_attributes(rp.host, attributes | FILE_ATTRIBUTE_ARCHIVE);
        info = disposition == FILE_SUPERSEDE ? FILE_SUPERSEDED : FILE_OVERWRITTEN;
    }
    auto f = make_fd_file(fd, true, Device::Disk);
    f->host_path = rp.host;
    f->nt_path = path;
    f->directory = dir;
    f->access = access;
    f->options = options;
    if (rp.volume) f->part = static_cast<u8>(DiskPart::Volume);
    else if (rp.mount_point && (options & FILE_OPEN_REPARSE_POINT)) f->part = static_cast<u8>(DiskPart::MountPoint);
    f->delete_on_close = options & FILE_DELETE_ON_CLOSE;
    *gp<u64>(handle_out) = handles().insert(f, access, attrs ? gp<ObjectAttributes>(attrs)->Attributes : 0);
    put_iosb(iosb, opened, info);
    (void)c;
    return opened;
}

NTSYS(NtCreateFile) {
    return open_file(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), c.arg32(7), c.arg32(8), c.arg32(6), c.arg(9),
                     c.arg32(10), c.arg32(5));
}

NTSYS(NtOpenFile) { return open_file(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), FILE_OPEN, c.arg32(5), c.arg32(4)); }

static std::shared_ptr<File> file_of(u64 h, NTSTATUS& s) { return ref_as<File>(h, ObjType::File, s); }

// ---- read/write -----------------------------------------------------------------------------

// wow64.dll gives the service a status block on its own stack, with the address of the 32-bit program's block in the
// low half of Status, and copies the outcome only if that has changed when the service returns. By the time a request
// ends that has been pending, that stack belongs to others. So for a file that is not opened for synchronous I/O the
// program's block is used from the start, also if the request ends at once: whoever learns of the end looks there.
// As ntoskrnl does it (NtReadFile+b4, IopXxxControlFile). Argument 4 is changed for all that follows.
NTSTATUS own_status_block(Call& c, const File& f) {
    const u64 iosb = c.arg(4);
    if (!wow::active() || !iosb || iosb & kNarrowBlock || f.synchronous()) return st::SUCCESS;
    const u64 own = *gp<u32>(iosb);
    if (!AddressSpace::get().writable(own, 8)) return st::ACCESS_VIOLATION;
    c.x(4) = own | kNarrowBlock;
    return st::SUCCESS;
}

NTSTATUS PendingIo::begin(Call& c, const std::shared_ptr<File>& f) {
    NTSTATUS s;
    if (c.arg(1) && !(event = ref_as<Event>(c.arg(1), ObjType::Event, s))) return s;
    file = f;
    if (c.th) thread = std::static_pointer_cast<Thread>(c.th->shared_from_this());
    apc = c.arg(2);
    context = c.arg(3);
    iosb = c.arg(4);
    std::lock_guard lk(wait_mutex());
    port = f->port;
    port_key = f->port_key;
    if (event) event->set(false);
    f->io_done = false;
    return st::SUCCESS;
}

void PendingIo::finish(NTSTATUS s, u64 info) {
    auto f = file.lock();
    std::lock_guard lk(wait_mutex());
    if (iosb) put_iosb(iosb, s, info);
    if (event) event->set(true);
    if (f) f->io_done = true;
    if (apc) {
        if (auto th = thread.lock()) th->apcs.push_back(Apc{apc, context, block_address(iosb), 0});
    } else if (port && context) {
        iocp_post(port.get(), port_key, context, s, info);
    }
    done = true;
    wake_waiters();
}

// Everything but sockets and what waits for something is finished when the call returns, but an overlapped caller still expects
// what follows: the event, the APC, or a packet at the port the file is associated with.
void complete_io(Call& c, u64 event, u64 iosb, NTSTATUS s, u64 info) {
    put_iosb(iosb, s, info);
    std::shared_ptr<Event> ev;
    NTSTATUS es;
    if (event) ev = ref_as<Event>(event, ObjType::Event, es);
    auto f = ref_as<File>(c.arg(0), ObjType::File, es);
    u64 apc = c.arg(2), ctx = c.arg(3);
    std::lock_guard lk(wait_mutex());
    if (ev) ev->set(true);
    if (apc && c.th) c.th->apcs.push_back(Apc{apc, ctx, block_address(iosb), 0});
    else if (f && f->port && ctx && !(f->port_flags & 1)) iocp_post(f->port.get(), f->port_key, ctx, s, info);
}

NTSYS(NtReadFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f || !nt_success(s = own_status_block(c, *f))) return s;
    u64 buf = c.arg(5);
    u32 len = c.arg32(6);
    u64 off_ptr = c.arg(7);
    ssize_t n;
    if (f->dev == Device::RawDisk || static_cast<DiskPart>(f->part) == DiskPart::Volume) return st::INVALID_DEVICE_REQUEST;  // no sectors
    if (f->dev == Device::Afd) return afd_read_write(c, f, false);
    if (f->dev == Device::Wifi) return wifi_read(c, f, buf, len);
    if (f->dev == Device::Ril) return ril_read(c, f, buf, len);
    if (f->dev == Device::Pipe && f->sock) return pipe_read(c, f, buf, len);
    if (f->dev == Device::ConDrv) {
        u64 done = 0;
        s = condrv_transfer(*f, buf, len, false, done);
        if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, done);
        return s;
    }
    if (f->dev == Device::Console) {
        u64 done = 0;
        s = console_read(c, *f, buf, len, done);
        if (s == st::SUCCESS || s == st::END_OF_FILE) complete_io(c, c.arg(1), c.arg(4), s, done);
        return s;
    }
    if (f->dev == Device::Pipe || f->dev == Device::Null) {
        n = ::read(f->fd, gp<void>(buf), len);
    } else {
        std::lock_guard lk(f->mu);
        int64_t off = off_ptr ? *gp<int64_t>(off_ptr) : -2;
        // -2 (FILE_USE_FILE_POINTER_POSITION) or no offset: the current position. Other processes may have the same file
        // object, so the host's kernel has to move it, in one step with the reading.
        if (off == -2) {
            n = ::read(f->fd, gp<void>(buf), len);
        } else {
            n = pread(f->fd, gp<void>(buf), len, off);
            if (n > 0) f->set_pos(static_cast<u64>(off + n));
        }
    }
    if (n < 0) return errno_status(errno);
    if (n == 0 && len) {
        complete_io(c, c.arg(1), c.arg(4), st::END_OF_FILE, 0);
        return st::END_OF_FILE;
    }
    complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, n);
    return st::SUCCESS;
}

NTSYS(NtWriteFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f || !nt_success(s = own_status_block(c, *f))) return s;
    u64 buf = c.arg(5);
    u32 len = c.arg32(6);
    u64 off_ptr = c.arg(7);
    ssize_t n;
    if (f->dev == Device::RawDisk || static_cast<DiskPart>(f->part) == DiskPart::Volume) return st::INVALID_DEVICE_REQUEST;  // no sectors
    if (f->dev == Device::Afd) return afd_read_write(c, f, true);
    if (f->dev == Device::Ril) return ril_write(c, f, buf, len);
    if (f->dev == Device::Pipe && f->sock) return pipe_write(c, f, buf, len);
    if (f->dev == Device::ConDrv) {
        u64 done = 0;
        s = condrv_transfer(*f, buf, len, true, done);
        if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, done);
        return s;
    }
    if (f->dev == Device::Console) {
        u64 done = 0;
        s = console_write(c, *f, buf, len, done);
        if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, done);
        return s;
    }
    if (f->dev == Device::Pipe || f->dev == Device::Null) {
        n = ::write(f->fd, gp<void>(buf), len);
    } else {
        std::lock_guard lk(f->mu);
        int64_t off = off_ptr ? *gp<int64_t>(off_ptr) : -2;
        u64 at = 0;
        bool here = false;  // where the file object is, as for NtReadFile
        // FILE_WRITE_TO_END_OF_FILE, or a file opened to append, for which pwrite itself goes to the end.
        if (off == -1 || only_appends(f->access)) {
            struct stat sb;
            fstat(f->fd, &sb);
            at = sb.st_size;
        } else if (off == -2) {
            here = true;
        } else {
            at = static_cast<u64>(off);
        }
        n = 0;
        while (n < static_cast<ssize_t>(len)) {  // what fits on a disk that gets full is not all of it, and no success
            const size_t left = len - static_cast<size_t>(n);
            const ssize_t r = here ? ::write(f->fd, gp<u8>(buf) + n, left) : pwrite(f->fd, gp<u8>(buf) + n, left, static_cast<off_t>(at) + n);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) return errno_status(r ? errno : ENOSPC);
            n += r;
        }
        if (!here) f->set_pos(at + static_cast<u64>(n));
    }
    if (n < 0) return errno_status(errno);
    complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, n);
    return st::SUCCESS;
}

// NtReadFileScatter/NtWriteFileGather(file, event, apc, context, iosb, pages[], length, offset, key): unbuffered
// files, whose data is in pages here and there
static NTSTATUS scattered(Call& c, bool write) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f || !nt_success(s = own_status_block(c, *f))) return s;
    if (f->dev != Device::Disk || !c.arg(7)) return st::INVALID_PARAMETER;
    std::vector<iovec> parts;
    u32 left = c.arg32(6);
    for (u64 p = c.arg(5); left; p += 8) {
        u32 n = std::min<u32>(left, 4096);
        parts.push_back({gp<void>(*gp<u64>(p)), n});
        left -= n;
    }
    int64_t at = *gp<int64_t>(c.arg(7));
    u64 done = 0;
    for (size_t i = 0; i < parts.size(); i += 512) {
        int count = static_cast<int>(std::min<size_t>(512, parts.size() - i));
        ssize_t n = write ? pwritev(f->fd, &parts[i], count, at) : preadv(f->fd, &parts[i], count, at);
        if (n < 0) return errno_status(errno);
        done += static_cast<u64>(n);
        at += n;
        if (n < count * 4096) break;
    }
    if (!write && !done && c.arg32(6)) return st::END_OF_FILE;
    complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, done);
    return st::SUCCESS;
}
NTSYS(NtReadFileScatter) { return scattered(c, false); }
NTSYS(NtWriteFileGather) { return scattered(c, true); }

NTSYS(NtFlushBuffersFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (f->dev == Device::Disk && fsync(f->fd) != 0) return errno_status(errno);
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

// NtFlushBuffersFileEx(FileHandle, Flags, Parameters, ParametersSize, IoStatusBlock)
NTSYS(NtFlushBuffersFileEx) {
    constexpr u32 kDataOnly = 1, kNoSync = 2, kDataSyncOnly = 4;
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    const u32 flags = c.arg32(1);
    if (flags & ~(kDataOnly | kNoSync | kDataSyncOnly)) return st::INVALID_PARAMETER;
    // Without kNoSync the disk's own cache is written, too; Linux knows no less than that.
    if (f->dev == Device::Disk && (flags & (kDataOnly | kDataSyncOnly) ? fdatasync(f->fd) : fsync(f->fd)) != 0) return errno_status(errno);
    put_iosb(c.arg(4), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtCancelIoFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (f->sock || f->waits) afd_cancel(f, 0, c.th);
    notify_cancel(*f, 0, c.th, false);
    oplock_cancel(*f, 0, c.th, false);
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtCancelIoFileEx) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    bool any = ((f->sock || f->waits) && afd_cancel(f, c.arg(1), nullptr)) || notify_cancel(*f, c.arg(1), nullptr, false) ||
               oplock_cancel(*f, c.arg(1), nullptr, false);
    s = any ? st::SUCCESS : 0xC0000225;  // STATUS_NOT_FOUND: nothing pending
    put_iosb(c.arg(2), s, 0);
    return s;
}

// ---- information --------------------------------------------------------------------------

static NTSTATUS fill_file_info(File* f, u32 cls, u64 buf, u32 len, u32& written) {
    struct stat sb {};
    bool have = f->fd >= 0 && fstat(f->fd, &sb) == 0;
    auto need = [&](u32 n) { written = n; return len >= n; };
    std::u16string name = f->host_path.empty() ? u"" : path_in_volume(f->host_path);
    if (name.empty()) name = u"\\";
    const bool mount_point = f->dev == Device::Disk && static_cast<DiskPart>(f->part) == DiskPart::MountPoint;
    if (f->dev == Device::Pipe) {
        NTSTATUS s;
        if (pipe_file_info(f, cls, buf, len, written, s)) return s;
    }
    switch (cls) {
        case 4: {  // FileBasicInformation
            if (!need(sizeof(BasicInfo))) return st::INFO_LENGTH_MISMATCH;
            BasicInfo bi = have ? basic_of(sb, f->host_path, mount_point) : BasicInfo{};
            if (f->dev != Device::Disk) bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
            std::memcpy(gp<void>(buf), &bi, sizeof(bi));
            return st::SUCCESS;
        }
        case 5: {  // FileStandardInformation
            if (!need(0x18)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x18);
            if (have && f->dev == Device::Disk) {
                *gp<u64>(buf) = f->sparse ? static_cast<u64>(sb.st_blocks) * 512 : align_up(sb.st_size, 4096);
                *gp<u64>(buf + 8) = sb.st_size;
                *gp<u32>(buf + 16) = static_cast<u32>(sb.st_nlink);
                gp<u8>(buf)[21] = S_ISDIR(sb.st_mode);
            } else {
                *gp<u32>(buf + 16) = 1;
            }
            gp<u8>(buf)[20] = f->delete_on_close;
            return st::SUCCESS;
        }
        case 6: {  // FileInternalInformation
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            *gp<u64>(buf) = have ? sb.st_ino : 0;
            return st::SUCCESS;
        }
        case 7: if (!need(4)) return st::INFO_LENGTH_MISMATCH; *gp<u32>(buf) = 0; return st::SUCCESS;  // FileEaInformation
        case 8: if (!need(4)) return st::INFO_LENGTH_MISMATCH; *gp<u32>(buf) = f->access; return st::SUCCESS;
        case 58: {  // FileVolumeNameInformation: the same for the volume's device
            const Volume* v = volume_of(f->host_path);
            if (f->host_path.empty() || !v) return st::INVALID_DEVICE_REQUEST;
            name = v->device();
        }
            [[fallthrough]];
        case 9:
        case 48: {  // FileNameInformation, FileNormalizedNameInformation
            u32 n = static_cast<u32>(name.size() * 2);
            written = 4 + n;
            if (len < 4) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = n;
            u32 copy = std::min(n, len - 4);
            std::memcpy(gp<void>(buf + 4), name.data(), copy);
            if (copy < n) {
                written = len;
                return st::BUFFER_OVERFLOW;
            }
            return st::SUCCESS;
        }
        case 14: {  // FilePositionInformation
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            *gp<u64>(buf) = f->pos();
            return st::SUCCESS;
        }
        case 16: if (!need(4)) return st::INFO_LENGTH_MISMATCH; *gp<u32>(buf) = f->options & 0x103E; return st::SUCCESS;  // FileModeInformation
        case 17: if (!need(4)) return st::INFO_LENGTH_MISMATCH; *gp<u32>(buf) = 0; return st::SUCCESS;  // FileAlignmentInformation
        case 18: {  // FileAllInformation
            u32 w;
            if (len < 0x68) {
                written = 0x68;
                return st::INFO_LENGTH_MISMATCH;
            }
            fill_file_info(f, 4, buf, 0x28, w);
            fill_file_info(f, 5, buf + 0x28, 0x18, w);
            fill_file_info(f, 6, buf + 0x40, 8, w);
            fill_file_info(f, 7, buf + 0x48, 4, w);
            fill_file_info(f, 8, buf + 0x4C, 4, w);
            fill_file_info(f, 14, buf + 0x50, 8, w);
            fill_file_info(f, 16, buf + 0x58, 4, w);
            fill_file_info(f, 17, buf + 0x5C, 4, w);
            NTSTATUS s = fill_file_info(f, 9, buf + 0x60, len - 0x60, w);
            written = 0x60 + w;
            return s;
        }
        case 22: {  // FileStreamInformation {Next, NameLength, Size, AllocationSize, Name}. A file here has the one without a
                    // name; a directory has none.
            static constexpr char16_t kName[] = u"::$DATA";
            constexpr u32 kNameBytes = sizeof kName - 2, kSize = 0x18 + kNameBytes;
            if (f->dev != Device::Disk) return st::INVALID_PARAMETER;
            if (len < 0x18) return st::INFO_LENGTH_MISMATCH;
            if (!have || S_ISDIR(sb.st_mode)) return st::SUCCESS;
            if (len < kSize) return st::BUFFER_OVERFLOW;
            *gp<u32>(buf) = 0;
            *gp<u32>(buf + 4) = kNameBytes;
            *gp<u64>(buf + 8) = sb.st_size;
            *gp<u64>(buf + 16) = align_up(sb.st_size, 4096);
            std::memcpy(gp<void>(buf + 24), kName, kNameBytes);
            written = kSize;
            return st::SUCCESS;
        }
        case 34: {  // FileNetworkOpenInformation
            if (!need(0x38)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x38);
            if (have) {
                BasicInfo bi = basic_of(sb, f->host_path, mount_point);
                std::memcpy(gp<void>(buf), &bi, 32);
                *gp<u64>(buf + 32) = align_up(sb.st_size, 4096);
                *gp<u64>(buf + 40) = sb.st_size;
                *gp<u32>(buf + 48) = bi.FileAttributes;
            }
            return st::SUCCESS;
        }
        case 35: {  // FileAttributeTagInformation
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = have ? basic_of(sb, f->host_path, mount_point).FileAttributes : FILE_ATTRIBUTE_NORMAL;
            *gp<u32>(buf + 4) = mount_point ? IO_REPARSE_TAG_MOUNT_POINT : 0;
            return st::SUCCESS;
        }
        case 43: if (!need(4)) return st::INFO_LENGTH_MISMATCH; *gp<u32>(buf) = 2; return st::SUCCESS;  // FileIoPriorityHintInformation
        case 55: return st::INVALID_PARAMETER;  // FileRemoteProtocolInformation: it is a local file
        case 59: {  // FileIdInformation
            if (!need(24)) return st::INFO_LENGTH_MISMATCH;
            const Volume* v = volume_of(f->host_path);
            *gp<u64>(buf) = v ? v->serial() : 0;
            *gp<u64>(buf + 8) = have ? sb.st_ino : 0;
            *gp<u64>(buf + 16) = 0;
            return st::SUCCESS;
        }
        case 68: {  // FileStatInformation
            if (!need(0x48)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x48);
            if (have) {
                *gp<u64>(buf) = sb.st_ino;
                BasicInfo bi = basic_of(sb, f->host_path, mount_point);
                std::memcpy(gp<void>(buf + 8), &bi, 32);
                *gp<u64>(buf + 40) = align_up(sb.st_size, 4096);
                *gp<u64>(buf + 48) = sb.st_size;
                *gp<u32>(buf + 56) = bi.FileAttributes;
                *gp<u32>(buf + 64) = static_cast<u32>(sb.st_nlink);
                *gp<u32>(buf + 68) = f->access;
            }
            return st::SUCCESS;
        }
    }
    PN_REFUSED("[file] NtQueryInformationFile class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtQueryInformationFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u32 written = 0;
    s = fill_file_info(f.get(), c.arg32(4), c.arg(2), c.arg32(3), written);
    if (nt_success(s) || s == st::BUFFER_OVERFLOW) put_iosb(c.arg(1), s, written);
    return s;
}

NTSYS(NtSetInformationFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 buf = c.arg(2);
    u32 cls = c.arg32(4);
    switch (cls) {
        case 4: {  // FileBasicInformation: 0 leaves a time or the attributes alone
            if (f->host_path.empty()) break;
            if (!may_use_file(f->host_path, f->directory, f->access, 0x100 /*FILE_WRITE_ATTRIBUTES*/, "changing the attributes of")) return st::ACCESS_DENIED;
            auto& b = *gp<BasicInfo>(buf);
            timespec t[2] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}};
            auto set = [](timespec& to, u64 v) {
                if (v && static_cast<i64>(v) > 0 && v >= 116444736000000000ull) {
                    v -= 116444736000000000ull;
                    to = {static_cast<time_t>(v / 10000000), static_cast<long>(v % 10000000 * 100)};
                }
            };
            set(t[0], b.LastAccessTime);
            set(t[1], b.LastWriteTime);
            if (b.FileAttributes && !set_attributes(f->host_path, b.FileAttributes)) return errno_status(errno);
            if (t[0].tv_nsec != UTIME_OMIT || t[1].tv_nsec != UTIME_OMIT) futimens(f->fd, t);
            break;
        }
        case 40:  // FileShortNameInformation {Length, Name}: files have no 8.3 name here, so one can be taken away, not given
            if (c.arg32(3) < 4) return st::INFO_LENGTH_MISMATCH;
            if (*gp<u32>(buf)) return 0xC000019F;  // STATUS_SHORT_NAMES_NOT_ENABLED_ON_VOLUME
            break;
        case 13:    // FileDispositionInformation
        case 64: {  // FileDispositionInformationEx: 1 delete, 0x10 even if it is read-only
            u32 fl = cls == 13 ? gp<u8>(buf)[0] != 0 : *gp<u32>(buf);
            struct stat sb;
            std::error_code ec;
            if ((fl & 0x11) == 1 && !f->directory && !f->host_path.empty() && stat(f->host_path.c_str(), &sb) == 0 &&
                (attributes_of(sb, f->host_path) & FILE_ATTRIBUTE_READONLY))
                return st::CANNOT_DELETE;
            if ((fl & 1) && !f->directory && f->fd >= 0 && file_has_section(f->fd)) return st::CANNOT_DELETE;
            if ((fl & 1) && f->directory && !std::filesystem::is_empty(f->host_path, ec) && !ec) return st::DIRECTORY_NOT_EMPTY;
            if ((fl & 1) && !may_use_file(f->host_path, f->directory, f->access, 0x10000 /*DELETE*/, "deleting")) return st::ACCESS_DENIED;
            f->delete_on_close = (fl & 1) != 0;
            break;
        }
        case 30:
        case 61: {  // FileCompletionInformation {Port, Key}, FileReplaceCompletionInformation
            std::shared_ptr<Object> port;
            if (u64 h = *gp<u64>(buf)) {
                port = handles().get(h);
                if (!port || port->type != ObjType::IoCompletion) return st::INVALID_HANDLE;
            }
            std::lock_guard lk(wait_mutex());
            if (cls == 30 && f->port) return st::INVALID_PARAMETER;
            f->port = port;
            f->port_key = *gp<u64>(buf + 8);
            break;
        }
        case 41: {  // FileIoCompletionNotificationInformation
            std::lock_guard lk(wait_mutex());
            f->port_flags |= static_cast<u8>(*gp<u32>(buf));
            break;
        }
        case 23:  // FilePipeInformation {ReadMode, CompletionMode} (SetNamedPipeHandleState)
            if (f->dev != Device::Pipe) return st::INVALID_PARAMETER;
            if (*gp<u32>(buf) && !f->messages) return st::INVALID_PARAMETER;
            f->read_messages = *gp<u32>(buf) != 0;
            f->no_wait = *gp<u32>(buf + 4) != 0;
            break;
        case 14: {  // FilePositionInformation
            std::lock_guard lk(f->mu);
            f->set_pos(*gp<u64>(buf));
            break;
        }
        case 19:   // FileAllocationInformation
            break;
        case 20:   // FileEndOfFileInformation
            PN_TRACE("    %s: end at %lld", f->host_path.c_str(), (long long)*gp<int64_t>(buf));
            if (s = set_file_size(f->fd, *gp<u64>(buf), f->sparse); !nt_success(s)) return s;
            break;
        case 10:
        case 65: {  // FileRenameInformation(Ex)
            u32 flags = cls == 65 ? *gp<u32>(buf) : gp<u8>(buf)[0];
            bool replace = cls == 65 ? (flags & 1) : flags != 0;
            u64 root = *gp<u64>(buf + 8);
            u32 nlen = *gp<u32>(buf + 16);
            std::u16string name(gp<char16_t>(buf + 20), nlen / 2);
            if (root) {
                auto r = handles().get(root);
                if (!r || r->type != ObjType::File) return st::INVALID_HANDLE;
                name = static_cast<File*>(r.get())->nt_path + u"\\" + name;
            }
            ResolvedPath rp;
            s = resolve_nt_path(name, rp);
            if (!nt_success(s)) return s;
            if (rp.exists && !replace) return st::OBJECT_NAME_COLLISION;
            if (rp.exists && rp.host != f->host_path && !file_can_be_replaced(rp.host)) return st::ACCESS_DENIED;
            if (!may_use_file(f->host_path, f->directory, f->access, 0x10000 /*DELETE*/, "renaming")) return st::ACCESS_DENIED;
            if (s = may_make_file(rp.host, f->directory); !nt_success(s)) return s;
            if (u32 none = 0; rp.exists && rp.host != f->host_path && !nt_success(s = may_open_file(rp.host, false, none, 0x10000))) return s;
            if (!take_file_security_along(f->host_path, f->directory)) return DISK_FULL;
            if (rename(f->host_path.c_str(), rp.host.c_str()) != 0) return errno_status(errno);
            f->host_path = rp.host;
            f->nt_path = name;
            break;
        }
        case 39:  // FileValidDataLengthInformation: up to there the disk's old contents may show. Here they are zeros.
        case 43:  // FileIoPriorityHintInformation
            break;
        default: return refuse_class("NtSetInformationFile", cls, c.arg32(3));
    }
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

static NTSTATUS query_attributes(u64 attrs, bool full, u64 out) {
    std::u16string path;
    NTSTATUS s = object_path(attrs, path);
    if (!nt_success(s)) return s;
    ResolvedPath rp;
    s = resolve_nt_path(path, rp);
    PN_TRACE("    attributes of %s", narrow(path).c_str());
    if (!nt_success(s)) return s;
    if (!rp.device.empty()) return st::OBJECT_NAME_NOT_FOUND;
    struct stat sb;
    if (!rp.exists || stat(rp.host.c_str(), &sb) != 0) return st::OBJECT_NAME_NOT_FOUND;
    if (u32 access = 0x80 /*FILE_READ_ATTRIBUTES*/; !nt_success(s = may_open_file(rp.host, S_ISDIR(sb.st_mode), access))) return s;
    BasicInfo bi = basic_of(sb, rp.host, rp.mount_point);
    if (!full) {
        std::memcpy(gp<void>(out), &bi, sizeof(bi));
    } else {
        std::memcpy(gp<void>(out), &bi, 32);
        *gp<u64>(out + 32) = align_up(sb.st_size, 4096);
        *gp<u64>(out + 40) = sb.st_size;
        *gp<u32>(out + 48) = bi.FileAttributes;
        *gp<u32>(out + 52) = 0;
    }
    return st::SUCCESS;
}

NTSYS(NtQueryAttributesFile) { return query_attributes(c.arg(0), false, c.arg(1)); }
NTSYS(NtQueryFullAttributesFile) { return query_attributes(c.arg(0), true, c.arg(1)); }

NTSYS(NtQueryVolumeInformationFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 buf = c.arg(2);
    u32 len = c.arg32(3), cls = c.arg32(4);
    u32 n = 0;
    switch (cls) {
        case 1: {  // FileFsVolumeInformation
            const Volume* v = volume_of(f->host_path);
            std::u16string label = v ? v->label : u"";
            n = 0x12 + static_cast<u32>(label.size() * 2);
            if (len < 0x12) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, std::min(len, n));
            *gp<u32>(buf + 8) = v ? v->serial() : 0;  // VolumeSerialNumber
            *gp<u32>(buf + 12) = static_cast<u32>(label.size() * 2);
            u32 copy = std::min<u32>(label.size() * 2, len - 0x12);
            std::memcpy(gp<void>(buf + 0x12), label.data(), copy);
            if (copy < label.size() * 2) {
                put_iosb(c.arg(1), st::BUFFER_OVERFLOW, len);
                return st::BUFFER_OVERFLOW;
            }
            break;
        }
        case 3:    // FileFsSizeInformation
        case 7: {  // FileFsFullSizeInformation
            struct statvfs v {};
            fstatvfs(f->fd, &v);
            u64 unit = 4096;
            u64 total = static_cast<u64>(v.f_blocks) * v.f_frsize / unit;
            u64 avail = static_cast<u64>(v.f_bavail) * v.f_frsize / unit;
            if (const Volume* on = volume_of(f->host_path); on && on->size) total = on->size / unit, avail = std::min(avail, total);
            if (cls == 3) {
                n = 0x18;
                if (len < n) return st::INFO_LENGTH_MISMATCH;
                *gp<u64>(buf) = total;
                *gp<u64>(buf + 8) = avail;
                *gp<u32>(buf + 16) = 8;
                *gp<u32>(buf + 20) = 512;
            } else {
                n = 0x20;
                if (len < n) return st::INFO_LENGTH_MISMATCH;
                *gp<u64>(buf) = total;
                *gp<u64>(buf + 8) = avail;
                *gp<u64>(buf + 16) = avail;
                *gp<u32>(buf + 24) = 8;
                *gp<u32>(buf + 28) = 512;
            }
            break;
        }
        case 4: {  // FileFsDeviceInformation
            n = 8;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            u32 type = f->dev == Device::Disk ? 7 : f->dev == Device::Null ? 0x15 : f->dev == Device::Pipe || f->dev == Device::Afd ? 0x11 : 0x50;
            *gp<u32>(buf) = type;
            const Volume* v = volume_of(f->host_path);
            // FILE_DEVICE_IS_MOUNTED, FILE_REMOVABLE_MEDIA
            *gp<u32>(buf + 4) = f->dev != Device::Disk ? 0 : v && v->removable ? 0x21 : 0x20;
            break;
        }
        case 5: {  // FileFsAttributeInformation
            std::u16string fs = u"NTFS";
            n = 12 + static_cast<u32>(fs.size() * 2);
            if (len < 12) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0x0000000F | 0x00040000;  // case preserving/sensitive search, unicode, ACLs; named streams
            *gp<int32_t>(buf + 4) = 255;
            *gp<u32>(buf + 8) = static_cast<u32>(fs.size() * 2);
            std::memcpy(gp<void>(buf + 12), fs.data(), std::min<u32>(fs.size() * 2, len - 12));
            break;
        }
        case 11: {  // FileFsSectorSizeInformation
            n = 0x1C;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            for (int i = 0; i < 4; ++i) *gp<u32>(buf + 4 * i) = 4096;
            *gp<u32>(buf + 16) = 0;
            *gp<u32>(buf + 20) = 0;
            *gp<u32>(buf + 24) = 0;
            break;
        }
        default:
            PN_REFUSED("[file] NtQueryVolumeInformationFile class %u not supported", cls);
            return st::INVALID_INFO_CLASS;
    }
    put_iosb(c.arg(1), st::SUCCESS, n);
    return st::SUCCESS;
}

// ---- directories --------------------------------------------------------------------------

static bool mask_match(const std::u16string& mask, const std::u16string& name) {
    if (mask.empty() || mask == u"*" || mask == u"*.*") return true;
    // Windows wildcards: * and ?, plus the DOS forms < > " that FindFirstFile produces.
    std::string m, n = narrow(upcase(name));
    for (char16_t ch : upcase(mask)) {
        if (ch == u'<') m += '*';
        else if (ch == u'>') m += '?';
        else if (ch == u'"') m += '.';
        else if (ch == u'[' || ch == u']') { m += '\\'; m += static_cast<char>(ch); }
        else m += narrow(std::u16string(1, ch));
    }
    if (fnmatch(m.c_str(), n.c_str(), 0) == 0) return true;
    // "*.*" style masks also match names without a dot.
    if (m.size() > 2 && m.substr(m.size() - 2) == ".*" && n.find('.') == std::string::npos)
        return fnmatch(m.substr(0, m.size() - 2).c_str(), n.c_str(), 0) == 0;
    return false;
}

static u32 dir_entry_size(u32 cls, u32 name_bytes) {
    switch (cls) {
        case 1: return 0x40 + name_bytes;   // FileDirectoryInformation
        case 2: return 0x44 + name_bytes;   // FileFullDirectoryInformation
        case 3: return 0x5E + name_bytes;   // FileBothDirectoryInformation
        case 12: return 0x0C + name_bytes;  // FileNamesInformation
        case 37: return 0x68 + name_bytes;  // FileIdBothDirectoryInformation
        case 38: return 0x50 + name_bytes;  // FileIdFullDirectoryInformation
        case 60: return 0x58 + name_bytes;  // FileIdExtdDirectoryInformation
        case 63: return 0x70 + name_bytes;  // FileIdExtdBothDirectoryInformation
    }
    return 0;
}

static void write_dir_entry(u32 cls, u64 at, const struct stat& sb, const std::string& path,
                            const std::u16string& wname) {
    u32 nb = static_cast<u32>(wname.size() * 2);
    u32 size = dir_entry_size(cls, nb);
    std::memset(gp<void>(at), 0, size);
    if (cls == 12) {
        *gp<u32>(at + 8) = nb;
        std::memcpy(gp<void>(at + 0x0C), wname.data(), nb);
        return;
    }
    const bool mount_point = mounted_at(path);
    const u32 tag = mount_point ? IO_REPARSE_TAG_MOUNT_POINT : 0;  // stands where the size of extended attributes would
    BasicInfo bi = basic_of(sb, path, mount_point);
    std::memcpy(gp<void>(at + 0x08), &bi, 32);
    *gp<u64>(at + 0x28) = S_ISDIR(sb.st_mode) ? 0 : sb.st_size;
    *gp<u64>(at + 0x30) = S_ISDIR(sb.st_mode) ? 0 : align_up(sb.st_size, 4096);
    *gp<u32>(at + 0x38) = bi.FileAttributes;
    *gp<u32>(at + 0x3C) = nb;
    u32 name_off = 0x40;
    if (cls != 1) *gp<u32>(at + 0x40) = tag;
    switch (cls) {
        case 2: name_off = 0x44; break;
        case 3: name_off = 0x5E; break;
        case 37: *gp<u64>(at + 0x60) = sb.st_ino; name_off = 0x68; break;
        case 38: *gp<u64>(at + 0x48) = sb.st_ino; name_off = 0x50; break;
        case 60: *gp<u32>(at + 0x44) = tag; *gp<u64>(at + 0x48) = sb.st_ino; name_off = 0x58; break;
        case 63: *gp<u32>(at + 0x44) = tag; *gp<u64>(at + 0x48) = sb.st_ino; name_off = 0x70; break;
    }
    std::memcpy(gp<void>(at + name_off), wname.data(), nb);
}

static NTSTATUS query_directory(Call& c, u64 h, u64 iosb, u64 buf, u32 len, u32 cls, bool single,
                                u64 mask_ptr, bool restart) {
    NTSTATUS s;
    auto f = file_of(h, s);
    if (!f) return s;
    if (!f->directory) return st::INVALID_PARAMETER;
    if (!dir_entry_size(cls, 0)) {
        PN_REFUSED("[file] directory class %u not supported", cls);
        return st::INVALID_INFO_CLASS;
    }
    std::lock_guard lk(f->mu);
    bool first = !f->listed;
    if (!f->listed || restart) {
        f->entries.clear();
        DIR* d = opendir(f->host_path.c_str());
        if (!d) return errno_status(errno);
        while (dirent* e = readdir(d)) f->entries.emplace_back(e->d_name);
        closedir(d);
        std::sort(f->entries.begin(), f->entries.end(), [](const std::string& a, const std::string& b) {
            if (a == "." || b == "..") return a == "." || (a == ".." && b != ".");
            if (b == "." || a == "..") return false;
            return upcase(widen(a)) < upcase(widen(b));
        });
        f->listed = true;
        f->next_entry = 0;
        f->mask = mask_ptr ? read_ustr(mask_ptr) : u"";
        PN_TRACE("    list %s for '%s'", f->host_path.c_str(), narrow(f->mask).c_str());
    }
    u64 at = buf, prev = 0;
    u32 used = 0;
    int count = 0;
    while (f->next_entry < f->entries.size()) {
        const std::string& name = f->entries[f->next_entry];
        std::u16string w = widen(name);
        if (!mask_match(f->mask, w)) {
            ++f->next_entry;
            continue;
        }
        u32 size = dir_entry_size(cls, static_cast<u32>(w.size() * 2));
        u32 aligned = static_cast<u32>(align_up(size, 8));
        if (at - buf + size > len) {
            if (!count) {
                put_iosb(iosb, st::BUFFER_OVERFLOW, 0);
                return st::BUFFER_OVERFLOW;
            }
            break;
        }
        struct stat sb {};
        stat((f->host_path + "/" + name).c_str(), &sb);
        write_dir_entry(cls, at, sb, f->host_path + "/" + name, w);
        if (prev) *gp<u32>(prev) = static_cast<u32>(at - prev);
        prev = at;
        used = static_cast<u32>(at - buf) + size;
        at += aligned;
        ++count;
        ++f->next_entry;
        if (single) break;
    }
    if (!count) {
        NTSTATUS e = first ? st::NO_SUCH_FILE : st::NO_MORE_FILES;
        put_iosb(iosb, e, 0);
        return e;
    }
    put_iosb(iosb, st::SUCCESS, used);
    (void)c;
    return st::SUCCESS;
}

NTSYS(NtQueryDirectoryFile) {
    return query_directory(c, c.arg(0), c.arg(4), c.arg(5), c.arg32(6), c.arg32(7), c.flag(8), c.arg(9),
                           c.flag(10));
}

NTSYS(NtQueryDirectoryFileEx) {
    u32 flags = c.arg32(8);  // SL_RESTART_SCAN 1, SL_RETURN_SINGLE_ENTRY 2
    return query_directory(c, c.arg(0), c.arg(4), c.arg(5), c.arg32(6), c.arg32(7), flags & 2, c.arg(9), flags & 1);
}

NTSYS(NtDeleteFile) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(0), path);
    if (!nt_success(s)) return s;
    ResolvedPath rp;
    s = resolve_nt_path(path, rp);
    if (!nt_success(s)) return s;
    if (!rp.exists) return st::OBJECT_NAME_NOT_FOUND;
    struct stat sb;
    if (u32 access = 0x10000 /*DELETE*/; !nt_success(s = may_open_file(rp.host, stat(rp.host.c_str(), &sb) == 0 && S_ISDIR(sb.st_mode), access))) return s;
    if (unlink(rp.host.c_str()) != 0 && rmdir(rp.host.c_str()) != 0) return errno_status(errno);
    return st::SUCCESS;
}

// Console and device control: there is no console driver; callers fall back to plain I/O.
NTSTATUS ksec_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
NTSTATUS cm_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
NTSTATUS software_device_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
NTSTATUS device_query_ioctl(Call& c, const std::shared_ptr<File>& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len);
NTSTATUS cm_notify_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
NTSTATUS secmgr_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
NTSTATUS wfp_ioctl(const File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);

NTSYS(NtDeviceIoControlFile) {
    // (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, IoControlCode, InputBuffer, InputBufferLength,
    //  OutputBuffer, OutputBufferLength)
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f || !nt_success(s = own_status_block(c, *f))) return s;
    if (f->dev == Device::ConDrv) {
        u64 info = 0;
        s = condrv_ioctl(c, f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::Console) {
        u64 info = 0;
        s = console_ioctl(c, *f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (s != 0x103) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::Random) {  // whatever is asked (IOCTL_KSEC_RNG and friends): random bytes
        u64 out = c.arg(8);
        u32 len = c.arg32(9);
        for (u32 done = 0; done < len;) {
            ssize_t n = getrandom(gp<void>(out + done), len - done, 0);
            if (n <= 0) return st::UNSUCCESSFUL;
            done += n;
        }
        complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, len);
        return st::SUCCESS;
    }
    if (f->dev == Device::Afd)
        return afd_ioctl(c, f, c.arg(1), c.arg(2), c.arg(3), c.arg(4), c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9));
    if (f->dev == Device::Nsi) {
        u64 info = 0;
        if (c.arg32(5) == NSI_AWAIT_CHANGE) return nsi_await_change(c, f);
        if (const bool narrow = wow::active(); c.arg32(5) == NSI_CANCEL_AWAIT && c.arg32(7) >= (narrow ? 4 : 8)) {  // {the OVERLAPPED of the request}
            s = afd_cancel(f, read_word(c.arg(6), narrow), nullptr) ? st::SUCCESS : 0xC0000225;  // STATUS_NOT_FOUND
            complete_io(c, c.arg(1), c.arg(4), s, 0);
            return s;
        }
        s = nsi_ioctl(c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::Ndis) {
        u64 info = 0;
        s = ndis_ioctl(*f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (s < 0xC0000000) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::Wifi) return wifi_ioctl(c, f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9));
    if (f->dev == Device::Pcw) return pcw_ioctl(c, f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9));
    if (f->dev == Device::Wmi) return wmi_ioctl(c, f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9));
    if (f->dev == Device::CmNotify) {
        u64 info = 0;
        s = cm_notify_ioctl(*f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::Sound) {
        u64 info = 0;
        s = sound_ioctl(c.arg32(5), c.arg(8), c.arg32(9), info);
        complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::Camera) {
        u64 info = 0;
        s = camera_ioctl(*f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::Android) {
        s = android_ioctl(c.arg32(5), c.arg(6), c.arg32(7));
        complete_io(c, c.arg(1), c.arg(4), s, 0);
        return s;
    }
    if (f->dev == Device::Mmcss) {
        u64 info = 0;
        s = mmcss_ioctl(c.arg32(5), c.arg(8), c.arg32(9), info);
        complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::Mount) {
        u64 info = 0;
        s = mount_ioctl(c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (s < 0xC0000000) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::Ksec) {
        // lsass fetches the calls that drivers have for it, by reference. None ever has one: the request stays pending.
        if (c.arg32(5) == 0x39006A && c.arg32(9))
            return submit_io(c, f, 0, [](NTSTATUS& rs, u64&, NTSTATUS end) { return end && (rs = end, true); });
        u64 info = 0;
        s = ksec_ioctl(c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::CmApi) {
        u64 info = 0;
        s = cm_ioctl(c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::SwDevice) {
        u64 info = 0;
        s = software_device_ioctl(*f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::DevQuery) return device_query_ioctl(c, f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9));
    if (f->dev == Device::Wfp) {
        u64 info = 0;
        s = wfp_ioctl(*f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (f->dev == Device::SecMgr) {
        u64 info = 0;
        s = secmgr_ioctl(c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    // The disk, or a volume: opened as such, or its root directory.
    const Volume* v = f->dev == Device::Disk && static_cast<DiskPart>(f->part) != DiskPart::MountPoint ? volume_of(f->host_path) : nullptr;
    if (f->dev == Device::RawDisk || (v && v->host == f->host_path)) {
        u64 info = 0;
        s = disk_ioctl(v, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (nt_success(s) || s == st::BUFFER_OVERFLOW) complete_io(c, c.arg(1), c.arg(4), s, info);
        return s;
    }
    if (v && c.arg32(5) == 0x4D0008) return st::INVALID_PARAMETER;  // who asks whether a directory is a volume's root goes by it
    PN_REFUSED("[file] NtDeviceIoControlFile code 0x%x not supported", c.arg32(5));
    return st::INVALID_DEVICE_REQUEST;
}

NTSYS(NtFsControlFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f || !nt_success(s = own_status_block(c, *f))) return s;
    if (f->dev == Device::Pipe) {
        u64 info = 0;
        bool completed = false;
        s = pipe_fsctl(c, f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info, completed);
        if (s != st::INVALID_DEVICE_REQUEST) {
            if (!completed && s < 0xC0000000) complete_io(c, c.arg(1), c.arg(4), s, info);
            return s;
        }
    }
    if (!f->host_path.empty()) {
        switch (c.arg32(5)) {
        case 0x900A8: {  // FSCTL_GET_REPARSE_POINT
            if (static_cast<DiskPart>(f->part) != DiskPart::MountPoint) return st::NOT_A_REPARSE_POINT;
            u64 info = 0;
            s = mount_point_data(*mounted_at(f->host_path), c.arg(8), c.arg32(9), info);
            if (s < 0xC0000000) complete_io(c, c.arg(1), c.arg(4), s, info);
            return s;
        }
        case 0x90240: return oplock_request(c, f, c.arg(6), c.arg32(7), c.arg(8), c.arg32(9));  // FSCTL_REQUEST_OPLOCK
        case 0x900C4:  // FSCTL_SET_SPARSE {SetSparse}, without it yes: the host's files are
            f->sparse = !c.arg32(7) || *gp<u8>(c.arg(6));
            complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, 0);
            return st::SUCCESS;
        case 0x90018: case 0x9001C: case 0x90020: case 0x90028: case 0x90078: {
            u64 info = 0;
            s = volume_fsctl(c.arg32(5), c.arg(8), c.arg32(9), info);
            if (nt_success(s)) complete_io(c, c.arg(1), c.arg(4), s, info);
            return s;
        }
        case 0x9009C:    // FSCTL_GET_OBJECT_ID
        case 0x900C0: {  // FSCTL_CREATE_OR_GET_OBJECT_ID: {id, and where the file was born: volume, id, domain}
            struct stat sb;
            if (c.arg32(9) < 64) return st::INFO_LENGTH_MISMATCH;
            if (::stat(f->host_path.c_str(), &sb) != 0) return st::OBJECT_NAME_NOT_FOUND;
            u64 out = c.arg(8), id[2] = {static_cast<u64>(sb.st_ino), 0x504E5400ull << 32 | static_cast<u32>(sb.st_dev)};
            std::memset(gp<void>(out), 0, 64);
            std::memcpy(gp<void>(out), id, 16);
            std::memcpy(gp<void>(out + 16), &id[1], 8);
            std::memcpy(gp<void>(out + 32), id, 16);
            complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, 64);
            return st::SUCCESS;
        }
        }
    }
    PN_REFUSED("[file] NtFsControlFile code 0x%x not supported", c.arg32(5));
    return st::INVALID_DEVICE_REQUEST;
}

static void complete_plain(u64 event, u64 iosb, NTSTATUS s, u64 info) {
    put_iosb(iosb, s, info);
    NTSTATUS es;
    if (auto ev = event ? ref_as<Event>(event, ObjType::Event, es) : nullptr) {
        std::lock_guard lk(wait_mutex());
        ev->set(true);
    }
}

// NtCopyFileChunk(SourceHandle, DestHandle, Event, IoStatusBlock, Length, SourceOffset, DestOffset,
//                 SourceKey, DestKey, Flags): CopyFile's data path.
NTSYS(NtCopyFileChunk) {
    NTSTATUS s;
    auto src = file_of(c.arg(0), s);
    if (!src) return s;
    auto dst = file_of(c.arg(1), s);
    if (!dst) return s;
    if (src->fd < 0 || dst->fd < 0) return st::INVALID_DEVICE_REQUEST;
    u32 len = c.arg32(4);
    off64_t in = c.arg(5) ? *gp<int64_t>(c.arg(5)) : 0;
    off64_t out = c.arg(6) ? *gp<int64_t>(c.arg(6)) : 0;
    u64 done = 0;
    while (done < len) {
        ssize_t n = syscall(SYS_copy_file_range, src->fd, &in, dst->fd, &out, len - done, 0u);
        if (n < 0 && (errno == EXDEV || errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)) {
            char buf[65536];  // not on one file system: copy through memory
            ssize_t r = pread(src->fd, buf, std::min<u64>(sizeof(buf), len - done), in);
            if (r > 0) r = pwrite(dst->fd, buf, r, out);
            if (r > 0) {
                in += r;
                out += r;
            }
            n = r;
        }
        if (n < 0) return errno_status(errno);
        if (n == 0) break;
        done += n;
    }
    if (done == 0 && len) {
        complete_plain(c.arg(2), c.arg(3), st::END_OF_FILE, 0);
        return st::END_OF_FILE;
    }
    complete_plain(c.arg(2), c.arg(3), st::SUCCESS, done);
    return st::SUCCESS;
}

NTSYS(NtQueryEaFile) { return 0xC00000BB; }  // STATUS_NOT_SUPPORTED... Windows: STATUS_EAS_NOT_SUPPORTED
NTSYS(NtSetEaFile) { return 0xC00000BB; }

// ---- sections -----------------------------------------------------------------------------

static NTSTATUS create_section(Call& c, u64 handle_out, u32 access, u64 attrs, u64 size_ptr, u32 prot,
                               u32 alloc_attrs, u64 file_handle) {
    std::shared_ptr<Section> sec;
    if (alloc_attrs & SEC_IMAGE) {
        NTSTATUS s;
        auto f = file_of(file_handle, s);
        if (!f) return s;
        sec = std::make_shared<Section>();
        sec->image = true;
        sec->use_file(reopen_file(f->fd));
        sec->host_path = f->host_path;
        sec->nt_path = f->nt_path;
        sec->attrs = alloc_attrs;
        sec->prot = prot;
        s = read_image_info(sec->fd, sec->img);
        if (!nt_success(s)) return st::INVALID_IMAGE_FORMAT;
        if (!sec->img.runs() || (sec->img.only32() && !wow::active())) {
            PN_INFO("[section] %s is not ARM64 (machine 0x%x)", narrow(f->nt_path).c_str(), sec->img.machine);
            return st::INVALID_IMAGE_FORMAT;
        }
        sec->size = sec->img.size_of_image;
        if (s = check_image(*sec); !nt_success(s)) return s;
        // Event Viewer asks the service manager whether the log's service runs, and does not start it.
        std::u16string up = upcase(sec->nt_path);
        if (up.ends_with(u"\\EVENTVIEWER.DLL")) alpc_event_log();
        else if (up.ends_with(u"\\WEVTAPI.DLL") || up.ends_with(u"\\CLR.DLL")) alpc_reads_events();
    } else {
        sec = std::make_shared<Section>();
        sec->attrs = alloc_attrs;
        sec->prot = prot;
        u64 size = size_ptr ? *gp<u64>(size_ptr) : 0;
        if (file_handle) {
            NTSTATUS s;
            auto f = file_of(file_handle, s);
            if (!f) return s;
            struct stat sb;
            fstat(f->fd, &sb);
            if (!size) size = sb.st_size;
            if (!size) return 0xC0000156;  // STATUS_MAPPED_FILE_SIZE_ZERO
            if (size > static_cast<u64>(sb.st_size) && wants_write(f->access))
                if (s = set_file_size(f->fd, size, f->sparse); !nt_success(s)) return s;
            sec->use_file(reopen_file(f->fd));
            sec->host_path = f->host_path;
            sec->nt_path = f->nt_path;
        } else {
            if (!size) return st::INVALID_PARAMETER;
            sec->fd = static_cast<int>(syscall(SYS_memfd_create, "section", MFD_CLOEXEC));
            if (sec->fd < 0 || ftruncate(sec->fd, align_up(size, kPage)) != 0) return st::NO_MEMORY;
        }
        sec->size = size;
        PN_TRACE("    section of 0x%llx bytes, attributes %x, %s", (unsigned long long)size, alloc_attrs, sec->host_path.c_str());
    }
    std::u16string path;
    NTSTATUS s = new_object_path(attrs, path);
    if (!nt_success(s)) return s;
    NTSTATUS result = st::SUCCESS;
    std::shared_ptr<Object> obj = sec;
    const u64 sd = attrs ? gp<ObjectAttributes>(attrs)->SecurityDescriptor : 0;
    if (path.empty() && !nt_success(s = may_own(sd))) return s;
    secure(*sec, sd, !path.empty(), *effective_token(), path);
    if (!path.empty()) PN_TRACE("    section %s", narrow(path).c_str());
    if (!path.empty()) {
        ke::Guard g;
        if (ke::Cell* cell = ke::find_name(path)) {
            if (cell->type != ObjType::Section) return st::OBJECT_TYPE_MISMATCH;
            if (!(gp<ObjectAttributes>(attrs)->Attributes & OBJ_OPENIF)) return st::OBJECT_NAME_COLLISION;
            obj = ke::proxy(cell);
            result = st::OBJECT_NAME_EXISTS;
        } else if (sec->host_path.empty() && sec->size > (256u << 20)) {
            PN_INFO("[section] %s is too large to share", narrow(path).c_str());
            return st::NO_MEMORY;
        } else if (s = may_add(path); !nt_success(s)) {
            return s;
        } else if (s = may_own(sd, path); !nt_success(s)) {
            return s;
        } else {
            obj = ke::share_section(*sec);
            ke::set_name(obj->cell, path);
            // The desktop's visual style outlives the program that loaded it.
            if (path.find(u"\\Windows\\Theme") != std::u16string::npos) ++obj->cell->in_flight;
        }
    }
    if (result != st::OBJECT_NAME_EXISTS) access = rights_of_maker(ObjType::Section, access);
    else if (s = may_open(*obj, access); !nt_success(s)) return s;
    *gp<u64>(handle_out) = handles().insert(obj, access, handle_attributes(attrs));
    (void)c;
    return result;
}

NTSYS(NtCreateSection) {
    return create_section(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), c.arg32(4), c.arg32(5), c.arg(6));
}

NTSYS(NtCreateSectionEx) {
    return create_section(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), c.arg32(4), c.arg32(5), c.arg(6));
}

NTSYS(NtOpenSection) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    path = find_behind(path);
    if (path.size() > 13 && path.compare(path.size() - 13, 13, u"\\ThemeSection") == 0) win32k::want_theme();
    std::shared_ptr<Object> o = Namespace::get().lookup(path);
    PN_TRACE("    section %s", narrow(path).c_str());
    if (!o) {
        ke::Guard g;
        if (ke::Cell* cell = ke::find_name(path)) o = ke::proxy(cell);
    }
    if (!o) return st::OBJECT_NAME_NOT_FOUND;
    if (o->type != ObjType::Section) return st::OBJECT_TYPE_MISMATCH;
    u32 access = c.arg32(1);
    if (s = may_open(*o, access); !nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(o, access, handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSTATUS place_view(const std::shared_ptr<Section>& sec, ViewPlace& v) {
    if (sec->image) {
        NTSTATUS s = check_image(*sec);  // it may have been made by another process
        if (!nt_success(s)) return s;
        s = map_image(sec, v.base);
        if (!nt_success(s)) return s;
        v.size = sec->img.size_of_image;
        PN_INFO("[image] %s at %llx", narrow(sec->nt_path).c_str(), (unsigned long long)v.base);
        debug_image_mapped(narrow(sec->nt_path), v.base);
        if (wow::active()) wow::image_mapped(*sec, v.base);
        // Only Windows' own: the names in it say which services there are, and an app could bring one with more, such as the state
        // of all keys.
        if (!sec->img.arm32 && upcase(host_to_dos(sec->host_path)) == u"C:\\WINDOWS\\SYSTEM32\\WIN32U.DLL") win32k::bind(v.base);
        return st::SUCCESS;  // wherever it is: it has been relocated, and its header says so
    }
    bool replace = v.type & MEM_REPLACE_PLACEHOLDER;  // which only have to be aligned to pages
    if (replace && v.offset & (kPage - 1)) return st::MAPPED_ALIGNMENT;
    u64 aligned_off = replace ? v.offset : align_down(v.offset, kAllocationGranularity);
    u64 size = (v.size ? v.size : sec->size - v.offset) + v.offset - aligned_off;
    bool shared = !(v.prot & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY));
    // A view may be longer than its section only when the rest is just reserved.
    u64 there = align_up(sec->size, kPage), committed = 0;
    if (aligned_off + size > there) {
        if (!(v.type & MEM_RESERVE) || sec->host_path.empty() || aligned_off >= there) return st::INVALID_VIEW_SIZE;
        committed = there - aligned_off;
    }
    NTSTATUS s = AddressSpace::get().map_view(v.base, size, MEM_MAPPED | (v.type & MEM_REPLACE_PLACEHOLDER), v.prot, sec->fd,
                                              sec->fd_base + aligned_off, shared, sec, v.zero_bits, committed);
    if (!nt_success(s)) return s;
    v.size = align_up(size, kPage);
    v.offset = aligned_off;
    return st::SUCCESS;
}

static NTSTATUS map_view(u64 sh, u64 ph, u64 base_ptr, u64 zero_bits, u64 offset_ptr, u64 size_ptr, u32 type, u32 prot) {
    if (!base_ptr) return st::ACCESS_VIOLATION;
    if (NTSTATUS s = handle_rights(ph, PROCESS_VM_OPERATION); !nt_success(s)) return s;
    NTSTATUS s;
    auto sec = ref_as<Section>(sh, ObjType::Section, s);
    if (!sec) return s;
    ViewPlace v{*gp<u64>(base_ptr), size_ptr ? *gp<u64>(size_ptr) : 0, offset_ptr ? *gp<u64>(offset_ptr) : 0, type, prot, zero_bits};
    if (auto rp = remote_process(ph)) {  // the appcompat data of a program that is being started, for one
        ke::Message q, a;
        SpecHandle h;
        if (!ke::encode_object(sec, h, q.fds)) return st::NOT_SUPPORTED;
        q.op = RpcOp::MapView;
        q.objects.push_back(h);
        const u64 args[] = {v.base, v.size, v.offset, v.type, v.prot, v.zero_bits};
        std::copy(std::begin(args), std::end(args), q.a);
        if (!ke::call(rp->host_pid, q, a)) return st::PROCESS_IS_TERMINATING;
        s = a.status;
        v.base = a.a[0], v.size = a.a[1], v.offset = a.a[2];
    } else {
        if (!is_self_process(ph)) return st::INVALID_HANDLE;
        s = place_view(sec, v);
    }
    if (!nt_success(s)) return s;
    *gp<u64>(base_ptr) = v.base;
    if (size_ptr) *gp<u64>(size_ptr) = v.size;
    if (offset_ptr && !sec->image) *gp<u64>(offset_ptr) = v.offset;
    return s;
}

static NTSTATUS unmap_view(u64 ph, u64 base, bool leave_placeholder) {
    if (NTSTATUS s = handle_rights(ph, PROCESS_VM_OPERATION); !nt_success(s)) return s;
    if (auto rp = remote_process(ph)) {
        ke::Message q, a;
        q.op = RpcOp::UnmapView;
        q.a[0] = base;
        q.a[1] = leave_placeholder;
        return ke::call(rp->host_pid, q, a) ? a.status : st::PROCESS_IS_TERMINATING;
    }
    return is_self_process(ph) ? AddressSpace::get().unmap_view(base, leave_placeholder) : st::INVALID_HANDLE;
}

NTSYS(NtMapViewOfSection) {
    return map_view(c.arg(0), c.arg(1), c.arg(2), c.arg(3), c.arg(5), c.arg(6), c.arg32(8), c.arg32(9));
}

NTSYS(NtMapViewOfSectionEx) {
    return map_view(c.arg(0), c.arg(1), c.arg(2), 0, c.arg(3), c.arg(4), c.arg32(5), c.arg32(6));
}

NTSYS(NtExtendSection) {  // handle, size (in and out)
    NTSTATUS s;
    auto sec = ref_as<Section>(c.arg(0), ObjType::Section, s);
    if (!sec) return s;
    if (sec->host_path.empty() || sec->image) return st::SECTION_NOT_EXTENDED;
    u64 size = *gp<u64>(c.arg(1));
    struct stat sb;
    if (fstat(sec->fd, &sb) != 0) return errno_status(errno);
    if (size > static_cast<u64>(sb.st_size))
        if (s = set_file_size(sec->fd, size); !nt_success(s)) return s;
    sec->size = std::max(sec->size, size);
    *gp<u64>(c.arg(1)) = sec->size;
    return st::SUCCESS;
}

NTSYS(NtUnmapViewOfSection) { return unmap_view(c.arg(0), c.arg(1), false); }
NTSYS(NtUnmapViewOfSectionEx) { return unmap_view(c.arg(0), c.arg(1), c.arg32(2) & MEM_PRESERVE_PLACEHOLDER); }

NTSYS(NtQuerySection) {
    NTSTATUS s;
    auto sec = ref_as<Section>(c.arg(0), ObjType::Section, s);
    if (!sec) return s;
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2), len = c.arg(3);
    u64* ret = out_ptr<u64>(c.arg(4));
    if (cls == 0) {  // SectionBasicInformation
        if (len < 0x18) return st::INFO_LENGTH_MISMATCH;
        *gp<u64>(buf) = 0;
        *gp<u32>(buf + 8) = sec->attrs;
        *gp<u32>(buf + 12) = 0;
        *gp<u64>(buf + 16) = sec->size;
        if (ret) *ret = 0x18;
        return st::SUCCESS;
    }
    if (cls == 1) {  // SectionImageInformation
        if (!sec->image) return st::SECTION_NOT_IMAGE;
        if (len < sizeof(SectionImageInformation)) return st::INFO_LENGTH_MISMATCH;
        auto info = image_information(sec->img);
        std::memcpy(gp<void>(buf), &info, sizeof(info));
        if (ret) *ret = sizeof(info);
        return st::SUCCESS;
    }
    PN_REFUSED("[section] NtQuerySection class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtAreMappedFilesTheSame) {
    auto a = AddressSpace::get().section_at(c.arg(0)), b = AddressSpace::get().section_at(c.arg(1));
    if (!a || !b) return st::INVALID_ADDRESS;
    struct stat sa, sb;
    if (fstat(a->fd, &sa) == 0 && fstat(b->fd, &sb) == 0 && sa.st_ino == sb.st_ino && sa.st_dev == sb.st_dev)
        return st::SUCCESS;
    return 0xC00001AC;  // STATUS_NOT_SAME_DEVICE-like: not the same file
}

}  // namespace pn
