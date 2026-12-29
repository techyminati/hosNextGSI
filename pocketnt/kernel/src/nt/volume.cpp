#include "volume.hpp"

#include <cstdio>
#include <sys/random.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>

#include <algorithm>
#include <cstring>
#include <map>

#include "../boot.hpp"
#include "../fs.hpp"
#include "../log.hpp"
#include "../nls.hpp"
#include "afd.hpp"
#include "token.hpp"

namespace pn {

namespace {

constexpr u32 kFirst = 64;             // where the first record is, and so its number
constexpr off_t kMost = 16 << 20;      // then the journal begins anew, and who reads it lists all files again
constexpr NTSTATUS kJournalNotActive = 0xC00002B8, kJournalEntryDeleted = 0xC00002CF;

std::string g_base, g_serial;  // ROOT.usn-, and the drive's letter

std::string journal_path(const Volume& v) { return g_base + static_cast<char>(v.letter); }

// USN_RECORD_V2, whose name follows.
struct Record {
    u32 length;
    u16 major, minor;
    u64 file, parent, usn, time;
    u32 reason, source, security, attributes;
    u16 name_bytes, name_at;
};
constexpr u32 kNameAt = 0x3C;
static_assert(offsetof(Record, name_at) == 0x3A);

u32 record_size(size_t name_chars) { return static_cast<u32>((kNameAt + name_chars * 2 + 7) & ~size_t{7}); }

void put_record(u8* to, u64 file, u64 parent, u64 usn, u64 time, u32 reason, u32 attributes, std::u16string_view name) {
    const u32 size = record_size(name.size());
    std::memset(to, 0, size);
    Record r{size, 2, 0, file, parent, usn, time, reason, 0, 0, attributes, static_cast<u16>(name.size() * 2), kNameAt};
    std::memcpy(to, &r, kNameAt);
    std::memcpy(to + kNameAt, name.data(), name.size() * 2);
}

struct Journal {
    int fd = -1;
    u64 id = 0, next = 0;
    explicit Journal(const Volume& v, int flags) {
        fd = ::open(journal_path(v).c_str(), flags | O_CLOEXEC, 0600);
        struct stat sb;
        if (fd >= 0 && fstat(fd, &sb) == 0 && sb.st_size >= kFirst && pread(fd, &id, 8, 0) == 8) next = static_cast<u64>(sb.st_size);
        else id = 0;
    }
    ~Journal() {
        if (fd >= 0) ::close(fd);
    }
    explicit operator bool() const { return id != 0; }
};

// Makes the journal, unless there is one.
void begin(const Volume& v) {
    if (Journal(v, O_RDONLY)) return;
    const std::string path = journal_path(v), fresh = path + "." + std::to_string(getpid());
    const int fd = ::open(fresh.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return;
    u64 head[kFirst / 8] = {system_time_100ns()};
    const bool ok = ::write(fd, head, sizeof head) == static_cast<ssize_t>(sizeof head);
    ::close(fd);
    if (!ok || ::rename(fresh.c_str(), path.c_str()) != 0) ::unlink(fresh.c_str());
}

struct Entry {
    u64 file, parent;
    std::string path, name;  // the path is that of its directory
};
// What a handle to a volume keeps between two parts of the list.
struct Listing {
    std::vector<Entry> all;  // by number
};

void collect(const std::string& dir, u64 id, std::vector<Entry>& out) {
    DIR* d = opendir(dir.c_str());
    if (!d) return;
    std::vector<std::pair<std::string, u64>> below;
    const auto path = dir;
    while (dirent* e = readdir(d)) {
        const std::string name = e->d_name;
        if (name == "." || name == "..") continue;
        out.push_back({static_cast<u64>(e->d_ino), id, path, name});
        if (e->d_type == DT_DIR) below.emplace_back(dir + "/" + name, static_cast<u64>(e->d_ino));
    }
    closedir(d);
    for (auto& [at, ino] : below) collect(at, ino, out);
}

NTSTATUS finish(Call& c, u64 bytes) {
    complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, bytes);
    return st::SUCCESS;
}

template <class T>
NTSTATUS answer(Call& c, const T& what) {
    if (c.arg32(9) < sizeof what) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(c.arg(8)), &what, sizeof what);
    return finish(c, sizeof what);
}

// FSCTL_ENUM_USN_DATA {start, lowest and highest number of the last change[, versions]}: the files by their number, from start on.
// Out: where to go on, then the records.
NTSTATUS enumerate(Call& c, File& f, const Volume& v) {
    const u64 in = c.arg(6), out = c.arg(8);
    const u32 len = c.arg32(9);
    if (c.arg32(7) < 0x18 || len < 8) return st::INVALID_PARAMETER;
    const u64 from = *gp<u64>(in);
    std::lock_guard lk(f.mu);
    auto list = std::static_pointer_cast<Listing>(f.state);
    if (!list || !from) {
        list = std::make_shared<Listing>();
        struct stat sb;
        if (stat(v.host.c_str(), &sb) != 0) return errno_status(errno);
        list->all.push_back({static_cast<u64>(sb.st_ino), static_cast<u64>(sb.st_ino), v.host, "."});
        collect(v.host, static_cast<u64>(sb.st_ino), list->all);
        std::stable_sort(list->all.begin(), list->all.end(), [](const Entry& a, const Entry& b) { return a.file < b.file; });
        f.state = list;
        PN_INFO("[volume] %c: has %zu files", static_cast<char>(v.letter), list->all.size());
    }
    auto it = std::lower_bound(list->all.begin(), list->all.end(), from, [](const Entry& e, u64 n) { return e.file < n; });
    if (it == list->all.end()) {
        f.state = nullptr;
        return st::END_OF_FILE;
    }
    u32 at = 8;
    u64 next = 0;
    for (; it != list->all.end(); ++it) {
        const std::u16string name = widen(it->name);
        const u32 size = record_size(name.size());
        if (at + size > len) break;
        FileStat s{};
        next = it->file + 1;
        if (!file_stat(it->path + "/" + it->name, s)) continue;  // gone by now
        put_record(gp<u8>(out + at), it->file, it->parent, 0, 0, 0, s.attributes, name);
        at += size;
    }
    if (!next) return st::BUFFER_TOO_SMALL;
    *gp<u64>(out) = it == list->all.end() ? next : it->file;
    return finish(c, at);
}

struct Reading {
    u64 start;
    u32 reasons, only_closed;
    u64 timeout, wait_for, journal;
};

// From one change on, as many as fit. Out: the number of the next, then the records.
NTSTATUS read_changes(const Volume& v, const Reading& r, u64 out, u32 len, u64& bytes) {
    Journal j(v, O_RDONLY);
    if (!j) return kJournalNotActive;
    if (r.journal != j.id) return st::INVALID_PARAMETER;
    u64 at = r.start ? r.start : kFirst;
    if (at < kFirst) return kJournalEntryDeleted;
    if (at > j.next) return st::INVALID_PARAMETER;
    u32 used = 8;
    std::vector<u8> part(1 << 16);
    while (at < j.next) {
        const ssize_t n = pread(j.fd, part.data(), part.size(), static_cast<off_t>(at));
        if (n < static_cast<ssize_t>(kNameAt)) break;
        u32 done = 0;
        bool full = false;
        while (done + kNameAt <= static_cast<u32>(n)) {
            Record rec;
            std::memcpy(&rec, part.data() + done, kNameAt);
            if (rec.length < kNameAt || rec.length > part.size() || rec.usn != at + done) return kJournalEntryDeleted;
            if (done + rec.length > static_cast<u32>(n)) break;
            if (rec.reason & r.reasons) {
                if (used + rec.length > len) {
                    full = true;
                    break;
                }
                std::memcpy(gp<void>(out + used), part.data() + done, rec.length);
                used += rec.length;
            }
            done += rec.length;
        }
        at += done;
        if (full || !done) break;
    }
    *gp<u64>(out) = at;
    bytes = used;
    return st::SUCCESS;
}

}  // namespace

void journal_init(const std::string& root) {
    g_base = root + ".usn-";
    g_serial = root + ".serial";
}

const Volume* whole_volume(const File& f) {
    if (!f.whole) return nullptr;
    const Volume* v = volume_of(f.host_path);
    return v && !v->optical && v->host == f.host_path ? v : nullptr;
}

void journal(const std::string& host, u32 reason) {
    const Volume* v = volume_of(host);
    if (!v || v->optical || g_base.empty()) return;
    Journal j(*v, O_RDWR);
    if (!j) return;
    const size_t slash = host.rfind('/');
    if (slash == std::string::npos || host.size() <= v->host.size()) return;
    struct stat sb, up;
    if (lstat(host.c_str(), &sb) != 0 || stat(host.substr(0, slash).c_str(), &up) != 0) return;
    FileStat s{};
    file_stat(host, s);
    const std::u16string name = widen(host.substr(slash + 1));
    std::vector<u8> rec(record_size(name.size()));
    if (flock(j.fd, LOCK_EX) != 0) return;
    const off_t at = lseek(j.fd, 0, SEEK_END);
    if (at > kMost) {
        ::unlink(journal_path(*v).c_str());
    } else if (at >= kFirst) {
        put_record(rec.data(), static_cast<u64>(sb.st_ino), static_cast<u64>(up.st_ino), static_cast<u64>(at), system_time_100ns(),
                   reason | 0x80000000 /*USN_REASON_CLOSE*/, s.attributes, name);
        if (pwrite(j.fd, rec.data(), rec.size(), at) != static_cast<ssize_t>(rec.size())) [[maybe_unused]] int e = ftruncate(j.fd, at);
    }
    flock(j.fd, LOCK_UN);
}

NTSTATUS file_usn(Call& c, const std::shared_ptr<File>& f) {
    struct stat sb, up;
    FileStat s{};
    const size_t slash = f->host_path.rfind('/');
    if (slash == std::string::npos || lstat(f->host_path.c_str(), &sb) != 0 || !file_stat(f->host_path, s)) return st::OBJECT_NAME_NOT_FOUND;
    const Volume* v = volume_of(f->host_path);
    const bool top = v && v->host == f->host_path;
    const std::string dir = top ? f->host_path : f->host_path.substr(0, slash);
    if (stat(dir.c_str(), &up) != 0) return errno_status(errno);
    const std::u16string name = top ? u"." : widen(f->host_path.substr(slash + 1));
    const u32 size = record_size(name.size());
    if (c.arg32(9) < size) return st::BUFFER_TOO_SMALL;
    put_record(gp<u8>(c.arg(8)), static_cast<u64>(sb.st_ino), static_cast<u64>(up.st_ino), 0, 0, 0, s.attributes, name);
    return finish(c, size);
}

NTSTATUS volume_fsctl(Call& c, const std::shared_ptr<File>& f, const Volume& v) {
    const u64 in = c.arg(6);
    const u32 in_len = c.arg32(7);
    switch (c.arg32(5)) {
        case 0x90018: case 0x9001C: case 0x90020: case 0x90028:  // FSCTL_LOCK_, _UNLOCK_, _DISMOUNT_VOLUME, _IS_VOLUME_MOUNTED
            return finish(c, 0);
        case 0x90078:  // FSCTL_IS_VOLUME_DIRTY: Android looks after the disk. For administrators only.
            if (effective_token()->limited) return st::ACCESS_DENIED;
            if (c.arg32(9) < 4) return st::BUFFER_TOO_SMALL;
            *gp<u32>(c.arg(8)) = 0;
            return finish(c, 4);
        case 0x900E7:  // FSCTL_CREATE_USN_JOURNAL
            begin(v);
            return Journal(v, O_RDONLY) ? finish(c, 0) : st::ACCESS_DENIED;
        case 0x900F8:  // FSCTL_DELETE_USN_JOURNAL
            ::unlink(journal_path(v).c_str());
            return finish(c, 0);
        case 0x900F4: {  // FSCTL_QUERY_USN_JOURNAL. Windows' own drive always has one.
            begin(v);
            Journal j(v, O_RDONLY);
            if (!j) return kJournalNotActive;
            struct {
                u64 id, first, next, lowest, highest, most, step;
                u16 oldest, newest;
                u32 flags;
            } d{j.id, kFirst, j.next, kFirst, 0x7FFFFFFFFFFF0000, u64(kMost), 1 << 20, 2, 2, 0};
            const u32 n = c.arg32(9) >= sizeof d ? sizeof d : 0x38;
            if (c.arg32(9) < n) return st::BUFFER_TOO_SMALL;
            std::memcpy(gp<void>(c.arg(8)), &d, n);
            return finish(c, n);
        }
        case 0x900B3: return enumerate(c, *f, v);
        case 0x900BB: {  // FSCTL_READ_USN_JOURNAL
            if (in_len < sizeof(Reading) || c.arg32(9) < 8) return st::INVALID_PARAMETER;
            const Reading r = *gp<Reading>(in);
            const u64 out = c.arg(8);
            const u32 len = c.arg32(9);
            u64 bytes = 0;
            const NTSTATUS s = read_changes(v, r, out, len, bytes);
            if (!nt_success(s)) return s;
            if (bytes > 8 || !r.wait_for) return finish(c, bytes);
            // Wait until something changes: the journal is a file of the host, which says so.
            if (!f->sock) {
                const int fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
                if (fd < 0 || inotify_add_watch(fd, journal_path(v).c_str(), IN_MODIFY | IN_DELETE_SELF | IN_ATTRIB) < 0) {
                    if (fd >= 0) ::close(fd);
                    return finish(c, bytes);
                }
                attach_watch(*f, fd);
            }
            return submit_io(c, f, POLLIN, [w = std::weak_ptr<File>(f), &v, r, out, len](NTSTATUS& rs, u64& info, NTSTATUS end) {
                if (end) return rs = end, true;
                if (auto file = w.lock()) drain_watch(*file);
                rs = read_changes(v, r, out, len, info);
                return !nt_success(rs) || info > 8;
            });
        }
        case 0x90064: {  // FSCTL_GET_NTFS_VOLUME_DATA
            struct statvfs sv {};
            statvfs(v.host.c_str(), &sv);
            const u64 total = u64(sv.f_blocks) * sv.f_frsize / 4096, free = u64(sv.f_bavail) * sv.f_frsize / 4096;
            const struct {
                u64 serial, sectors, clusters, free, reserved;
                u32 sector, cluster, record, clusters_a_record;
                u64 table_length, table_at, table2_at, zone_from, zone_to;
            } d{0x504E5431ull + (v.letter != u'C' ? v.number : 0), total * 8, total, free, 0, 512, 4096, 1024, 0,
                u64(sv.f_files - sv.f_ffree) * 1024, 0xC0000, 2, 0xC0000, 0xC0000};
            return answer(c, d);
        }
    }
    return st::INVALID_DEVICE_REQUEST;
}

// The disk's serial number: any, but the same as long as this Windows is installed. Programs know the computer by it.
std::string disk_serial() {
    char s[17] = {};
    for (int i = 0; i < 100; ++i) {
        const int fd = ::open(g_serial.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0) break;
        flock(fd, LOCK_EX);  // only one makes it
        ssize_t n = pread(fd, s, 16, 0);
        if (n != 16) {
            u64 r = 0;
            if (getrandom(&r, sizeof r, 0) == sizeof r) std::snprintf(s, sizeof s, "%016llX", static_cast<unsigned long long>(r));
            n = pwrite(fd, s, 16, 0);
        }
        ::close(fd);
        if (n == 16) return s;
    }
    return "0000000000000001";
}

namespace {

// What an ATA disk says of itself, 512 bytes; its texts have the two letters of each word the other way round.
void identify(u8* d, u64 bytes) {
    std::memset(d, 0, 512);
    auto text = [&](size_t word, size_t words, std::string s) {
        s.resize(words * 2, ' ');
        for (size_t i = 0; i < s.size(); ++i) d[word * 2 + (i ^ 1)] = static_cast<u8>(s[i]);
    };
    auto word = [&](size_t at, u64 v, size_t words) { std::memcpy(d + at * 2, &v, words * 2); };
    const u64 sectors = bytes / 512;
    word(0, 0x40, 1);
    word(1, 16383, 1);
    word(3, 16, 1);
    word(6, 63, 1);
    text(10, 10, disk_serial());
    text(23, 4, "1.0");
    text(27, 20, "Android Storage");
    word(49, 0x300, 1);
    word(60, std::min<u64>(sectors, 0xFFFFFFF), 2);
    word(83, 0x4400, 1);
    word(86, 0x400, 1);
    word(100, sectors, 4);
    word(217, 1, 1);  // it does not turn
}

}  // namespace

NTSTATUS volume_ioctl(Call& c, const std::shared_ptr<File>& f, const Volume& v) {
    struct statvfs sv {};
    statvfs(v.host.c_str(), &sv);
    const u64 bytes = u64(sv.f_blocks) * sv.f_frsize;
    switch (c.arg32(5)) {
        case 0x2D1080: {  // IOCTL_STORAGE_GET_DEVICE_NUMBER {FILE_DEVICE_DISK, disk, partition}
            const u32 d[3] = {7, 0, f->disk ? 0 : v.number};
            return answer(c, d);
        }
        case 0x7405C: return answer(c, bytes);  // IOCTL_DISK_GET_LENGTH_INFO
        case 0x560000: {  // IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS {number, {disk, from, length}[]}
            const u64 d[4] = {1, 0, 1 << 20, bytes};
            return answer(c, d);
        }
        case 0x70000: {  // IOCTL_DISK_GET_DRIVE_GEOMETRY {cylinders, FixedMedia, tracks, sectors, bytes a sector}
            const struct {
                u64 cylinders;
                u32 media, tracks, sectors, sector;
            } d{bytes / (255 * 63 * 512), 12, 255, 63, 512};
            return answer(c, d);
        }
        case 0x700A0: {  // IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: the same, and the length
            const struct {
                u64 cylinders;
                u32 media, tracks, sectors, sector;
                u64 length;
            } d{bytes / (255 * 63 * 512), 12, 255, 63, 512, bytes};
            return answer(c, d);
        }
        case 0x74080: {  // SMART_GET_VERSION {version, revision, 0, disks, capabilities: identify and SMART, 0[4]}
            if (!f->disk) return st::INVALID_DEVICE_REQUEST;
            const u32 d[6] = {1 << 24 | 1 << 8 | 1, 1 | 4};
            return answer(c, d);
        }
        case 0x7C088: {  // SMART_RCV_DRIVE_DATA {size, registers {.., command@6 of 8}, ..} -> {size, status[12], 512 bytes}
            if (!f->disk) return st::INVALID_DEVICE_REQUEST;
            if (c.arg32(7) < 12 || *gp<u8>(c.arg(6) + 10) != 0xEC) return st::INVALID_PARAMETER;  // only what it is
            u8 d[16 + 512] = {};
            const u32 n = 512;
            std::memcpy(d, &n, 4);
            identify(d + 16, bytes);
            return answer(c, d);
        }
        case 0x70024: case 0x2D4800: case 0x2D0800: case 0x74800: return finish(c, 0);  // is it writable, is it there
        case 0x2D1400: {  // IOCTL_STORAGE_QUERY_PROPERTY {property, query type}
            if (c.arg32(7) < 8) return st::INVALID_PARAMETER;
            const u32 what = *gp<u32>(c.arg(6)), type = *gp<u32>(c.arg(6) + 4);
            const bool known = what == 0 || what == 7;
            if (type == 1) return known ? finish(c, 0) : st::INVALID_DEVICE_REQUEST;  // PropertyExistsQuery
            if (what == 7) {  // StorageDeviceSeekPenaltyProperty: none, it is flash memory
                const u32 d[3] = {12, 12, 0};
                return answer(c, d);
            }
            if (what == 0) {  // StorageDeviceProperty: STORAGE_DEVICE_DESCRIPTOR
                u8 d[0x50] = {};
                const u32 head[] = {0x28, sizeof d, 0, 0x28, 0x30, 0, 0x38, 17 /*BusTypeNvme*/, 0};
                const std::string serial = disk_serial();
                std::memcpy(d + 0x38, serial.data(), std::min<size_t>(serial.size(), 0x17));
                std::memcpy(d, head, sizeof head);
                std::memcpy(d + 0x28, "Android", 8);
                std::memcpy(d + 0x30, "Storage", 8);
                const u32 n = std::min<u32>(c.arg32(9), sizeof d);
                if (n < 8) return st::BUFFER_TOO_SMALL;
                std::memcpy(gp<void>(c.arg(8)), d, n);
                return finish(c, n);
            }
            return st::INVALID_DEVICE_REQUEST;
        }
    }
    return st::INVALID_DEVICE_REQUEST;
}

}  // namespace pn
