// Who may open a file, and what a new one gets.
//  - The descriptor of a file is, in this order: what a program gave it, kept in an extended attribute of the host's; what the
//    image has for its path, in security.bin beside the drive; what its directory passes on. A new file gets an attribute if
//    its rights are others than would be found like that (the host needs a disk block for each, and three times as long to make
//    the file), and a new directory always.
//  - security.bin is made by w10m-image (packed.rs) and mapped by every process. Without it nothing is known and nothing is
//    checked, as in the kernels up to 0.5.
//  - POCKETNT_FILES=off|log|on: nothing is looked at, refusals are only written to the log, or they count. Without it they count
//    for apps that would change something in C:\Windows or C:\Programs, from where Windows and our own service take what they run.
//  - Up to 0.5 the kernel told programs that Everyone may do everything. They read that, added to it and wrote it back, and what
//    they would have written otherwise is lost: apps would be refused their own directories. A drive that was ever started like
//    that, by such a kernel or without security.bin, is not checked until it is made anew. The others have a mark on their root.
//  - Ours alone open files past all this: programs that Windows starts, the hives, the registry's journal.
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>

#include "../file.hpp"
#include "../fs.hpp"
#include "../log.hpp"
#include "descriptor.hpp"
#include "security.hpp"

namespace pn {

namespace {

constexpr char kSecurity[] = "user.nt.security";
constexpr char kMark[] = "user.nt.rights";  // on the root: programs on this drive were always told what is true
constexpr size_t kMax = 3000;  // what the host keeps with the file at most
constexpr u32 kListDirectory = 0x1, kAddFile = 0x2, kAddDirectory = 0x4, kDeleteChild = 0x40, kReadAttributes = 0x80;
// The rights with which something changes: also FILE_WRITE_EA and FILE_WRITE_ATTRIBUTES.
constexpr u32 kChanges = kAddFile | kAddDirectory | 0x10 | kDeleteChild | 0x100 | kDelete | kWriteDac | kWriteOwner | kSystemSecurity;

enum class Mode { Off, Log, Apps, On };

Mode mode() {
    static const Mode m = [] {
        const char* v = std::getenv("POCKETNT_FILES");
        return !v ? Mode::Apps : !std::strcmp(v, "on") ? Mode::On : !std::strcmp(v, "off") ? Mode::Off : Mode::Log;
    }();
    return m;
}

// ---- security.bin ----

struct Head {
    char magic[8];
    u32 version, count;
    u8 made_from[32];  // the SHA-256 of security.tsv
};

struct Table {
    const u8* at = nullptr;
    size_t size = 0;
    u32 count = 0;
    std::string wrong;  // why there is none

    std::string find(u64 hash) const {
        auto* hashes = reinterpret_cast<const u64*>(at + sizeof(Head));
        auto* offsets = reinterpret_cast<const u32*>(hashes + count);
        const u64* h = std::lower_bound(hashes, hashes + count, hash);
        if (h == hashes + count || *h != hash) return {};
        const u32 offset = offsets[h - hashes];
        if (offset + 20ull > size) return {};
        // The parts follow each other, and so do the descriptors: the last part ends it.
        const u8* sd = at + offset;
        u32 parts[4], end = 20;
        std::memcpy(parts, sd + 4, 16);
        for (int i = 0; i < 4; ++i) {
            if (!parts[i] || offset + parts[i] + 8ull > size) continue;
            u16 list;
            std::memcpy(&list, sd + parts[i] + 2, 2);
            end = std::max(end, parts[i] + (i < 2 ? 8u + 4u * sd[parts[i] + 1] : list));
        }
        return offset + u64(end) > size ? std::string() : std::string(reinterpret_cast<const char*>(sd), end);
    }
};

const Table& table() {
    static const Table t = [] {
        Table t;
        const std::string path = fs_root().substr(0, fs_root().find_last_of('/')) + "/security.bin";
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        struct stat sb {};
        if (fd < 0 || fstat(fd, &sb) != 0) {
            t.wrong = path + ": " + std::strerror(errno);
            if (fd >= 0) ::close(fd);
            return t;
        }
        void* p = static_cast<size_t>(sb.st_size) >= sizeof(Head) ? mmap(nullptr, static_cast<size_t>(sb.st_size), PROT_READ, MAP_SHARED, fd, 0) : MAP_FAILED;
        ::close(fd);
        const auto* head = static_cast<const Head*>(p);
        if (p == MAP_FAILED || std::memcmp(head->magic, "PNTFILES", 8)) t.wrong = path + " is something else";
        else if (head->version != 1) t.wrong = path + " has version " + std::to_string(head->version) + ", this kernel knows 1";
        else if (sizeof(Head) + 12ull * head->count > static_cast<size_t>(sb.st_size)) t.wrong = path + " is cut off";
        else if (getxattr(fs_root().c_str(), kMark, nullptr, 0) < 0) t.wrong = "this drive was started without them before";
        if (!t.wrong.empty()) {
            if (p != MAP_FAILED) munmap(p, static_cast<size_t>(sb.st_size));
            return t;
        }
        t.at = static_cast<const u8*>(p), t.size = static_cast<size_t>(sb.st_size), t.count = head->count;
        return t;
    }();
    return t;
}

bool known() { return mode() != Mode::Off && table().at; }

// The path on drive C:, "" for its root. Everything that Windows sees of the host's files is below that.
bool on_drive(const std::string& host, std::string& path) {
    const std::string& root = fs_root();
    if (host.compare(0, root.size(), root) || (host.size() > root.size() && host[root.size()] != '/')) return false;
    path = host.substr(std::min(host.size(), root.size() + 1));
    while (!path.empty() && path.back() == '/') path.pop_back();
    return true;
}

bool holds_programs(const std::string& host) {
    std::string path;
    if (!on_drive(host, path)) return false;
    const std::string first = path.substr(0, path.find('/'));
    return !strcasecmp(first.c_str(), "Windows") || !strcasecmp(first.c_str(), "Programs");
}

// Which rights the caller does not get if the descriptor does not give them.
u32 kept_from(const std::string& host) {
    if (mode() == Mode::On) return ~0u;
    return mode() == Mode::Apps && holds_programs(host) && !apps_asking().empty() ? kChanges : 0;
}

u64 hash_of(const std::string& path) {  // FNV-1a, small letters
    u64 h = 0xCBF29CE484222325;
    for (char c : path) h = (h ^ static_cast<u8>(c >= 'A' && c <= 'Z' ? c + 32 : c)) * 0x100000001B3;
    return h;
}

std::string parent_of(const std::string& host) {
    size_t end = host.size();
    while (end && host[end - 1] == '/') --end;
    end = host.rfind('/', end ? end - 1 : 0);
    return end == std::string::npos ? std::string() : host.substr(0, end);
}

std::string own_security(const std::string& host) {
    char b[kMax];
    const ssize_t n = getxattr(host.c_str(), kSecurity, b, sizeof b);
    return n < 20 ? std::string() : std::string(b, static_cast<size_t>(n));
}

// False only where it counts: a program must not believe that a file is closed to others when it is not.
bool keep(const std::string& host, const std::string& sd) {
    auto set = [&] { return errno = E2BIG, sd.size() <= kMax && setxattr(host.c_str(), kSecurity, sd.data(), sd.size(), 0) == 0; };
    struct stat sb;
    // The host refuses it for a file that nobody may write to. Some of the image are such.
    if (set()) return true;
    if (errno == EACCES && stat(host.c_str(), &sb) == 0 && !(sb.st_mode & S_IWUSR) && chmod(host.c_str(), (sb.st_mode & 07777) | S_IWUSR) == 0) {
        const bool done = set();
        chmod(host.c_str(), sb.st_mode & 07777);
        if (done) return true;
    }
    PN_INFO("[files] the security descriptor of %s is not kept (%zu bytes): %s", host.c_str(), sd.size(), std::strerror(errno));
    return !known();
}

// Where nothing is passed on, and nobody is known whose list it could have: SYSTEM and the administrators.
void complete(Descriptor& d) {
    const Sid system(5, {18}), admins(5, {32, 544});
    if (d.owner.empty()) d.owner = bytes_of(system);
    if (d.group.empty()) d.group = d.owner;
    if (d.dacl.empty()) d.dacl = list_of({{0, generic_of(ObjType::File)[3], system}, {0, generic_of(ObjType::File)[3], admins}});
    d.control |= kDaclPresent;
}

// What a directory passes on to a file that has nothing of its own. Its maker is not known; it counts as the directory's owner's.
std::string passed_on(const std::string& from, bool directory) {
    // It depends on nothing else, and most files are in directories with the same few lists.
    static std::mutex m;
    static std::unordered_map<std::string, std::string> before[2];
    {
        std::lock_guard lk(m);
        if (auto it = before[directory].find(from); it != before[directory].end()) return it->second;
    }
    const Descriptor in = read_text(from);
    Descriptor d;
    d.owner = in.owner, d.group = in.group;
    d.dacl = inherited_dacl(in, d.owner, d.group, directory, generic_of(ObjType::File));
    d.sacl = inherited_label(in, directory);
    if (!d.dacl.empty()) d.control = kDaclInherited;
    complete(d);
    std::string sd = write_descriptor(d);
    std::lock_guard lk(m);
    if (before[directory].size() >= 200) before[directory].clear();
    before[directory].emplace(from, sd);
    return sd;
}

// Rights that do not come from the list: those of privileges, and what the directory allows with everything in it (ntfs.sys af2a8).
u32 besides(const std::string& host, const std::string& sd, u32 asked, u32 missing, const Token& who, bool backup) {
    const u32* all = generic_of(ObjType::File);
    u32 r = 0;
    if (who.enabled >> 9 & 1) r |= kWriteOwner;      // SeTakeOwnershipPrivilege
    if (who.enabled >> 8 & 1) r |= kSystemSecurity;  // SeSecurityPrivilege
    if (backup && who.enabled >> 17 & 1) r |= all[0] | all[2] | kSystemSecurity;                                         // SeBackupPrivilege
    if (backup && who.enabled >> 18 & 1) r |= all[1] | kDelete | kWriteDac | kWriteOwner | kSystemSecurity | kAddDirectory;  // SeRestorePrivilege
    if (missing & ~r & (kDelete | kReadAttributes)) {
        // Not if the program is of too low a level for that file (SeShouldCheckForAccessRightsFromParent).
        Descriptor label;
        label.sacl = read_text(sd).sacl;
        if (asked & ~allowed_access(reinterpret_cast<u64>(write_descriptor(label).data()), who, all)) return r;
        const std::string in = file_security(parent_of(host), true);
        const u32 there = in.empty() ? 0 : allowed_access(reinterpret_cast<u64>(in.data()), who, all);
        if (there & kDeleteChild) r |= kDelete;
        if (there & kListDirectory) r |= kReadAttributes;
    }
    return r;
}

}  // namespace

// The app looks for the line in capitals: it does not change.
void files_init(bool say) {
    // As the image has it: nobody has changed the registry yet.
    const std::string registry = path_on_c(u"\\Windows\\System32\\config") + "/POCKETNT.";
    if (access((registry + "JOURNAL").c_str(), F_OK) && access((registry + "INDEX").c_str(), F_OK)) setxattr(fs_root().c_str(), kMark, "", 0, 0);
    if (!known()) removexattr(fs_root().c_str(), kMark);
    if (!say) return;
    if (mode() == Mode::Off) logf("[files] the rights of files are switched off");
    else if (!table().at) logf("[files] THE RIGHTS OF FILES ARE NOT KNOWN: %s", table().wrong.c_str());
    else logf("[files] the rights of %u files of the image are known, refusals %s", table().count,
              mode() == Mode::On ? "count" : mode() == Mode::Apps ? "count for apps that change C:\\Windows or C:\\Programs, others are only logged" : "are only logged");
}

// Whether the image's descriptor says all, whatever the directory passes on. Most do.
static bool says_all(const std::string& sd) {
    if (sd.empty()) return false;
    u16 control;
    u32 who[2];
    std::memcpy(&control, &sd[2], 2), std::memcpy(who, &sd[4], 8);
    return control & kDaclProtected && who[0] && who[1];
}

// What a file has that no program gave a descriptor.
static std::string image_security(const std::string& host, const std::string& path, bool directory) {
    const std::string from = table().find(hash_of(path));
    if (says_all(from)) return from;
    const std::string in = path.empty() ? std::string() : file_security(parent_of(host), true);
    if (!from.empty()) {
        Descriptor d = read_text(from);
        if (d.owner.empty()) d.owner = bytes_of(Sid(5, {18}));  // SYSTEM
        if (d.group.empty()) d.group = d.owner;
        // A list that is not protected goes on with what the directory passes on: UnistoreSvc, which runs as the user, may write to
        // its own directory only by that, and some lists have nothing else (Windows\SystemApps).
        if (!(d.control & kDaclProtected) && !in.empty())
            d.dacl = with_inherited(d.dacl, inherited_dacl(read_text(in), d.owner, d.group, directory, generic_of(ObjType::File)));
        return write_descriptor(d);
    }
    return in.empty() ? in : passed_on(in, directory);
}

std::string file_security(const std::string& host, bool directory) {
    std::string path, own = own_security(host);
    return !own.empty() || !known() || !on_drive(host, path) ? own : image_security(host, path, directory);
}

NTSTATUS may_open_file(const std::string& host, bool directory, u32& access, u32 needs, bool backup) {
    if (!known()) return st::SUCCESS;
    const u32* generic = generic_of(ObjType::File);
    u32 asked = generic_rights(access, generic) | needs;
    const bool maximum = asked & kMaximum;
    asked &= ~kMaximum;
    const auto who = effective_token();
    const u32 kept = kept_from(host);
    std::string why;
    u32 allowed = 0;
    NTSTATUS s = st::SUCCESS;
    if (asked && only_identifies()) {  // before any list is looked at
        why = ", which may only be asked about";
        s = st::BAD_IMPERSONATION_LEVEL;
    } else {
        const std::string sd = file_security(host, directory);
        if (sd.empty()) return st::SUCCESS;
        allowed = allowed_access(reinterpret_cast<u64>(sd.data()), *who, generic);
        if (const u32 missing = maximum ? ~allowed : asked & ~allowed) allowed |= besides(host, sd, asked, missing, *who, backup);
        if (asked & ~allowed || (maximum && !(asked | (allowed & generic[3])))) {
            char what[48];
            std::snprintf(what, sizeof what, ": asked %x, allowed %x; ", asked, allowed & generic[3]);
            why = what + text_of(sd);
            s = asked & ~allowed & kSystemSecurity ? st::PRIVILEGE_NOT_HELD : st::ACCESS_DENIED;
        }
    }
    if (!nt_success(s)) {
        const bool no = mode() == Mode::On || asked & ~allowed & kept;
        const auto i = identity_of(*who);
        if (std::string line = i->user.text() + (i->package ? " in an app container" : "") + " gets " + (no ? "no" : "a") + " handle to the " +
                               (directory ? "directory " : "file ") + host + why; is_new(line))
            PN_LISTED("[files] %s", line.c_str());
        if (no) return s;
    }
    if (kept) access = maximum ? (asked & ~needs) | ((allowed | ~kept) & generic[3]) : asked & ~(needs & ~generic_rights(access, generic));
    return st::SUCCESS;
}

bool closed_to_apps(const std::string& host, bool directory, u32 needs) {
    if (!known() || mode() < Mode::Apps || !holds_programs(host) || apps_asking().empty()) return false;
    u32 none = 0;
    return !nt_success(may_open_file(host, directory, none, needs));
}

NTSTATUS may_own_file(const std::string& host, u64 sd) {
    if (!known()) return st::SUCCESS;
    const std::string line = foreign_owner(sd, *effective_token());
    if (line.empty()) return st::SUCCESS;
    if (is_new(line + host)) PN_LISTED("[files] %s of %s: %s", line.c_str(), host.c_str(), mode() == Mode::On ? "refused" : "allowed");
    return mode() == Mode::On ? st::INVALID_OWNER : st::SUCCESS;
}

NTSTATUS may_make_file(const std::string& host, bool directory, u64 sd) {
    u32 access = directory ? kAddDirectory : kAddFile;
    const NTSTATUS s = may_open_file(parent_of(host), true, access);
    return nt_success(s) ? may_own_file(host, sd) : s;
}

// Calls f(path on the host, whether it is a directory) for what is in a directory, until that says false.
template <typename F>
static bool each_in(const std::string& host, F f) {
    DIR* d = opendir(host.c_str());
    if (!d) return true;
    bool done = true;
    while (dirent* e = done ? readdir(d) : nullptr) {
        const std::string name = e->d_name;
        struct stat sb;
        if (name != "." && name != ".." && lstat((host + "/" + name).c_str(), &sb) == 0 && !S_ISLNK(sb.st_mode)) done = f(host + "/" + name, S_ISDIR(sb.st_mode));
    }
    closedir(d);
    return done;
}

// all: also what does not depend on the directory.
static bool write_down(const std::string& host, bool directory, bool all) {
    std::string path;
    if (!own_security(host).empty() || (!all && on_drive(host, path) && says_all(table().find(hash_of(path))))) return true;
    const std::string sd = file_security(host, directory);
    return sd.empty() || keep(host, sd);
}

// What the image has for a path holds only there: the files below a directory that gets another name take it along.
static bool write_down_below(const std::string& host) {
    return each_in(host, [](const std::string& at, bool directory) {
        std::string path;
        if (on_drive(at, path) && !table().find(hash_of(path)).empty() && !write_down(at, directory, true)) return false;
        return !directory || write_down_below(at);
    });
}

bool may_use_file(const std::string& host, bool directory, u32 access, u32 needs, const char* what) {
    if (!known()) return true;
    if (closed_to_apps(host, directory, needs)) return false;
    const u32 has = generic_rights(access, generic_of(ObjType::File));
    if (!(needs & ~has) || access & kMaximum) return true;
    char line[64];
    std::snprintf(line, sizeof line, "a handle with %x is no good for %s ", has, what);
    if (is_new(line + host)) PN_LISTED("[files] %s%s", line, host.c_str());
    return mode() != Mode::On;
}

bool secure_file(const std::string& host, bool directory, u64 sd) {
    const std::string in = known() ? file_security(parent_of(host), true) : std::string();
    if (in.empty()) {  // only what the program says is kept
        return !sd || set_file_security(host, directory, sd, kOwner | kGroup | kDacl);
    }
    const Descriptor given = sd ? read_descriptor(sd) : Descriptor();
    Descriptor d = assigned(given, *effective_token(), read_text(in), directory, generic_of(ObjType::File));
    if (!(given.control & kDaclPresent) && d.dacl.size() > 9 && d.dacl[9] & 0x10) d.control |= kDaclInherited;
    const std::string own = write_descriptor(d);
    std::string path;
    return (!directory && on_drive(host, path) && image_security(host, path, false) == own) || keep(host, own);
}

bool set_file_security(const std::string& host, bool directory, u64 sd, u32 what) {
    // The files in a directory have the rights that it passed on when they were made. Those that nobody has written down are
    // written down before the directory passes on others.
    if (directory && known() && what & (kOwner | kGroup | kDacl | kLabel) &&
        !each_in(host, [](const std::string& at, bool d) { return write_down(at, d, false); }))
        return false;
    return keep(host, write_descriptor(changed(read_text(file_security(host, directory)), sd, what)));
}

bool take_file_security_along(const std::string& host, bool directory) {
    return (!directory || !known() || write_down_below(host)) && write_down(host, directory, true);
}

}  // namespace pn
