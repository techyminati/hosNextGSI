// Security descriptors.
//  - Files: rights.cpp. Keys keep theirs in the registry, and nothing is enforced but what may_change_key() says.
//  - Events, mutants, semaphores, sections, jobs, processes, threads, ports, directories, tokens: the descriptor stays with the
//    object (Object::security, in its cell once other processes know it), and who opens one by its name or number has to be
//    allowed to. The directories that the kernel makes itself have none, and a thread's token is not asked for its own.
#include <cstring>
#include <string>

#include "../dcomp/driver.hpp"
#include "../file.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "../thread.hpp"
#include "descriptor.hpp"
#include "security.hpp"
#include "token.hpp"

namespace pn {

namespace {

// A file on the disk, or null.
std::shared_ptr<File> file_on_disk(const std::shared_ptr<Object>& o) {
    auto f = o->type == ObjType::File ? std::static_pointer_cast<File>(o) : nullptr;
    return f && !f->host_path.empty() ? f : nullptr;
}

}  // namespace

// The descriptor of a new key: what the creator asks for; for the rest its own owner and group, and what the parent
// passes on, or else the list that the creator's token has for such cases. Nothing: the owner they ask for is not theirs.
std::optional<std::string> new_key_security(u64 given_sd, const std::string& parent) {
    if (!nt_success(may_own(given_sd, u"a new key"))) return std::nullopt;
    Descriptor d, given = given_sd ? read_descriptor(given_sd) : Descriptor();
    auto who = identity_of(*effective_token());
    d.owner = given.owner.empty() ? bytes_of(who->owner ? who->owner : who->user) : given.owner;
    d.group = given.group.empty() ? bytes_of(who->primary_group ? who->primary_group : who->user) : given.group;
    if (given.control & kDaclPresent) {
        d.dacl = given.dacl;
        d.control = given.control;
        return write_descriptor(d, kOwner | kGroup | kDacl);
    }
    if (std::string from = parent.empty() ? std::string() : inherited_dacl(read_text(parent), d.owner, d.group, true, generic_of(ObjType::Key)); !from.empty()) {
        d.dacl = from;
        d.control = kDaclPresent | kDaclInherited;
    } else if (!who->default_dacl.empty()) {
        d.dacl = who->default_dacl;
        d.control = kDaclPresent;
    } else {
        d.dacl = default_descriptor().dacl;
        d.control = kDaclPresent;
    }
    return write_descriptor(d, kOwner | kGroup | kDacl);
}

// ---- objects that only the kernel has ----

namespace {

bool keeps(ObjType t) {
    switch (t) {
        case ObjType::Event: case ObjType::Mutant: case ObjType::Semaphore: case ObjType::Section: case ObjType::Job: case ObjType::KeyedEvent:
        case ObjType::Process: case ObjType::Thread: case ObjType::Port: case ObjType::Directory: case ObjType::Token: return true;
        default: return false;
    }
}

// A thread has the descriptor of its process: with a single one for both the same programs get in.
const Object& bearer(const Object& o) {
    if (o.type != ObjType::Thread) return o;
    auto& t = static_cast<const Thread&>(o);
    return t.remote ? static_cast<const Object&>(*t.remote) : process();
}

// Of a token that a process runs with: where the descriptor is.
ke::Cell* process_of(const Object& o) {
    const Object* p = o.type == ObjType::Token ? static_cast<const Token&>(o).process.get() : nullptr;
    return p ? p->cell : nullptr;
}

// smss.exe makes "\\RPC Control" with this. The ports of the services have no descriptors of their own, but what this passes on:
// everyone may connect. (Everyone, restricted ones, administrators; the same for what is made in it, and there the maker, too.)
const std::string& rpc_control() {
    static const std::string sd = [] {
        const Sid everyone(1, {0}), restricted(5, {12}), admins(5, {32, 544}), maker(3, {0}), low(16, {0x1000});
        constexpr u32 kAll = 0x10000000, kUse = 0xE0000000;  // GENERIC_ALL; GENERIC_READ, _WRITE, _EXECUTE
        constexpr u8 kPassedOn = 0xB;                        // to objects and directories, not for the directory itself
        Descriptor d;
        d.owner = d.group = bytes_of(Sid(5, {18}));
        d.dacl = list_of({{0, kUse, everyone}, {0, kUse, restricted}, {0, kAll, admins}, {kPassedOn, kUse, everyone},
                       {kPassedOn, kUse, restricted}, {kPassedOn, kAll, admins}, {kPassedOn, kAll, maker}});
        d.sacl = list_of({{0, 1, low}}, 0x11);  // SYSTEM_MANDATORY_LABEL_ACE: programs of a low level may make ports, too
        d.control = kDaclPresent;
        map_generic(d.dacl, generic_of(ObjType::Directory));
        return write_descriptor(d, kAllParts);
    }();
    return sd;
}

std::string directory_security(const std::u16string& path) {
    std::string sd = ke::directory_security(path);
    return sd.empty() && path == u"\\RPC Control" ? rpc_control() : sd;
}

std::string security_of(const Object& object) {
    const Object& o = bearer(object);
    if (o.type == ObjType::Directory && !o.name.empty()) return directory_security(o.name);
    ke::Guard g;
    if (ke::Cell* p = process_of(o)) return std::string(p->token_security.data(), p->token_security.size());
    return o.cell ? std::string(o.cell->security.data(), o.cell->security.size()) : o.security;
}

void keep(Object& o, const std::string& sd) {
    if (o.type == ObjType::Directory && !o.name.empty()) return ke::set_directory_security(o.name, sd);
    ke::Guard g;
    if (ke::Cell* p = process_of(o)) p->token_security.assign(sd.data(), sd.size());
    else if (o.cell) o.cell->security.assign(sd.data(), sd.size());
    else o.security = sd;
}

// SeDebugPrivilege opens every process, and SeTakeOwnershipPrivilege lets one become the owner of anything.
u32 by_privilege(const Object& o, const Token& who) {
    u32 r = 0;
    if ((o.type == ObjType::Process || o.type == ObjType::Thread) && who.enabled >> 20 & 1) r |= generic_of(o.type)[3];
    if (who.enabled >> 9 & 1) r |= kWriteOwner;
    if (who.enabled >> 8 & 1) r |= kSystemSecurity;
    return r;
}

// POCKETNT_SECURITY=log: whoever may not open an object may do so all the same, and the log says so.
bool only_logs() {
    static const bool yes = [] { const char* v = ::getenv("POCKETNT_SECURITY"); return v && !std::strcmp(v, "log"); }();
    return yes;
}

}  // namespace

const u32* generic_of(ObjType t) {
    // ntoskrnl 1407747a0 and on
    static constexpr u32 kEvent[] = {0x20001, 0x20002, 0x120000, 0x1F0003}, kMutant[] = {0x20001, 0x20000, 0x120000, 0x1F0001},
                         kKeyedEvent[] = {0x20001, 0x20002, 0x20000, 0xF0003}, kIoCompletion[] = {0x20001, 0x20002, 0x120001, 0x1F0003},
                         kLink[] = {0x20001, 0x20000, 0x20001, 0xF0001}, kDirectory[] = {0x20003, 0x2000C, 0x20003, 0xF000F},
                         kToken[] = {0x2001A, 0x201E0, 0x20005, 0xF01FF}, kProcess[] = {0x20410, 0x20BEA, 0x121001, 0x1FFFFF},
                         kThread[] = {0x20048, 0x20437, 0x121800, 0x1FFFFF}, kJob[] = {0x20004, 0x2000B, 0x120000, 0x1F003F},
                         kFile[] = {0x120089, 0x120116, 0x1200A0, 0x1F01FF}, kKey[] = {0x20019, 0x20006, 0x20019, 0xF003F},
                         kPort[] = {0x20001, 0x10001, 0, 0x1F0001}, kOther[] = {0x20000, 0x20000, 0x20000, 0x1F0000};
    switch (t) {
        case ObjType::Event: case ObjType::Semaphore: case ObjType::Timer: return kEvent;
        case ObjType::Mutant: return kMutant;
        case ObjType::KeyedEvent: return kKeyedEvent;
        case ObjType::IoCompletion: return kIoCompletion;
        case ObjType::SymbolicLink: return kLink;
        case ObjType::Directory: return kDirectory;
        case ObjType::Section: return kSectionRights;
        case ObjType::Token: return kToken;
        case ObjType::Process: return kProcess;
        case ObjType::Thread: return kThread;
        case ObjType::Job: return kJob;
        case ObjType::Port: return kPort;
        case ObjType::File: return kFile;
        case ObjType::Key: return kKey;
        default: return kOther;
    }
}

static std::u16string directory_of(const std::u16string& path) {
    const size_t end = path.rfind(u'\\');
    return end == std::u16string::npos ? std::u16string() : path.substr(0, end ? end : 1);
}

void secure(Object& o, u64 sd, bool always, const Token& maker, const std::u16string& path) {
    if (!keeps(o.type) || (!sd && !always)) return;
    const std::string in = path.empty() ? std::string() : directory_security(directory_of(path));
    keep(o, write_descriptor(assigned(sd ? read_descriptor(sd) : Descriptor(), maker, in.empty() ? Descriptor() : read_text(in),
                                      o.type == ObjType::Directory, generic_of(o.type))));
}

u32 rights_of_maker(ObjType t, u32 access) {
    const u32 all = generic_of(t)[3], a = generic_rights(access, generic_of(t));
    return a & kMaximum ? (a & ~kMaximum) | all : a;
}

static NTSTATUS check(const Object& o, u32 had, u32& access) {
    const u32* generic = generic_of(o.type);
    u32 asked = generic_rights(access, generic);
    const bool maximum = asked & kMaximum;
    asked &= ~kMaximum;
    if (asked && only_identifies()) {  // ntoskrnl 1400a82c4: before it looks at any list
        const auto i = identity_of(*effective_token());
        if (std::string line = "somebody who may only ask about " + i->user.text() + " gets " + (only_logs() ? "a" : "no") + " handle to the " + type_name(o.type) +
                               " " + narrow(o.name); is_new(line))
            PN_INFO("[security] %s", line.c_str());
        if (!only_logs()) return st::BAD_IMPERSONATION_LEVEL;
    }
    std::string sd = keeps(o.type) ? security_of(o) : std::string();
    if (sd.empty()) {
        access = maximum ? asked | generic[3] : asked;
        return st::SUCCESS;
    }
    auto who = effective_token();
    const u32 allowed = allowed_access(reinterpret_cast<u64>(sd.data()), *who, generic) | by_privilege(o, *who) | had;
    if (const u32 missing = asked & ~allowed; missing || (maximum && !(asked | (allowed & generic[3])))) {
        auto name = [&] {
            const Object& of = o.type == ObjType::Token && static_cast<const Token&>(o).process ? *static_cast<const Token&>(o).process : o;
            const Object& b = bearer(of);
            return b.type == ObjType::Process ? static_cast<const Process&>(b).image_path : b.name;
        };
        const auto i = identity_of(*who);
        char what[32];
        std::snprintf(what, sizeof what, ": asked %x, allowed %x; ", asked, allowed & generic[3]);
        // Some ask again and again: every app does for the shell's counters (shcore.dll).
        if (std::string line = i->user.text() + (i->package ? " in an app container" : "") + " gets " + (only_logs() ? "a" : "no") + " handle to the " +
                               type_name(o.type) + " " + narrow(name()) + what + text_of(sd); is_new(line))
            PN_INFO("[security] %s", line.c_str());
        // Before any list is looked at (ntoskrnl 1400a9a54).
        if (!only_logs()) return missing & kSystemSecurity ? st::PRIVILEGE_NOT_HELD : st::ACCESS_DENIED;
    }
    access = maximum ? asked | (allowed & generic[3]) : asked;
    return st::SUCCESS;
}

NTSTATUS may_open(const Object& o, u32& access) { return check(o, 0, access); }
NTSTATUS may_connect(const ke::Cell& port) {
    Generic it(ObjType::Port);  // no handle to the port comes of this
    {
        ke::Guard g;
        it.name = win32k::str(port.name);
        it.security.assign(port.security.data(), port.security.size());
    }
    u32 access = 1;  // PORT_CONNECT
    return check(it, 0, access);
}
NTSTATUS may_add(const std::u16string& path, bool directory) {
    if (path.empty()) return st::SUCCESS;
    Generic in(ObjType::Directory);
    in.name = directory_of(path);
    u32 access = directory ? 8 : 4;  // DIRECTORY_CREATE_SUBDIRECTORY, DIRECTORY_CREATE_OBJECT
    return in.name.empty() ? st::SUCCESS : check(in, 0, access);
}
NTSTATUS may_own(u64 sd, const std::u16string& name) {
    const std::string line = foreign_owner(sd, *effective_token());
    if (line.empty()) return st::SUCCESS;
    if (is_new(line + narrow(name))) PN_INFO("[security] %s of %s: %s", line.c_str(), name.empty() ? "something" : narrow(name).c_str(), only_logs() ? "allowed" : "refused");
    return only_logs() ? st::SUCCESS : st::INVALID_OWNER;
}

// Where Windows keeps what the user has said to an app that wants the camera, the microphone, the place ..., and where
// whoever manages the phone has said something about the camera. Windows' services and brokers write there (RuntimeBroker.exe
// after the question to the user, SystemSettingsBroker.exe for Settings), none of them in an app container.
constexpr const char16_t* kAnswers[] = {u"\\REGISTRY\\USER\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\DeviceAccess",
                                        u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\DeviceAccess",
                                        u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\Camera"};

// Whether the path is that of the place (in which * is any name) or below it; with `above`, or on the way to it.
static bool leads_to(std::u16string_view path, std::u16string_view place, bool above) {
    while (!path.empty() && !place.empty()) {
        const std::u16string_view a = path.substr(1, path.find(u'\\', 1) - 1), b = place.substr(1, place.find(u'\\', 1) - 1);
        if (b != u"*" && upcase(std::u16string(a)) != upcase(std::u16string(b))) return false;
        path.remove_prefix(a.size() + 1), place.remove_prefix(b.size() + 1);
    }
    return place.empty() || above;
}

static NTSTATUS no_app_may(const std::vector<std::shared_ptr<const Identity>>& apps, const std::u16string& path, const char* what, NTSTATUS no) {
    const std::string line = "the app " + apps[0]->package.text() + " may not " + what + " " + narrow(path);
    if (is_new(line)) PN_INFO("[security] %s%s", line.c_str(), only_logs() ? ": allowed" : "");
    return only_logs() ? st::SUCCESS : no;
}
NTSTATUS may_change_key(const std::u16string& path, const char* what, bool above) {
    if (std::none_of(std::begin(kAnswers), std::end(kAnswers), [&](auto* place) { return leads_to(path, place, above); })) return st::SUCCESS;
    const auto apps = apps_asking();
    return apps.empty() ? st::SUCCESS : no_app_may(apps, path, what, st::ACCESS_DENIED);
}
NTSTATUS may_place_hive(const std::u16string& path, const char* what) {
    // Every program may have some of its own, beside each other in \REGISTRY\A. All else takes a privilege that no app has.
    constexpr std::u16string_view kOwn = u"\\REGISTRY\\A\\";
    if (upcase(path.substr(0, kOwn.size())) == kOwn && path.find(u'\\', kOwn.size()) == path.npos) return st::SUCCESS;
    const auto apps = apps_asking();
    return apps.empty() ? st::SUCCESS : no_app_may(apps, path, what, st::PRIVILEGE_NOT_HELD);
}
NTSTATUS may_read_input() {
    if (dcomp::window_manager()) return st::SUCCESS;  // which runs in an app container, too
    const auto apps = apps_asking();
    if (!apps.empty()) return no_app_may(apps, u"the screen and the keys", "read what is done on", st::ACCESS_DENIED);
    if (!dcomp::another_composes()) return st::SUCCESS;
    if (is_new("input")) PN_INFO("[security] %s may not read what is done on the screen and the keys, only the window manager%s",
                                 narrow(win32k::str(process().cell->nt_path)).c_str(), only_logs() ? ": allowed" : "");
    return only_logs() ? st::SUCCESS : st::ACCESS_DENIED;
}
NTSTATUS may_duplicate(const Object& o, u32 had, u32& access) {
    const u32* generic = generic_of(o.type);
    had = generic_rights(had, generic);
    if (had & kMaximum) had |= generic[3];
    if (!(generic_rights(access, generic) & ~had)) return st::SUCCESS;
    return check(o, had, access);
}

// ---- the calls ----

static std::shared_ptr<Object> object_of(u64 handle, u32& access) {
    access = ~0u;
    if (handle == kCurrentProcess) return process_ref();
    if (handle == kCurrentThread) return process_ref();  // see bearer()
    HandleEntry e;
    if (!handles().entry(handle, e)) return nullptr;
    access = generic_rights(e.access, generic_of(e.obj->type));
    if (access & kMaximum) access = ~0u;
    return e.obj;
}

// NtQuerySecurityObject(Handle, SecurityInformation, Descriptor, Length, LengthNeeded)
NTSYS(NtQuerySecurityObject) {
    u32 access;
    auto o = object_of(c.arg(0), access);
    if (!o) return st::INVALID_HANDLE;
    std::string sd;
    if (keeps(o->type)) {
        sd = security_of(*o);
        // Without a descriptor: one without parts, no list, anybody. But rpcrt4.dll takes the list of a directory that Windows
        // would have made with one, adds to it and gives the result to its ports, so what the kernel makes needs a list.
        const bool ours = sd.empty() && (o->type == ObjType::Directory || o->type == ObjType::Port || o->type == ObjType::Token);
        sd = write_descriptor(ours ? default_descriptor() : sd.empty() ? Descriptor() : read_text(sd), c.arg32(1));
    } else {
        auto f = file_on_disk(o);
        sd = write_descriptor(read_text(o->type == ObjType::Key ? key_security(o.get()) : f ? file_security(f->host_path, f->directory) : ""), c.arg32(1));
    }
    if (c.arg(4)) *gp<u32>(c.arg(4)) = static_cast<u32>(sd.size());
    if (c.arg32(3) < sd.size()) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(c.arg(2)), sd.data(), sd.size());
    return st::SUCCESS;
}

// NtSetSecurityObject(Handle, SecurityInformation, Descriptor)
NTSYS(NtSetSecurityObject) {
    u32 access;
    const u32 what = c.arg32(1);
    auto o = object_of(c.arg(0), access);
    if (!o) return st::INVALID_HANDLE;
    if (!c.arg(2)) return st::ACCESS_VIOLATION;
    if (keeps(o->type) || o->type == ObjType::Key)
        if (NTSTATUS s = what & kOwner ? may_own(c.arg(2), o->name) : st::SUCCESS; !nt_success(s)) return s;
    if (keeps(o->type)) {
        const u32 need = (what & kDacl ? kWriteDac : 0) | (what & (kOwner | kGroup | kLabel) ? kWriteOwner : 0) | (what & kSacl ? kSystemSecurity : 0);
        if (need & ~access) {
            PN_INFO("[security] a handle to the %s %s with %x is no good for setting %x", type_name(o->type), narrow(o->name).c_str(), access, what);
            if (!only_logs()) return st::ACCESS_DENIED;
        }
        std::string sd = security_of(*o);
        Descriptor d = changed(sd.empty() ? Descriptor() : read_text(sd), c.arg(2), what);
        map_generic(d.dacl, generic_of(o->type));
        keep(const_cast<Object&>(bearer(*o)), write_descriptor(d, kAllParts));
        return st::SUCCESS;
    }
    if (o->type == ObjType::Key)
        return set_key_security(o.get(), write_descriptor(changed(read_text(key_security(o.get())), c.arg(2), what)));
    if (auto f = file_on_disk(o)) {
        const u32 need = (what & kDacl ? kWriteDac : 0) | (what & (kOwner | kGroup | kLabel) ? kWriteOwner : 0) | (what & kSacl ? kSystemSecurity : 0);
        if (!may_use_file(f->host_path, f->directory, access, need, "setting rights of")) return st::ACCESS_DENIED;
        if (NTSTATUS s = what & kOwner ? may_own_file(f->host_path, c.arg(2)) : st::SUCCESS; !nt_success(s)) return s;
        if (!set_file_security(f->host_path, f->directory, c.arg(2), what)) return 0xC000007F;  // DISK_FULL
    } else PN_REFUSED("[security] a descriptor for an object of type %u is not supported: anybody may open it", static_cast<u32>(o->type));
    return st::SUCCESS;
}

}  // namespace pn
