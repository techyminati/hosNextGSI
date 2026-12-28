// Security descriptors. Nothing here is enforced. An object is the user's and Everyone may do anything
// with it, until a program gives a file or directory a descriptor: that one is kept beside the file, in
// an extended attribute of the host's, because programs look at what they wrote (the Recycle Bin does).
#include <sys/xattr.h>

#include <cstring>
#include <string>

#include "../file.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../thread.hpp"
#include "../win32k/session.hpp"
#include "token.hpp"

namespace pn {

namespace {

constexpr char kSecurity[] = "user.nt.security";
constexpr u32 kOwner = 1, kGroup = 2, kDacl = 4, kLabel = 0x10;
constexpr u32 kProtectDacl = 0x80000000, kUnprotectDacl = 0x20000000;
constexpr u16 kSaclPresent = 0x10, kDaclPresent = 0x4, kDaclBits = 0x4 | 0x8 | 0x100 | 0x400 | 0x1000, kDaclProtected = 0x1000, kSelfRelative = 0x8000;
constexpr size_t kMax = 3000;  // what the host keeps with the file at most

struct Descriptor {
    u16 control = 0;  // of the DACL only
    std::string owner, group, dacl, label;
};

u32 sid_size(u64 sid) { return 8 + 4u * gp<u8>(sid)[1]; }

// Either form: absolute (pointers) or self-relative (offsets).
Descriptor read_descriptor(u64 sd) {
    Descriptor d;
    u16 control = *gp<u16>(sd + 2);
    bool relative = control & kSelfRelative;
    auto part = [&](int i) -> u64 {
        if (!relative) return *gp<u64>(sd + 8 + 8 * i);
        u32 off = *gp<u32>(sd + 4 + 4 * i);
        return off ? sd + off : 0;
    };
    d.control = control & kDaclBits;
    if (u64 p = part(0)) d.owner.assign(gp<char>(p), sid_size(p));
    if (u64 p = part(1)) d.group.assign(gp<char>(p), sid_size(p));
    if (u64 p = part(3); p && (control & kDaclPresent)) d.dacl.assign(gp<char>(p), *gp<u16>(p + 2));
    return d;
}

std::string write_descriptor(const Descriptor& d, u32 what) {
    std::string out(20, '\0');
    u16 control = kSelfRelative;
    auto part = [&](int at, const std::string& bytes) {
        if (bytes.empty()) return;
        u32 off = static_cast<u32>(out.size());
        std::memcpy(&out[at], &off, 4);
        out += bytes;
        out.resize(align_up(out.size(), 4));
    };
    out[0] = 1;  // SECURITY_DESCRIPTOR_REVISION
    if (what & kOwner) part(4, d.owner);
    if (what & kGroup) part(8, d.group);
    if (what & kDacl) {
        control |= d.control;
        part(16, d.dacl);
    }
    if ((what & kLabel) && !d.label.empty()) {
        control |= kSaclPresent;
        part(12, d.label);
    }
    std::memcpy(&out[2], &control, 2);
    return out;
}

Descriptor default_descriptor() {
    Descriptor d;
    u8 b[64] = {};
    u64 at = reinterpret_cast<u64>(b);
    d.owner.assign(reinterpret_cast<char*>(b), write_account_sid(at, Account::User));
    d.group = d.owner;
    // One ACE: Everyone, all access, inherited by children.
    std::memset(b, 0, sizeof b);
    u16 ace = static_cast<u16>(8 + write_sid(at + 16, 1, {0})), acl = static_cast<u16>(8 + ace), count = 1;
    u32 all = 0x1F01FF;
    b[0] = 2;  // ACL_REVISION
    std::memcpy(b + 2, &acl, 2);
    std::memcpy(b + 4, &count, 2);
    b[9] = 3;  // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    std::memcpy(b + 10, &ace, 2);
    std::memcpy(b + 12, &all, 4);
    d.dacl.assign(reinterpret_cast<char*>(b), acl);
    d.control = kDaclPresent;
    return d;
}

Descriptor descriptor_of(const std::string& path) {
    char b[kMax];
    ssize_t n = path.empty() ? -1 : getxattr(path.c_str(), kSecurity, b, sizeof b);
    return n < 20 ? default_descriptor() : read_descriptor(reinterpret_cast<u64>(b));
}

std::string path_of(u64 handle) {
    auto o = handles().get(handle);
    return o && o->type == ObjType::File ? static_cast<File*>(o.get())->host_path : std::string();
}

// Desktops and window stations are no handles of the kernel's: there is one of each (win32k/misc.cpp).
bool has_descriptor(u64 handle) {
    return handles().get(handle) || handle == kCurrentProcess || handle == kCurrentThread || win32k::desktop_or_station(handle);
}

// Tokens, processes and threads always have a mandatory label, and programs count on it: the sandbox of Chromium takes the
// first ACE without looking whether there is one. Files have one only if somebody gave it to them.
std::string label_of(u64 handle) {
    u32 mask = 3;  // SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, NO_READ_UP
    std::shared_ptr<Token> token;
    if (handle != kCurrentProcess && handle != kCurrentThread) {
        auto o = handles().get(handle);
        if (!o) return {};
        if (o->type == ObjType::Token) token = std::static_pointer_cast<Token>(o), mask = 1;
        else if (o->type != ObjType::Process && o->type != ObjType::Thread) return {};
    }
    if (!token) token = process_token();
    u8 b[40] = {};
    const u32 sid = write_sid(reinterpret_cast<u64>(b) + 16, 16, {integrity(*token)});
    const u16 ace = static_cast<u16>(8 + sid), acl = static_cast<u16>(8 + ace), count = 1;
    b[0] = 2;  // ACL_REVISION
    std::memcpy(b + 2, &acl, 2);
    std::memcpy(b + 4, &count, 2);
    b[8] = 0x11;  // SYSTEM_MANDATORY_LABEL_ACE_TYPE
    std::memcpy(b + 10, &ace, 2);
    std::memcpy(b + 12, &mask, 4);
    return std::string(reinterpret_cast<char*>(b), acl);
}

}  // namespace

void set_file_security(const std::string& path, u64 sd, u32 what) {
    Descriptor d = descriptor_of(path), given = read_descriptor(sd);
    if ((what & kOwner) && !given.owner.empty()) d.owner = given.owner;
    if ((what & kGroup) && !given.group.empty()) d.group = given.group;
    if ((what & kDacl) && (given.control & kDaclPresent)) {
        d.dacl = given.dacl;
        d.control = given.control;
        if (what & kProtectDacl) d.control |= kDaclProtected;
        if (what & kUnprotectDacl) d.control &= ~kDaclProtected;
    }
    std::string all = write_descriptor(d, kOwner | kGroup | kDacl);
    if (all.size() > kMax || setxattr(path.c_str(), kSecurity, all.data(), all.size(), 0) != 0)
        PN_INFO("[file] the security descriptor of %s is not kept (%zu bytes)", path.c_str(), all.size());
}

// NtQuerySecurityObject(Handle, SecurityInformation, Descriptor, Length, LengthNeeded)
NTSYS(NtQuerySecurityObject) {
    if (!has_descriptor(c.arg(0))) return st::INVALID_HANDLE;
    Descriptor d = descriptor_of(path_of(c.arg(0)));
    if (c.arg32(1) & kLabel) d.label = label_of(c.arg(0));
    std::string sd = write_descriptor(d, c.arg32(1));
    if (c.arg(4)) *gp<u32>(c.arg(4)) = static_cast<u32>(sd.size());
    if (c.arg32(3) < sd.size()) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(c.arg(2)), sd.data(), sd.size());
    return st::SUCCESS;
}

// NtSetSecurityObject(Handle, SecurityInformation, Descriptor)
NTSYS(NtSetSecurityObject) {
    if (!has_descriptor(c.arg(0))) return st::INVALID_HANDLE;
    if (!c.arg(2)) return st::ACCESS_VIOLATION;
    if (std::string path = path_of(c.arg(0)); !path.empty()) set_file_security(path, c.arg(2), c.arg32(1));
    return st::SUCCESS;
}

}  // namespace pn
