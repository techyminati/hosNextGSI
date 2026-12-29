// Security descriptors as bytes: descriptor.hpp.
#include "descriptor.hpp"

#include <cstring>
#include <mutex>
#include <set>

#include "../nt.hpp"

namespace pn {

static u32 sid_size(u64 sid) { return 8 + 4u * gp<u8>(sid)[1]; }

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
    if (u64 p = part(2); p && (control & kSaclPresent)) d.sacl.assign(gp<char>(p), *gp<u16>(p + 2));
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
    if (what & (kSacl | kLabel) && !d.sacl.empty()) {
        control |= kSaclPresent;
        part(12, d.sacl);
    }
    std::memcpy(&out[2], &control, 2);
    return out;
}

std::string bytes_of(const Sid& sid) {
    u8 b[80] = {};
    const u32 n = sid.write(reinterpret_cast<u64>(b));
    return std::string(reinterpret_cast<char*>(b), n);
}

std::string list_of(std::initializer_list<Entry> entries, u8 type) {
    std::string acl(8, '\0');
    for (const Entry& e : entries) {
        u8 b[8] = {type, e.flags};
        const std::string who = bytes_of(e.who);
        const u16 size = static_cast<u16>(8 + who.size());
        std::memcpy(b + 2, &size, 2);
        std::memcpy(b + 4, &e.mask, 4);
        acl.append(reinterpret_cast<char*>(b), 8) += who;
    }
    const u16 size = static_cast<u16>(acl.size()), count = static_cast<u16>(entries.size());
    acl[0] = 2;  // ACL_REVISION
    std::memcpy(&acl[2], &size, 2);
    std::memcpy(&acl[4], &count, 2);
    return acl;
}

Descriptor default_descriptor() {
    Descriptor d;
    d.owner = d.group = bytes_of(account_sid(Account::User));
    d.dacl = list_of({{3 /*OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE*/, 0x1F01FF, Sid(1, {0})}});
    d.control = kDaclPresent;
    return d;
}

Descriptor read_text(const std::string& sd) { return sd.size() < 20 ? default_descriptor() : read_descriptor(reinterpret_cast<u64>(sd.data())); }

Descriptor changed(Descriptor d, u64 sd, u32 what) {
    Descriptor given = read_descriptor(sd);
    if ((what & kOwner) && !given.owner.empty()) d.owner = given.owner;
    if ((what & kGroup) && !given.group.empty()) d.group = given.group;
    if ((what & kDacl) && (given.control & kDaclPresent)) {
        d.dacl = given.dacl;
        d.control = given.control;
        if (what & kProtectDacl) d.control |= kDaclProtected;
        if (what & kUnprotectDacl) d.control &= ~kDaclProtected;
    }
    if (what & (kSacl | kLabel)) d.sacl = given.sacl;
    return d;
}

void map_generic(std::string& acl, const u32* generic) {
    for (size_t at = 8; at + 8 <= acl.size();) {
        u16 size;
        u32 mask;
        std::memcpy(&size, &acl[at + 2], 2);
        std::memcpy(&mask, &acl[at + 4], 4);
        if (size < 8) break;
        mask = generic_rights(mask, generic);
        // An entry that is only passed on (INHERIT_ONLY_ACE) keeps the generic names: what gets it may be of another type.
        if (!(acl[at + 1] & 8)) std::memcpy(&acl[at + 4], &mask, 4);
        at += size;
    }
}

std::string inherited_dacl(const Descriptor& parent, const std::string& owner, const std::string& group, bool container, const u32* generic) {
    std::string out(8, '\0');
    out[0] = 2;  // ACL_REVISION
    u16 count = 0;
    auto add = [&](std::string ace, u8 flags) {
        ace[1] = static_cast<char>(flags);
        u16 size = static_cast<u16>(ace.size());
        std::memcpy(&ace[2], &size, 2);
        out += ace;
        ++count;
    };
    constexpr u8 kObject = 1, kContainer = 2, kNoPropagate = 4, kInheritOnly = 8, kInherited = 0x10;
    for (size_t at = 8; at + 8 <= parent.dacl.size();) {
        u16 size;
        std::memcpy(&size, &parent.dacl[at + 2], 2);
        if (size < 16 || at + size > parent.dacl.size()) break;
        std::string ace = parent.dacl.substr(at, size);
        at += size;
        const u8 flags = static_cast<u8>(ace[1]), type = static_cast<u8>(ace[0]);
        const u8 on = static_cast<u8>((flags & (kObject | kContainer)) | kInherited);
        if (type > 1 && type != 9) continue;  // allowed, denied, allowed on a condition
        if (!(flags & (container ? kContainer : kObject))) {
            if (container && (flags & kObject) && !(flags & kNoPropagate)) add(ace, on | kInheritOnly);
            continue;
        }
        std::string here = ace;
        u32 mask;
        std::memcpy(&mask, &ace[4], 4);
        const u32 mapped = generic_rights(mask, generic);
        std::memcpy(&here[4], &mapped, 4);
        const std::string sid = ace.substr(8);
        const bool creator = sid.size() == 12 && static_cast<u8>(sid[7]) == 3 && static_cast<u8>(sid[8]) < 2;  // S-1-3-0, S-1-3-1
        if (creator) here = here.substr(0, 8) + (sid[8] ? group : owner);
        const bool same = here == ace;
        if (!container || flags & kNoPropagate) add(here, kInherited);
        else if (same) add(here, on);
        else add(here, kInherited), add(ace, on | kInheritOnly);
    }
    if (!count) return {};
    u16 size = static_cast<u16>(out.size());
    std::memcpy(&out[2], &size, 2);
    std::memcpy(&out[4], &count, 2);
    return out;
}

std::string inherited_label(const Descriptor& parent, bool container) {
    for (size_t at = 8; at + 16 <= parent.sacl.size();) {
        u16 size;
        std::memcpy(&size, &parent.sacl[at + 2], 2);
        const u8 type = static_cast<u8>(parent.sacl[at]), flags = static_cast<u8>(parent.sacl[at + 1]);
        u32 mask;
        std::memcpy(&mask, &parent.sacl[at + 4], 4);
        Sid level;
        if (type == 0x11 && flags & (container ? 2 : 1) && Sid::read(reinterpret_cast<u64>(&parent.sacl[at + 8]), level))
            return list_of({{static_cast<u8>(0x10 | (container && !(flags & 4) ? flags & 3 : 0)), mask, level}}, 0x11);
        if (size < 16) break;
        at += size;
    }
    return {};
}

std::string with_inherited(const std::string& dacl, const std::string& from_parent) {
    std::string out(8, '\0');
    u16 count = 0;
    auto take = [&](const std::string& acl, bool inherited) {
        for (size_t at = 8; at + 8 <= acl.size();) {
            u16 size;
            std::memcpy(&size, &acl[at + 2], 2);
            if (size < 8 || at + size > acl.size()) break;
            if (!!(acl[at + 1] & 0x10) == inherited) out.append(acl, at, size), ++count;
            at += size;
        }
    };
    take(dacl, false), take(from_parent, true);
    const u16 size = static_cast<u16>(out.size());
    out[0] = 2;  // ACL_REVISION
    std::memcpy(&out[2], &size, 2);
    std::memcpy(&out[4], &count, 2);
    return out;
}

Descriptor assigned(Descriptor d, const Token& maker, const Descriptor& in, bool container, const u32* generic) {
    const auto who = identity_of(maker);
    if (d.owner.empty()) d.owner = bytes_of(who->owner ? who->owner : who->user);
    if (d.group.empty()) d.group = bytes_of(who->primary_group ? who->primary_group : who->user);
    if (!(d.control & kDaclPresent)) {
        d.dacl = inherited_dacl(in, d.owner, d.group, container, generic);
        if (d.dacl.empty()) d.dacl = who->default_dacl;
        if (!d.dacl.empty()) d.control = kDaclPresent;
    }
    map_generic(d.dacl, generic);
    if (d.sacl.empty()) d.sacl = inherited_label(in, container);
    // What has no label counts as medium. Who is below that could not use what they made.
    if (const u32 level = who->integrity(); d.sacl.empty() && level < 0x2000) d.sacl = list_of({{0, 1 /*no write up*/, Sid(16, {level})}}, 0x11);
    return d;
}

std::string foreign_owner(u64 sd, const Token& who) {  // ntoskrnl 14048a160
    const std::string named = sd ? read_descriptor(sd).owner : std::string();
    if (named.empty() || who.enabled >> 18 & 1 /*SeRestorePrivilege*/) return {};
    const auto i = identity_of(who);
    if (!who.impersonation || who.level >= 2) {
        if (named == bytes_of(i->user)) return {};
        for (const SidAndAttributes& g : i->groups)
            if (g.attributes & kGroupOwner && named == bytes_of(g.sid)) return {};
    }
    Sid sid;
    Sid::read(reinterpret_cast<u64>(named.data()), sid);
    return i->user.text() + (i->package ? " in an app container" : "") + " names " + sid.text() + " as the owner";
}

std::string text_of(const std::string& sd) {
    const Descriptor d = read_text(sd);
    Sid sid;
    std::string s = "owner " + (Sid::read(reinterpret_cast<u64>(d.owner.data()), sid) ? sid.text() : "?");
    if (!(d.control & kDaclPresent)) return s + ", no list";
    char b[24];
    for (size_t at = 8; at + 8 <= d.dacl.size();) {
        u16 size;
        u32 mask;
        std::memcpy(&size, &d.dacl[at + 2], 2);
        std::memcpy(&mask, &d.dacl[at + 4], 4);
        if (size < 16) break;
        const u8 type = static_cast<u8>(d.dacl[at]);
        const u32 flags = static_cast<u8>(d.dacl[at + 1]);
        std::snprintf(b, sizeof b, flags ? "%x/%x " : "%x ", mask, flags);  // the flags: what it passes on, and to whom
        if (type < 2 && Sid::read(reinterpret_cast<u64>(&d.dacl[at + 8]), sid)) s += (type ? ", -" : ", +") + std::string(b) + sid.text();
        at += size;
    }
    return s;
}

// It forgets, rather than to keep too much.
bool is_new(const std::string& line) {
    static std::mutex m;
    static std::set<size_t> said;
    std::lock_guard lk(m);
    if (said.size() > 1000) said.clear();
    return said.insert(std::hash<std::string>()(line)).second;
}

}  // namespace pn
