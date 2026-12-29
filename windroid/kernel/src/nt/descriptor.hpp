// Security descriptors as bytes: reading them, writing them, and what a directory passes on (descriptor.cpp).
#pragma once
#include <string>

#include "token.hpp"

namespace pn {

// The parts of a descriptor that somebody names (SECURITY_INFORMATION).
constexpr u32 kOwner = 1, kGroup = 2, kDacl = 4, kSacl = 8, kLabel = 0x10, kAllParts = kOwner | kGroup | kDacl | kSacl;
constexpr u32 kProtectDacl = 0x80000000, kUnprotectDacl = 0x20000000;
// Its control bits.
constexpr u16 kDaclPresent = 0x4, kDaclBits = 0x4 | 0x8 | 0x100 | 0x400 | 0x1000, kDaclInherited = 0x400, kDaclProtected = 0x1000, kSaclPresent = 0x10,
              kSelfRelative = 0x8000;
// Rights that mean the same for every type, and two that are only asked for.
constexpr u32 kDelete = 0x10000, kReadControl = 0x20000, kWriteDac = 0x40000, kWriteOwner = 0x80000, kSystemSecurity = 0x01000000, kMaximum = 0x02000000;

struct Descriptor {
    u16 control = 0;  // of the DACL only
    std::string owner, group, dacl, sacl;  // the last for the label of integrity
};

Descriptor read_descriptor(u64 sd);  // either form: absolute (pointers) or self-relative (offsets)
std::string write_descriptor(const Descriptor& d, u32 what = kAllParts);  // self-relative
Descriptor default_descriptor();     // of what nobody gave one: the user's, and Everyone may do anything
Descriptor read_text(const std::string& sd);  // of a self-relative one, or the default for an empty string
std::string bytes_of(const Sid& sid);

struct Entry {
    u8 flags;
    u32 mask;
    Sid who;
};
std::string list_of(std::initializer_list<Entry> entries, u8 type = 0);  // an ACL of entries that allow, or of another type

// `d` with the parts of the descriptor at `sd` that `what` names.
Descriptor changed(Descriptor d, u64 sd, u32 what);
void map_generic(std::string& acl, const u32* generic);  // the generic rights in a list, by what they are for a type
// What a key or a directory passes on to what is made in it. Rights are given by their generic names only in what is passed
// on. container: the new one passes it on, too.
std::string inherited_dacl(const Descriptor& parent, const std::string& owner, const std::string& group, bool container, const u32* generic);
std::string inherited_label(const Descriptor& parent, bool container);
std::string with_inherited(const std::string& dacl, const std::string& from_parent);  // in place of what is marked as inherited
// The descriptor of something new, as SeAssignSecurity makes it: what its maker passes; for what that leaves out what `in`, where
// it is made, passes on, and else what the maker's token has for such cases.
Descriptor assigned(Descriptor given, const Token& maker, const Descriptor& in, bool container, const u32* generic);

// Whom the descriptor at `sd` (0: none) names as owner though `who` may not: only oneself, a group that owns for one, and
// with SeRestorePrivilege anybody. For the log; empty: the owner is all right.
std::string foreign_owner(u64 sd, const Token& who);

std::string text_of(const std::string& sd);  // for the log: the owner, and whom the list allows (+) and denies (-) what
bool is_new(const std::string& line);        // whether the log has not said this yet

}  // namespace pn
