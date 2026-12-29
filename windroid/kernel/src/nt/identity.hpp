// Whom a token stands for: the user and their groups, what restricts them, the app container and its
// capabilities, and the attributes that programs hang on it.
//
// A token itself is small and goes to other processes as one number (token_state()). The identity in it is the
// number of a record in the session's memory. Records are never changed or freed, and equal ones are the same
// record, so to change a token is to give it another one.
#pragma once
#include <memory>
#include <string>
#include <vector>

#include "../nt.hpp"

namespace pn {

struct Sid {
    u8 authority = 0, count = 0;  // no parts: no SID
    u32 parts[15] = {};
    Sid() = default;
    Sid(u8 a, std::initializer_list<u32> p) : authority(a), count(static_cast<u8>(p.size())) { std::copy(p.begin(), p.end(), parts); }
    bool operator==(const Sid&) const = default;
    explicit operator bool() const { return count != 0; }
    u32 size() const { return 8 + 4u * count; }
    u32 write(u64 at) const;  // returns its size
    static bool read(u64 at, Sid& out);
    std::string text() const;
};

struct SidAndAttributes {
    Sid sid;
    u32 attributes;
    bool operator==(const SidAndAttributes&) const = default;
};
using Groups = std::vector<SidAndAttributes>;
bool read_groups(u64 list, u32 count, Groups& out);  // of SID_AND_ATTRIBUTES
Sid capability_sid(std::u16string name);             // as RtlDeriveCapabilitySidsFromName, but not for the 12 old names

constexpr u32 kGroupMandatory = 1, kGroupByDefault = 2, kGroupEnabled = 4, kGroupOwner = 8, kGroupDenyOnly = 0x10,
              kGroupIntegrity = 0x20, kGroupIntegrityEnabled = 0x40, kGroupLogonId = 0xC0000000;

// A security attribute, such as WIN://SYSAPPID.
struct Attribute {
    enum Type : u16 { Int = 1, Uint = 2, String = 3, Fqbn = 4, SidValue = 5, Boolean = 6, Octets = 16 };
    struct Value {
        u64 number = 0;       // also the version of an FQBN
        std::u16string text;
        std::string bytes;
        bool operator==(const Value&) const = default;
    };
    std::u16string name;
    u16 type = 0;
    u32 flags = 0;
    std::vector<Value> values;
    bool operator==(const Attribute&) const = default;
};
using Attributes = std::vector<Attribute>;

struct Identity {
    u64 session = 0;  // the logon session
    Sid user;
    Groups groups, restricted, capabilities;
    Sid package;        // of the app container, if it is in one
    u32 container = 0;  // the number of that
    u64 privileges = 0;  // that it has, enabled or not; by their LUID
    u32 flags = 0;       // kInert ...
    Attributes attributes;
    Sid owner, primary_group;  // of what it makes, if not the user
    std::string default_dacl;
    char source[8] = {};
    bool operator==(const Identity&) const = default;

    static constexpr u32 kInert = 1, kWriteRestricted = 2, kUiAccess = 4, kPrivateNameSpace = 8, kNewProcessMin = 16, kWritesUp = 32;
    u32 integrity() const;  // medium if it does not say
    void set_integrity(u32 level);
    const Attribute* attribute(const std::u16string& name) const;
};

std::shared_ptr<const Identity> identity(u32 record);  // null for 0 and for what is not there
u32 record_of(const Identity& who);                    // 0 if there is no room
u32 container_number(const Sid& package);              // the same one for the same package

// TOKEN_SECURITY_ATTRIBUTES_INFORMATION. An empty list of names means all of them.
NTSTATUS write_attributes(const Attributes& all, const std::vector<std::u16string>& names, u64 out, u32 len, u32* need);
NTSTATUS read_attributes(u64 in, Attributes& out);
// TOKEN_SECURITY_ATTRIBUTES_AND_OPERATION_INFORMATION {the attributes, what to do with each}
NTSTATUS change_attributes(u64 in, Attributes& attributes);

// Puts together an answer in which parts point at others: the parts are made here, as they will be at `base`.
class Answer {
public:
    explicit Answer(u64 base) : base_(base) {}
    u64 add(size_t size, size_t align = 8);  // returns its address in the answer
    template <typename T>
    void put(u64 at, T v) {
        std::memcpy(&bytes_[at - base_], &v, sizeof(v));
    }
    void raw(u64 at, const void* p, size_t n) {
        if (n) std::memcpy(&bytes_[at - base_], p, n);
    }
    u64 add(const Sid& sid);
    void groups(u64 list, const Groups& g);  // fills an array of SID_AND_ATTRIBUTES, and adds the SIDs
    void string(u64 at, const std::u16string& s);  // a UNICODE_STRING
    u32 size() const { return static_cast<u32>(bytes_.size()); }
    // Copies it if it fits; else `small`.
    NTSTATUS finish(u32 len, u32* need, NTSTATUS small) const;

private:
    u64 base_;
    std::vector<u8> bytes_;
};

}  // namespace pn
