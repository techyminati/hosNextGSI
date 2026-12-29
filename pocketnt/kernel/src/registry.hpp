#pragma once
// The registry: Windows hive files (regf) read in place, with every change kept in
// memory and appended to a journal next to the hives, replayed at start.
//
//   \REGISTRY\MACHINE\SYSTEM     config\SYSTEM     (CurrentControlSet is a volatile link)
//   \REGISTRY\MACHINE\SOFTWARE   config\SOFTWARE
//   \REGISTRY\MACHINE\HARDWARE   built at start, volatile
//   \REGISTRY\USER\.DEFAULT      config\DEFAULT
//   \REGISTRY\USER\<user SID>    Users\user\NTUSER.DAT
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "nt.hpp"

namespace pn {

class Hive;

struct RegValue {
    std::u16string name;
    u32 type = 0;
    std::vector<u8> data;
};

struct RegNode {
    std::u16string name;
    RegNode* parent = nullptr;
    // Backing hive cell, if any; children and values are read from it on first use.
    Hive* hive = nullptr;
    u32 nk = 0;
    bool loaded = false;
    std::vector<std::shared_ptr<RegNode>> kids;  // sorted by upcased name
    std::vector<RegValue> values;
    std::u16string cls;
    u64 last_write = 0;
    bool is_volatile = false;
    bool deleted = false;
    std::vector<std::pair<u64, u64>> later;  // from, to: records of the journal that reg_load applies
    std::u16string link;  // symbolic link target (a full registry path), if this key is a link
};

namespace reg {
constexpr u32 REG_NONE = 0, REG_SZ = 1, REG_EXPAND_SZ = 2, REG_BINARY = 3, REG_DWORD = 4, REG_LINK = 6,
              REG_MULTI_SZ = 7, REG_QWORD = 11;
constexpr u32 OPTION_VOLATILE = 1, OPTION_CREATE_LINK = 2, OPTION_OPEN_LINK = 8;
constexpr NTSTATUS KEY_DELETED = 0xC000017C;
}  // namespace reg

// All registry state is guarded by this lock.
std::recursive_mutex& registry_mutex();
// Holds the mutex, with what other processes have changed applied.
class RegistryLock {
public:
    RegistryLock();
private:
    std::unique_lock<std::recursive_mutex> lk_;
};

void registry_init(const std::string& root, const std::u16string& user_sid);
// The build number of the installed Windows, 0 if its registry has none.
u32 installed_build();

// Loads a node's children and values from its hive, once.
void reg_load(RegNode& n);
std::u16string reg_path(const RegNode& n);  // \REGISTRY\...
// Whether lsass.exe has made its policy and accounts, which it does the first time it runs. Locked.
bool security_database_exists();
RegNode* reg_child(RegNode& n, const std::u16string& name);

// Resolves a full path. Links are followed except for the final component when open_link.
NTSTATUS reg_open(const std::u16string& path, bool open_link, std::shared_ptr<RegNode>& out);
// Creates the final component if missing. created tells which happened.
NTSTATUS reg_create(const std::u16string& path, u32 options, const std::u16string& cls,
                    std::shared_ptr<RegNode>& out, bool& created);
NTSTATUS reg_delete(RegNode& n);
// The root of the hive that a program keeps in this file, which is made if there is none.
NTSTATUS reg_app_hive(const std::string& file, std::shared_ptr<RegNode>& out);
// Whether a key is the root of the person's own registry, which is there from the start.
bool reg_is_users(const RegNode& n);
NTSTATUS reg_rename(RegNode& n, const std::u16string& name);

const RegValue* reg_value(RegNode& n, const std::u16string& name);
NTSTATUS reg_set_value(RegNode& n, const std::u16string& name, u32 type, const u8* data, size_t size);
NTSTATUS reg_delete_value(RegNode& n, const std::u16string& name);

// Key objects (nt/registry.cpp) by path, to pass one to another process.
struct Object;
std::u16string key_path(Object* key);
std::shared_ptr<Object> open_key_path(const std::u16string& path);

}  // namespace pn
