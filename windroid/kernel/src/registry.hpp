#pragma once
// The registry: Windows hive files (regf) read in place, with every change kept in
// memory and appended to a journal next to the hives, replayed at start. An index of the journal
// (registry_index.hpp) spares most of that.
//
//   \REGISTRY\MACHINE\SYSTEM     config\SYSTEM     (CurrentControlSet is a volatile link)
//   \REGISTRY\MACHINE\SOFTWARE   config\SOFTWARE
//   \REGISTRY\MACHINE\HARDWARE   built at start, volatile
//   \REGISTRY\USER\.DEFAULT      config\DEFAULT
//   \REGISTRY\USER\<user SID>    NTUSER.DAT in the user's profile (owner.hpp)
//   \REGISTRY\MACHINE\DRIVERS    config\DRIVERS, if there is one (Windows 10 Mobile)
//   \REGISTRY\MACHINE\BCD00000000   the boot configuration, if there is one
//   anywhere else                the hives that programs load: profiles, the settings of apps (\REGISTRY\A)
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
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
    u32 changes = 0;  // what the index has about it (registry_index.hpp), to be done when it is read
    std::vector<std::shared_ptr<RegNode>> kids;  // sorted by upcased name
    std::vector<RegValue> values;
    std::u16string cls;
    u64 last_write = 0;
    bool is_volatile = false;
    bool deleted = false;
    std::u16string link;  // symbolic link target (a full registry path), if this key is a link
    std::string security;  // a self-relative descriptor, if it was given one here; see reg_security()
    bool mounted = false;  // the root of a hive that was loaded: what is in it stays, whatever it hangs on
    bool in_transaction = false;  // made in one, and by nobody else meanwhile: goes when that is rolled back
};

namespace reg {
constexpr u32 REG_NONE = 0, REG_SZ = 1, REG_EXPAND_SZ = 2, REG_BINARY = 3, REG_DWORD = 4, REG_LINK = 6,
              REG_MULTI_SZ = 7, REG_QWORD = 11;
constexpr u32 OPTION_VOLATILE = 1, OPTION_CREATE_LINK = 2, OPTION_OPEN_LINK = 8;
// What has changed of a key, as NtNotifyChangeKey calls it. NAME: the keys in it are others.
constexpr u32 CHANGED_NAME = 1, CHANGED_ATTRIBUTES = 2, CHANGED_VALUE = 4, CHANGED_SECURITY = 8;
constexpr NTSTATUS KEY_DELETED = 0xC000017C, NO_LOG_SPACE = 0xC000017D, TRANSACTION_NOT_ACTIVE = 0xC0190003;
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

// Changes of keys and values that are made all at once, or not at all. Other processes see nothing of them before
// commit(), and never if this one dies earlier; the other threads of this one do see them, unlike on Windows.
class RegTransaction {
public:
    ~RegTransaction() { rollback(); }  // nobody committed it
    NTSTATUS commit();  // TRANSACTION_NOT_ACTIVE: it was over already. NO_LOG_SPACE: the disk is full, it is taken back
    NTSTATUS rollback();
    bool over() const { return over_; }
    // While there is one, what this thread changes belongs to the transaction. Holds the registry's lock.
    class Scope {
    public:
        explicit Scope(RegTransaction& t);
        ~Scope();
    private:
        RegistryLock lk_;
        RegTransaction* before_;
    };
    void add(const std::vector<u8>& record) { records_.insert(records_.end(), record.begin(), record.end()); }
    void on_rollback(std::function<void()> undo) { undo_.push_back(std::move(undo)); }
    void on_commit(std::function<void()> then) { then_.push_back(std::move(then)); }
    bool changes() const { return !records_.empty() && !over_; }
private:
    std::vector<u8> records_;                  // for the journal
    std::vector<std::function<void()>> undo_;  // what takes the changes back here, the last one first
    std::vector<std::function<void()>> then_;  // who waits for a change hears of it when it counts
    bool over_ = false;
};

void registry_init(const std::string& root);
// What has been changed so far is on the disk after this. It outlives the session without: the journal is written as
// changes happen, and what a process has written stays when it is killed.
bool registry_flush();

// Windows' first start has finished: makes the file POCKETNT.SETUP beside the journal. PhoneProvisioner notes that its
// work is done (ColdBootDone) while the apps that it has asked for are still being installed, and pacman does not go on
// with them in the next start. So when the first start is cut off in the middle, neither oobe nor Start ever comes
// (seen: after 4, 7 and 11 s of about 12). A drive with a journal and without this file goes back to what the image was.
void drive_is_set_up();
// AppPreInstaller.exe has ended by itself. It installs the apps of its list in order and stops at the first that fails;
// so if the last one, Settings, is there, the installation is over, and that is what the file POCKETNT.APPS says. Its
// exit code says nothing: a good run ends with 0x80070002. Android need not keep the phone awake any longer.
// But an app may be missing although the last one is there: if a start was cut off while an app with a tile of its own was
// being registered, the next attempt fails once. Our service W10MApps (apps/setup) looks for such and registers them. Where the
// image says in the service's key that it does (ChecksApps), only its word counts: the file is made when the service's program
// ends and has written AppsComplete, which it also does if an app cannot be registered in three starts.
void app_installer_ended(bool the_service);
bool apps_are_installed();  // as that file says

// Loads a node's children and values from its hive and the index, once.
void reg_load(RegNode& n);
std::u16string reg_path(const RegNode& n);  // \REGISTRY\...
// Whether lsass.exe has made its policy and accounts, which it does the first time it runs. Locked.
bool security_database_exists();
RegNode* reg_child(RegNode& n, const std::u16string& name);

// Resolves a full path. Links are followed except for the final component when open_link.
NTSTATUS reg_open(const std::u16string& path, bool open_link, std::shared_ptr<RegNode>& out);
// Creates the final component if missing. created tells which happened. security says whether there may be a new key of
// this name in the parent, and makes its descriptor (it may be empty).
using KeySecurity = std::function<NTSTATUS(const RegNode& parent, const std::u16string& name, std::string& descriptor)>;
NTSTATUS reg_create(const std::u16string& path, u32 options, const std::u16string& cls,
                    std::shared_ptr<RegNode>& out, bool& created,
                    const KeySecurity& security = {});
// The key's security descriptor, self-relative: what it was given, or what the hive has. Empty if neither.
std::string reg_security(const RegNode& n);
NTSTATUS reg_set_security(RegNode& n, const std::string& descriptor);
NTSTATUS reg_delete(RegNode& n);
NTSTATUS reg_rename(RegNode& n, const std::u16string& name);

// Attaches a hive file at a key that is not there yet, in all processes. One that does not exist is made. `shared`:
// a file that is loaded somewhere else already is taken from there.
NTSTATUS reg_load_hive(const std::u16string& path, const std::u16string& file, bool shared, std::shared_ptr<RegNode>& out);
NTSTATUS reg_unload_hive(const std::u16string& path);
// The key and what is in it as a hive file, without what is volatile. The key becomes the root.
std::vector<u8> reg_save_hive(RegNode& n);

const RegValue* reg_value(RegNode& n, const std::u16string& name);
NTSTATUS reg_set_value(RegNode& n, const std::u16string& name, u32 type, const u8* data, size_t size);
NTSTATUS reg_delete_value(RegNode& n, const std::u16string& name);

// Key objects (nt/registry.cpp) by path, to pass one to another process.
struct Object;
std::u16string key_path(Object* key);
std::shared_ptr<Object> open_key_path(const std::u16string& path);
NTSTATUS open_key_handle(const std::u16string& path, u32 access, u64& handle);
std::string key_security(Object* key);
NTSTATUS set_key_security(Object* key, const std::string& descriptor);
std::optional<std::string> new_key_security(u64 given, const std::string& parent);  // nt/security.cpp

}  // namespace pn
