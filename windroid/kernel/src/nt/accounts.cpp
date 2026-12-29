// The user's account. Windows Setup would have made it, and winlogon.exe would log it on. Here
// lsass.exe makes the machine's databases when it first runs in a new root (the tables of accounts in
// SECURITY\SAM, the policy in SECURITY\Policy), and a machine invents its SID at that moment. The user's
// SID, though, is fixed: the profile's part of the registry is found by it. So the machine is given
// the SID the user's belongs to, and "pntshell.exe logon" then adds the account and logs it on.
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <thread>

#include "../log.hpp"
#include "../owner.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "../win32k/window.hpp"
#include "accounts.hpp"

namespace pn {

namespace {

constexpr u8 kMachineSid[12] = {1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0};  // S-1-5-21 and three more numbers

std::shared_ptr<RegNode> open(const char16_t* path) {
    std::shared_ptr<RegNode> n;
    reg_open(path, false, n);
    return n;
}

void each_node(RegNode& n, const std::function<void(RegNode&)>& f) {
    reg_load(n);
    auto kids = n.kids;  // f may move them
    for (auto& k : kids) each_node(*k, f);
    f(n);
}

// Gives the machine the SID of the user's: in every value under SECURITY, and in the one key name
// that has it.
void adopt_sid(RegNode& account) {
    const RegValue* v = reg_value(account, u"V");
    if (!v) return;
    auto at = std::search(v->data.begin(), v->data.end(), std::begin(kMachineSid), std::end(kMachineSid));
    if (v->data.end() - at < 24) return;
    const u32* machine = owner().machine;
    u32 old[3];
    std::memcpy(old, &*at + 12, 12);
    if (!std::memcmp(old, machine, 12)) return;
    auto text = [](const u32* m) {
        return u"S-1-5-21-" + widen(std::to_string(m[0]) + "-" + std::to_string(m[1]) + "-" + std::to_string(m[2]));
    };
    const std::u16string from = text(old), to = text(machine);
    u32 values = 0;
    auto root = open(u"\\REGISTRY\\MACHINE\\SECURITY");
    if (!root) return;
    each_node(*root, [&](RegNode& n) {
        for (size_t i = 0; i < n.values.size(); ++i) {
            RegValue x = n.values[i];
            bool changed = false;
            for (auto p = x.data.begin();; p += 12) {
                p = std::search(p, x.data.end(), reinterpret_cast<u8*>(old), reinterpret_cast<u8*>(old) + 12);
                if (p == x.data.end()) break;
                std::memcpy(&*p, machine, 12);
                changed = true;
            }
            if (changed) {
                reg_set_value(n, x.name, x.type, x.data.data(), x.data.size());
                ++values;
            }
        }
        if (n.name == from) reg_rename(n, to);
    });
    PN_INFO("[accounts] the machine is now %s (%u values)", narrow(to).c_str(), values);
}

// A machine that is in no domain is in a workgroup; without one nobody can log on.
void name_workgroup() {
    std::shared_ptr<RegNode> name, sid;
    bool made;
    if (!nt_success(reg_create(u"\\REGISTRY\\MACHINE\\SECURITY\\Policy\\PolPrDmN", 0, u"", name, made)) ||
        !nt_success(reg_create(u"\\REGISTRY\\MACHINE\\SECURITY\\Policy\\PolPrDmS", 0, u"", sid, made)))
        return;
    const RegValue* v = reg_value(*name, u"");
    if (v && v->data.size() > 8 && v->data[0] && reg_value(*sid, u"")) return;
    // UNICODE_STRING with an offset for a pointer
    std::vector<u8> data = {18, 0, 20, 0, 8, 0, 0, 0};
    for (char ch : std::string("WORKGROUP")) data.insert(data.end(), {static_cast<u8>(ch), 0});
    data.insert(data.end(), {0, 0});
    reg_set_value(*name, u"", reg::REG_NONE, data.data(), data.size());
    reg_set_value(*sid, u"", reg::REG_NONE, nullptr, 0);
}

bool g_making = false;

}  // namespace

void prepare_accounts(const std::u16string& image) {
    if (!upcase(image).ends_with(u"\\SYSTEM32\\LSASS.EXE")) return;
    RegistryLock lk;
    if (!security_database_exists()) {
        g_making = true;
        win32k::display().accounts = win32k::kAccountsMaking;
        return;
    }
    if (std::getenv("POCKETNT_ACCOUNTS")) exit_process(0);  // only to make them, before wininit starts another
    if (auto n = open(u"\\REGISTRY\\MACHINE\\SECURITY\\SAM\\Domains\\Account")) adopt_sid(*n);
    name_workgroup();
}

bool making_accounts() { return g_making; }

// lsass made the key up along with the databases, and left it in a different order in the class names of four
// registry keys, as hexadecimal digits.
bool boot_key(u8 (&key)[16]) {
    static constexpr u8 kPlace[16] = {8, 10, 3, 7, 2, 1, 9, 15, 0, 5, 13, 4, 11, 6, 12, 14};
    std::memset(key, 0, sizeof key);
    size_t i = 0;
    for (const char16_t* name : {u"JD", u"Skew1", u"GBG", u"Data"}) {
        auto n = open((u"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\" + std::u16string(name)).c_str());
        if (!n) return false;
        RegistryLock lk;
        reg_load(*n);
        std::string digits = narrow(n->cls);
        if (digits.size() < 8 || digits.find_first_not_of("0123456789abcdefABCDEF") < 8) return false;
        for (int k = 0; k < 4; ++k) key[kPlace[i++]] = static_cast<u8>(std::stoul(digits.substr(2 * k, 2), nullptr, 16));
    }
    return true;
}

void accounts_event(const std::u16string& name) {
    if (!g_making || name != u"\\SAM_SERVICE_STARTED") return;
    static std::atomic<bool> once{false};
    if (once.exchange(true)) return;
    PN_INFO("[accounts] made");
    std::thread([] {
        ::usleep(700'000);  // whatever it still has to write
        exit_process(0);
    }).detach();
}

void wait_for_logon() {
    for (int i = 0; i < 700 && win32k::display().accounts != win32k::kAccountsReady; ++i) ::usleep(10000);
}

}  // namespace pn
