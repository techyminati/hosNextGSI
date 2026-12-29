#include "owner.hpp"

#include <algorithm>

#include "boot.hpp"

namespace pn {

// On the desktop the user is an account that "pntshell.exe logon" makes (nt/accounts.cpp).
static constexpr Owner kDesktop = {u"POCKETNT", u"user", {1385281523, 3014575127, 2380912836}, 1000,
                                   "Users/user", "ProgramData", "Users/Public", "Users/user/AppData/Local/Temp", 1};

// On the phone the shell and all apps use an account that AccountProvSvc makes. Its SID is fixed: it is in access
// lists all over the image, in pacmanserver.dll, and lsass takes the machine's from Lsa\OfflineLSA\DBOptions. What
// changes is on the data partition, C:\Data, and there is no session but the services'.
static constexpr Owner kPhone = {u"Windows phone", u"DefApps", {2702878673, 795188819, 444038987}, 2781,
                                 "Data/Users/DefApps", "Data/ProgramData", "Data/Users/Public", "Data/SystemData/Temp", 0};

const Owner& owner() { return windows_mobile() ? kPhone : kDesktop; }

std::u16string owner_sid() {
    const Owner& o = owner();
    std::string sid = "S-1-5-21";
    for (u32 n : {o.machine[0], o.machine[1], o.machine[2], o.rid}) sid += "-" + std::to_string(n);
    return widen(sid);
}

std::u16string dos_folder(const char* below_c) {
    std::u16string path = u"C:\\" + widen(below_c);
    std::replace(path.begin(), path.end(), u'/', u'\\');
    return path;
}

std::u16string session_path(const std::u16string& name) {
    return owner().session ? u"\\Sessions\\" + widen(std::to_string(owner().session)) + name : name;
}

}  // namespace pn
