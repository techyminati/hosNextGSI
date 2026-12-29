#pragma once
// Whose computer this is: the account, folders and names that setup would have chosen, and the session.
#include <string>

#include "nt.hpp"

namespace pn {

struct Owner {
    const char16_t *computer, *name;  // of the machine, and of the account every program runs as
    u32 machine[3], rid;              // the account's SID is S-1-5-21-machine-rid
    const char *home;                 // the profile and other folders, below C:, with slashes
    const char *program_data, *public_files, *temp;
    u32 session;                      // the one session that there is
};
// Known once the build of Windows is (boot.cpp).
const Owner& owner();

std::u16string owner_sid();
std::u16string dos_folder(const char* below_c);           // "Users/user" -> C:\Users\user
std::u16string session_path(const std::u16string& name);  // of an object: \Windows\ApiPort -> \Sessions\1\Windows\ApiPort

}  // namespace pn
