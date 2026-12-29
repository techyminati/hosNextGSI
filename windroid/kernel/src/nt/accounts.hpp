#pragma once
// The user's account (accounts.cpp).
#include <string>

#include "../nt.hpp"

namespace pn {

// Before lsass.exe runs: its databases are put in order, if there are any.
void prepare_accounts(const std::u16string& image);
// Whether this process is an lsass.exe that makes them. It ends when it is done, and the host starts another.
bool making_accounts();
void accounts_event(const std::u16string& name);  // an event was set
// The key that lsass' databases are encrypted with. False if there is none.
bool boot_key(u8 (&key)[16]);
// Waits until the user is logged on.
void wait_for_logon();

}  // namespace pn
