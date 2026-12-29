// A debugging aid: does a system call leave its caller's registers and stack alone? See callcheck.cpp.
#pragma once
#include "syscall.hpp"

namespace pn {

extern const bool g_check_calls;  // POCKETNT_CHECKCALLS is set
u64 checked_call(Handler fn, const char* name, Call& c);

}  // namespace pn
