// Debugging aids that work on the program's code. See debug.cpp.
#pragma once
#include <ucontext.h>
#include <unistd.h>

#include <string>

#include "nt.hpp"

namespace pn {

void debug_image_mapped(const std::string& path, u64 base);
bool debug_breakpoint(ucontext_t* uc);  // true if it was one of ours, and handled
std::string place_of(u64 at);  // " kernelbase.dll+1234", or the address alone
// Notes a line about an exception and logs it. log_exceptions() writes the last ones again: behind the long list of calls that a
// program leaves when it dies, where whoever looks at the end of the log finds them.
void log_exception(const std::string& line);
void log_exceptions();
std::string callers_of(const ucontext_t& uc);  // of a system call, for the log: " kernelbase.dll+1234 ...", the nearest first

}  // namespace pn
