#pragma once
#include <atomic>
#include <cstdarg>

namespace pn {

// 0 = errors only, 1 = info, 2 = every system call, 3 = arguments too.
extern int g_verbose;

void log_open(const char* path);
int log_fd();
// Starts every line with this (a child process names itself).
void log_set_prefix(const char* prefix);
[[gnu::format(printf, 1, 2)]] void logf(const char* fmt, ...);
[[noreturn, gnu::format(printf, 1, 2)]] void fatal(const char* fmt, ...);

// Whether the log takes details at all: not at level 0, and at level 1 only up to POCKETNT_LOG_LIMIT bytes, if that is
// set. Errors are always written, and so is one line when the first detail is left out.
bool log_details();

// What the processes of a session know together about their log.
struct LogShare {
    std::atomic<unsigned long> listed{0};  // bytes of log_listed
    std::atomic<unsigned> said{0};         // which of the limits have been reached, and that has been said
};
void log_share(LogShare* share);  // null: not there (yet)

#define PN_INFO(...) do { if (::pn::g_verbose >= 1 && ::pn::log_details()) ::pn::logf(__VA_ARGS__); } while (0)
// For what Windows asks and the kernel does not have. Some callers ask thousands of times: a process writes the same line
// once, and again with the count when it is the 10th, 100th, 1000th ... time.
[[gnu::format(printf, 1, 2)]] void log_refused(const char* fmt, ...);
#define PN_REFUSED(...) do { if (::pn::g_verbose >= 1) ::pn::log_refused(__VA_ARGS__); } while (0)
// For a list that is read as a whole (who was refused a file): it does not stop with the details, but at 1 MB of its own for
// the whole session, and then says so once. Without that line the list is complete.
[[gnu::format(printf, 1, 2)]] void log_listed(const char* fmt, ...);
#define PN_LISTED(...) do { if (::pn::g_verbose >= 1) ::pn::log_listed(__VA_ARGS__); } while (0)
#define PN_TRACE(...) do { if (::pn::g_verbose >= 2) ::pn::logf(__VA_ARGS__); } while (0)

}  // namespace pn
