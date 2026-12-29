#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "log.hpp"
#include "nt.hpp"

namespace pn {

int g_verbose = 0;
static int g_log_fd = 2;

void log_open(const char* path) {
    int fd = ::open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) g_log_fd = fd;
}

int log_fd() { return g_log_fd; }

static char g_log_prefix[24];
static int g_log_prefix_len = 0;

void log_set_prefix(const char* prefix) {
    g_log_prefix_len = std::snprintf(g_log_prefix, sizeof(g_log_prefix), "%s", prefix);
}

static size_t vlog(const char* fmt, va_list ap) {
    char buf[2048];
    std::memcpy(buf, g_log_prefix, g_log_prefix_len);
    int at = g_log_prefix_len;
    static const bool time = std::getenv("POCKETNT_LOGTIME");  // seconds since some start, for all processes
    if (time) {
        timespec t;
        clock_gettime(CLOCK_MONOTONIC, &t);
        at += std::snprintf(buf + at, 24, "%4ld.%03ld ", static_cast<long>(t.tv_sec % 10000), t.tv_nsec / 1000000);
    }
    int n = std::vsnprintf(buf + at, sizeof(buf) - 1 - at, fmt, ap);
    if (n < 0) return 0;
    n += at;
    if (n > static_cast<int>(sizeof(buf)) - 2) n = sizeof(buf) - 2;
    if (n == 0 || buf[n - 1] != '\n') buf[n++] = '\n';
    ssize_t r = ::write(g_log_fd, buf, n);
    (void)r;
    return static_cast<size_t>(n);
}

static std::atomic<LogShare*> g_share{nullptr};
void log_share(LogShare* share) { g_share = share; }
// Whether this is the first of the session's processes to say so.
static bool first_to_say(LogShare& s, unsigned what) { return !(s.said.fetch_or(what) & what); }

bool log_details() {
    static const long limit = [] {
        const char* v = std::getenv("POCKETNT_LOG_LIMIT");
        return v ? std::atol(v) : 0;
    }();
    if (g_verbose != 1 || limit <= 0) return g_verbose >= 1;
    static std::atomic<bool> full{false};
    if (full.load(std::memory_order_relaxed)) return false;
    struct stat st;
    if (fstat(g_log_fd, &st) != 0 || st.st_size < limit) return true;
    if (LogShare* s = g_share) {  // else the next one says it
        full = true;
        if (first_to_say(*s, 1)) logf("[log] THE LOG IS NOT COMPLETE from here on: at %ld bytes (POCKETNT_LOG_LIMIT) it takes only errors and who is refused a file", limit);
    }
    return false;
}

void logf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vlog(fmt, ap);
    va_end(ap);
}

void log_listed(const char* fmt, ...) {
    constexpr unsigned long kMost = 1'000'000;
    LogShare* s = g_share;
    if (s && s->listed >= kMost) {
        if (first_to_say(*s, 2)) logf("[log] THE LIST OF WHO IS REFUSED A FILE IS NOT COMPLETE: at %lu bytes it ends here", kMost);
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    const size_t n = vlog(fmt, ap);
    va_end(ap);
    if (s) s->listed += n;
}

void log_refused(const char* fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    u64 h = 14695981039346656037u;
    for (const char* c = line; *c; ++c) h = (h ^ static_cast<u8>(*c)) * 1099511628211u;
    static struct {
        std::atomic<u64> line;
        std::atomic<u32> count;
    } seen[1024];  // never taken out; when it is full, the rest is written each time
    u32 count = 1;
    for (u64 i = 0; i < std::size(seen); ++i) {
        auto& s = seen[(h + i) % std::size(seen)];
        u64 was = 0;
        if (!s.line.compare_exchange_strong(was, h) && was != h) continue;
        count = ++s.count;
        break;
    }
    u32 ten = 1;
    while (ten < count && ten < 1000000000) ten *= 10;
    if (ten != count || !log_details()) return;
    if (count == 1) logf("%s", line);
    else logf("%s (%u times)", line, count);
}

void fatal(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vlog(fmt, ap);
    va_end(ap);
    _exit(127);
}

std::u16string read_ustr(u64 p) {
    if (!p) return {};
    auto* us = gp<UnicodeString>(p);
    if (!us->Buffer || !us->Length) return {};
    return std::u16string(gp<char16_t>(us->Buffer), us->Length / 2);
}

std::string narrow(const std::u16string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        uint32_t c = s[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] < 0xE000) {
            c = 0x10000 + ((c - 0xD800) << 10) + (s[i + 1] - 0xDC00);
            ++i;
        }
        if (c < 0x80) {
            out += static_cast<char>(c);
        } else if (c < 0x800) {
            out += static_cast<char>(0xC0 | (c >> 6));
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            out += static_cast<char>(0xE0 | (c >> 12));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (c >> 18));
            out += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        }
    }
    return out;
}

std::u16string widen(const std::string& s) {
    std::u16string out;
    for (size_t i = 0; i < s.size();) {
        uint32_t c = static_cast<unsigned char>(s[i]);
        int extra = c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : c >= 0xC0 ? 1 : 0;
        if (extra) c &= (0x3F >> extra);
        ++i;
        for (int k = 0; k < extra && i < s.size(); ++k, ++i) c = (c << 6) | (static_cast<unsigned char>(s[i]) & 0x3F);
        if (c >= 0x10000) {
            c -= 0x10000;
            out += static_cast<char16_t>(0xD800 + (c >> 10));
            out += static_cast<char16_t>(0xDC00 + (c & 0x3FF));
        } else {
            out += static_cast<char16_t>(c);
        }
    }
    return out;
}

std::u16string upcase(std::u16string s) {
    for (auto& c : s) {
        if (c >= u'a' && c <= u'z') c = static_cast<char16_t>(c - 32);
    }
    return s;
}

}  // namespace pn
