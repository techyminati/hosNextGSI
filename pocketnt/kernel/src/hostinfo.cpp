#include "hostinfo.hpp"
#include "ke.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <string>

#include "boot.hpp"

namespace pn {

namespace {

std::string slurp(const char* path) {
    std::string out;
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return out;
    char buf[4096];
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof buf)) > 0) out.append(buf, static_cast<size_t>(n));
    ::close(fd);
    return out;
}

template <typename... A>
std::string slurpf(const char* format, A... a) {
    char path[160];
    std::snprintf(path, sizeof path, format, a...);
    return slurp(path);
}

// Reads a small /proc file into a caller-supplied stack buffer without heap allocation.
ssize_t slurp_buf(const char* path, char* buf, size_t cap) {
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t total = 0;
    while (static_cast<size_t>(total) + 1 < cap) {
        ssize_t n = ::read(fd, buf + total, cap - 1 - static_cast<size_t>(total));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += n;
        // Linux /proc files smaller than the buffer arrive in a single read(); avoid an extra EOF read().
        if (static_cast<size_t>(total) + 1 < cap) break;
    }
    ::close(fd);
    buf[total] = '\0';
    return total;
}

u64 ticks(u64 n) {
    static const u64 hz = static_cast<u64>(sysconf(_SC_CLK_TCK));
    return n * (10'000'000 / hz);
}

// The numbers of a stat line from the state on, which is field 3.
bool stat_fields(const char* s, size_t len, char& state, u64 (&f)[53]) {
    if (!len) return false;
    const char* p = static_cast<const char*>(memrchr(s, ')', len));
    if (!p || static_cast<size_t>(p - s) + 2 >= len) return false;
    state = p[2];
    const char* at = p + 3;
    for (int i = 4; i < 53; ++i) {
        char* end;
        f[i] = strtoull(at, &end, 10);
        if (end == at) break;
        at = end;
    }
    return true;
}

u64 number_after(const char* s, const char* name) {
    const char* p = std::strstr(s, name);
    return p ? strtoull(p + std::strlen(name), nullptr, 10) : 0;
}

u64 created_at(u64 start_ticks) {
    return ke::boot_time() + ticks(start_ticks);
}

}  // namespace

// Where Android does not say how busy the processors are: what this app's processes used, which are all that it sees.
// Counted on, so that it does not go back when one ends.
static CpuTimes used_here() {
    static std::mutex mu;
    static std::map<int, std::pair<u64, u64>> before;  // user and kernel time by process
    static CpuTimes sum;
    std::lock_guard lk(mu);
    std::map<int, std::pair<u64, u64>> now;
    if (DIR* d = opendir("/proc")) {
        while (dirent* e = readdir(d)) {
            HostProcess h;
            const int pid = atoi(e->d_name);
            if (!pid || !host_process(pid, h, false, HP_STAT)) continue;
            auto was = before.find(pid);
            const bool same = was != before.end() && h.user >= was->second.first && h.kernel >= was->second.second;
            sum.user += h.user - (same ? was->second.first : 0);
            sum.kernel += h.kernel - (same ? was->second.second : 0);
            now[pid] = {h.user, h.kernel};
        }
        closedir(d);
    }
    before = std::move(now);
    return sum;
}

// How long a processor was idle, out of the time that Windows knows. Linux' own count can hold more than that: on some phones what
// they slept is in it, too. So only its steps count, each no longer than the time that went by.
static u64 idle_within(u32 cpu, u64 idle, u64 up) {
    struct Seen { u64 idle, up, sum; };
    static std::mutex mu;
    static std::map<u32, Seen> seen;
    std::lock_guard lk(mu);
    auto [at, first] = seen.try_emplace(cpu, Seen{idle, up, std::min(idle, up)});
    Seen& s = at->second;
    if (first) return s.sum;
    if (up > s.up) {
        s.sum += std::min(idle > s.idle ? idle - s.idle : 0, up - s.up);
        s.idle = idle;
        s.up = up;
    }
    return s.sum;
}

std::vector<CpuTimes> cpu_times() {
    std::vector<CpuTimes> out(g_config.cpus);
    std::string stat = slurp("/proc/stat");
    CpuTimes ours;
    bool asked = false;
    u64 up = interrupt_time_100ns();
    for (u32 i = 0; i < out.size(); ++i) {
        CpuTimes& t = out[i];
        char name[16];
        std::snprintf(name, sizeof name, "\ncpu%u ", i);
        size_t p = stat.find(name);
        if (p != std::string::npos) {
            unsigned long long v[7] = {};
            std::sscanf(stat.c_str() + p + std::strlen(name), "%llu %llu %llu %llu %llu %llu %llu", v, v + 1, v + 2, v + 3,
                        v + 4, v + 5, v + 6);
            t.user = ticks(v[0] + v[1]);
            t.kernel = ticks(v[2] + v[5] + v[6]);
            t.idle = ticks(v[3] + v[4]);
        } else {
            for (int k = 0; k < 8; ++k) {
                std::string s = slurpf("/sys/devices/system/cpu/cpu%u/cpuidle/state%d/time", i, k);
                if (s.empty()) break;
                t.idle += strtoull(s.c_str(), nullptr, 10) * 10;
            }
            if (t.idle) {
                t.idle = idle_within(i, t.idle, up);
                t.user = up - t.idle;
            } else {
                if (!asked) ours = used_here();
                asked = true;
                t.user = std::min(ours.user / out.size(), up);
                t.kernel = std::min(ours.kernel / out.size(), up - t.user);
                t.idle = up - t.user - t.kernel;
            }
        }
        t.mhz = static_cast<u32>(strtoul(slurpf("/sys/devices/system/cpu/cpu%u/cpufreq/scaling_cur_freq", i).c_str(), nullptr, 10) / 1000);
        t.max_mhz = static_cast<u32>(strtoul(slurpf("/sys/devices/system/cpu/cpu%u/cpufreq/cpuinfo_max_freq", i).c_str(), nullptr, 10) / 1000);
        if (!t.max_mhz) t.max_mhz = 2000;
        if (!t.mhz) t.mhz = t.max_mhz;
    }
    return out;
}

bool host_process(int pid, HostProcess& out, bool with_threads, u32 fields) {
    char state;
    char path[64], buf[4096];
    bool any = false;
    if (fields & HP_STAT) {
        u64 f[53] = {};
        std::snprintf(path, sizeof path, "/proc/%d/stat", pid);
        ssize_t n = slurp_buf(path, buf, sizeof buf);
        if (n <= 0 || !stat_fields(buf, static_cast<size_t>(n), state, f)) return false;
        out.user = ticks(f[14]);
        out.kernel = ticks(f[15]);
        out.created = created_at(f[22]);
        out.virtual_size = f[23];
        out.faults = static_cast<u32>(f[10] + f[12]);
        any = true;
    }
    if (fields & HP_STATUS) {
        std::snprintf(path, sizeof path, "/proc/%d/status", pid);
        if (slurp_buf(path, buf, sizeof buf) > 0) {
            out.working_set = number_after(buf, "VmRSS:") * 1024;
            out.private_size = number_after(buf, "RssAnon:") * 1024 + number_after(buf, "VmSwap:") * 1024;
            any = true;
        }
    }
    if (fields & HP_IO) {
        std::snprintf(path, sizeof path, "/proc/%d/io", pid);
        if (slurp_buf(path, buf, sizeof buf) > 0) {
            out.read_ops = number_after(buf, "syscr:");
            out.write_ops = number_after(buf, "syscw:");
            out.read_bytes = number_after(buf, "rchar:");
            out.write_bytes = number_after(buf, "wchar:");
            any = true;
        }
    }
    if (fields & HP_FDS) {
        std::snprintf(path, sizeof path, "/proc/%d/fd", pid);
        if (DIR* d = opendir(path)) {
            while (dirent* e = readdir(d)) out.handles += e->d_name[0] != '.';
            closedir(d);
            any = true;
        }
    }
    if (!with_threads || !(fields & HP_THREADS)) return any;
    std::snprintf(path, sizeof path, "/proc/%d/task", pid);
    if (DIR* d = opendir(path)) {
        while (dirent* e = readdir(d)) {
            int tid = atoi(e->d_name);
            if (!tid) continue;
            u64 g[53] = {};
            std::snprintf(path, sizeof path, "/proc/%d/task/%d/stat", pid, tid);
            ssize_t n = slurp_buf(path, buf, sizeof buf);
            if (n <= 0 || !stat_fields(buf, static_cast<size_t>(n), state, g)) continue;
            out.threads.push_back({static_cast<u64>(tid) * 8 + 4, ticks(g[14]), ticks(g[15]), created_at(g[22]), state == 'R'});
        }
        closedir(d);
        any = true;
    }
    return any;
}

bool host_thread(int host_pid, u64 win_tid, HostThread& out) {
    char path[64], buf[1024], state;
    const int tid = static_cast<int>(win_tid / 8);
    if (!tid) return false;
    std::snprintf(path, sizeof path, "/proc/%d/task/%d/stat", host_pid, tid);
    ssize_t n = slurp_buf(path, buf, sizeof buf);
    u64 g[53] = {};
    if (n <= 0 || !stat_fields(buf, static_cast<size_t>(n), state, g)) return false;
    out = {win_tid, ticks(g[14]), ticks(g[15]), created_at(g[22]), state == 'R'};
    return true;
}

std::vector<int> host_thread_ids(int host_pid) {
    std::vector<int> out;
    char path[64];
    std::snprintf(path, sizeof path, "/proc/%d/task", host_pid);
    if (DIR* d = opendir(path)) {
        while (dirent* e = readdir(d)) {
            int tid = atoi(e->d_name);
            if (tid) out.push_back(tid);
        }
        closedir(d);
    }
    return out;
}

// Linux CPU capacity ranks unlike cores independently of their current clock.
std::vector<u8> cpu_classes(u32 n) {
    std::vector<u32> capacities(n);
    std::vector<u8> result(n);
    for (u32 i = 0; i < n; ++i) {
        auto value = slurpf("/sys/devices/system/cpu/cpu%u/cpu_capacity", i);
        capacities[i] = static_cast<u32>(std::strtoul(value.c_str(), nullptr, 10));
        if (!capacities[i]) return result;  // Do not rank cores using incomplete data.
    }
    auto ranks = capacities;
    std::sort(ranks.begin(), ranks.end());
    ranks.erase(std::unique(ranks.begin(), ranks.end()), ranks.end());
    for (u32 i = 0; i < n; ++i)
        result[i] = static_cast<u8>(std::lower_bound(ranks.begin(), ranks.end(), capacities[i]) - ranks.begin());
    return result;
}

static u64 pages_bytes(int key) {
    long pages = sysconf(key), size = sysconf(_SC_PAGESIZE);
    return pages > 0 && size > 0 ? static_cast<u64>(pages) * size : 0;
}

HostMemory host_memory() {
    u64 total = pages_bytes(_SC_PHYS_PAGES), available = 0, swap = 0, unused = 0;
    bool have_available = false;
    if (FILE* f = std::fopen("/proc/meminfo", "re")) {
        char line[128];
        unsigned long long kb;
        while (std::fgets(line, sizeof line, f)) {
            if (std::sscanf(line, "MemTotal: %llu", &kb) == 1) total = kb * 1024;
            if (std::sscanf(line, "MemAvailable: %llu", &kb) == 1) {
                available = kb * 1024;
                have_available = true;
            }
            if (std::sscanf(line, "SwapTotal: %llu", &kb) == 1) swap = kb * 1024;
            if (std::sscanf(line, "SwapFree: %llu", &kb) == 1) unused = kb * 1024;
        }
        std::fclose(f);
    }
    if (!have_available) available = pages_bytes(_SC_AVPHYS_PAGES);
    available = std::min(total, available);
    // Approximate Windows commit by memory in use plus occupied swap, not Linux overcommit reservations.
    return {total, available, total - available + (swap - std::min(swap, unused)), total + swap};
}

u64 available_memory() { return host_memory().available; }

}  // namespace pn
