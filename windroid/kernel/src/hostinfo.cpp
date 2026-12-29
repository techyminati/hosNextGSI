#include "hostinfo.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

u64 ticks(u64 n) {
    static const u64 hz = static_cast<u64>(sysconf(_SC_CLK_TCK));
    return n * (10'000'000 / hz);
}

// The numbers of a stat line from the state on, which is field 3.
bool stat_fields(const std::string& s, char& state, u64 (&f)[53]) {
    size_t p = s.rfind(')');
    if (p == std::string::npos || p + 2 >= s.size()) return false;
    state = s[p + 2];
    const char* at = s.c_str() + p + 3;
    for (int i = 4; i < 53; ++i) {
        char* end;
        f[i] = strtoull(at, &end, 10);
        if (end == at) break;
        at = end;
    }
    return true;
}

u64 number_after(const std::string& s, const char* name) {
    size_t p = s.find(name);
    return p == std::string::npos ? 0 : strtoull(s.c_str() + p + std::strlen(name), nullptr, 10);
}

u64 created_at(u64 start_ticks) {
    return system_time_100ns() - interrupt_time_100ns() + ticks(start_ticks);
}

}  // namespace

std::vector<CpuTimes> cpu_times() {
    std::vector<CpuTimes> out(g_config.cpus);
    std::string stat = slurp("/proc/stat");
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
            if (!t.idle) t.idle = up;  // unknown: looks idle
            t.idle = std::min(t.idle, up);
            t.user = up - t.idle;
        }
        t.mhz = static_cast<u32>(strtoul(slurpf("/sys/devices/system/cpu/cpu%u/cpufreq/scaling_cur_freq", i).c_str(), nullptr, 10) / 1000);
        t.max_mhz = static_cast<u32>(strtoul(slurpf("/sys/devices/system/cpu/cpu%u/cpufreq/cpuinfo_max_freq", i).c_str(), nullptr, 10) / 1000);
        if (!t.max_mhz) t.max_mhz = 2000;
        if (!t.mhz) t.mhz = t.max_mhz;
    }
    return out;
}

bool host_process(int pid, HostProcess& out, bool with_threads) {
    char state;
    u64 f[53] = {};
    if (!stat_fields(slurpf("/proc/%d/stat", pid), state, f)) return false;
    out.user = ticks(f[14]);
    out.kernel = ticks(f[15]);
    out.created = created_at(f[22]);
    out.virtual_size = f[23];
    out.faults = static_cast<u32>(f[10] + f[12]);
    std::string status = slurpf("/proc/%d/status", pid);
    out.working_set = number_after(status, "VmRSS:") * 1024;
    out.private_size = number_after(status, "RssAnon:") * 1024 + number_after(status, "VmSwap:") * 1024;
    std::string io = slurpf("/proc/%d/io", pid);
    out.read_ops = number_after(io, "syscr:");
    out.write_ops = number_after(io, "syscw:");
    out.read_bytes = number_after(io, "rchar:");
    out.write_bytes = number_after(io, "wchar:");
    char path[64];
    std::snprintf(path, sizeof path, "/proc/%d/fd", pid);
    if (DIR* d = opendir(path)) {
        while (dirent* e = readdir(d)) out.handles += e->d_name[0] != '.';
        closedir(d);
    }
    if (!with_threads) return true;
    std::snprintf(path, sizeof path, "/proc/%d/task", pid);
    if (DIR* d = opendir(path)) {
        while (dirent* e = readdir(d)) {
            int tid = atoi(e->d_name);
            u64 g[53] = {};
            if (!tid || !stat_fields(slurpf("/proc/%d/task/%d/stat", pid, tid), state, g)) continue;
            out.threads.push_back({static_cast<u64>(tid) * 8 + 4, ticks(g[14]), ticks(g[15]), created_at(g[22]), state == 'R'});
        }
        closedir(d);
    }
    return true;
}

MemoryCounts memory_counts() {
    unsigned long long available = 0, cached = 0;  // kB
    if (FILE* f = std::fopen("/proc/meminfo", "re")) {
        char line[128];
        while (std::fgets(line, sizeof line, f))
            if (std::sscanf(line, "MemAvailable: %llu", &available) != 1) std::sscanf(line, "Cached: %llu", &cached);
        std::fclose(f);
    }
    const u64 page = static_cast<u64>(sysconf(_SC_PAGESIZE)), total = static_cast<u64>(sysconf(_SC_PHYS_PAGES)) * page;
    return {total, available ? available * 1024 : static_cast<u64>(sysconf(_SC_AVPHYS_PAGES)) * page, total * 2, cached * 1024};
}

u64 available_memory() { return memory_counts().available; }

}  // namespace pn
