// What the phone's Linux knows of processors and processes, in Windows' units.
#pragma once
#include <vector>

#include "nt.hpp"

namespace pn {

struct CpuTimes {
    u64 idle = 0, user = 0, kernel = 0;  // 100 ns; kernel without idle
    u32 mhz = 0, max_mhz = 0;            // now, and the most it can do
};
// Of every processor. Android keeps /proc/stat from apps; the idle time is then from cpuidle.
std::vector<CpuTimes> cpu_times();

struct HostThread {
    u64 tid = 0;  // Windows'
    u64 user = 0, kernel = 0, created = 0;
    bool running = false;
};
struct HostProcess {
    u64 user = 0, kernel = 0, created = 0;  // 100 ns; created: a system time
    u64 virtual_size = 0, working_set = 0, private_size = 0;
    u64 read_ops = 0, write_ops = 0, read_bytes = 0, write_bytes = 0;
    u32 faults = 0, handles = 0;
    std::vector<HostThread> threads;
};
// Bytes that programs can still have; includes what Linux only caches.
u64 available_memory();
struct MemoryCounts {  // in bytes; what Windows calls committed is not told apart from what is in use
    u64 total, available, commit_limit, file_cache;
};
MemoryCounts memory_counts();

bool host_process(int host_pid, HostProcess& out, bool with_threads);

}  // namespace pn
