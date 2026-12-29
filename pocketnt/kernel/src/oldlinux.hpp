#pragma once
#include "nt.hpp"

namespace pn {

// What newer Linux does in one call, for the phones without it: Android 10 runs on Linux 4.9 and later, and
// forbids apps the calls it does not know itself. POCKETNT_OLD_LINUX=1 behaves as if this were such a phone.

bool pretend_old_linux();

// Maps at this address or, with errno EEXIST, not at all. MAP_FIXED_NOREPLACE alone does that from Linux 4.17 on;
// before, the address is a wish.
void* map_at(u64 at, u64 size, int prot, int flags, int fd = -1, u64 offset = 0);

// Closes every descriptor from `lowest` up, but not those in [keep, keep_end).
void close_from(int lowest, int keep = 0, int keep_end = 0);

// copy_file_range, or -1 with ENOSYS.
long copy_range(int from, long long* in, int to, long long* out, u64 size);

}  // namespace pn
