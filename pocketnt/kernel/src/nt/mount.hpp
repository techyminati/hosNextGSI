#pragma once
#include "../nt.hpp"

namespace pn {

// Requests to \Device\MountPointManager.
NTSTATUS mount_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);

}  // namespace pn
