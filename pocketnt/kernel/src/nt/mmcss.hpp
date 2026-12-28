#pragma once
#include "../nt.hpp"

namespace pn {

struct File;
u32 mmcss_open(File& f, bool thread, u64 ea, u32 ea_len);  // returns the task index
NTSTATUS mmcss_ioctl(u32 code, u64 out, u32 out_len, u64& info);

}  // namespace pn
