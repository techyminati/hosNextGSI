// The performance counter driver, \Device\PcwDrv.
#pragma once
#include <memory>

#include "../file.hpp"
#include "../nt.hpp"

namespace pn {
NTSTATUS pcw_ioctl(Call& c, const std::shared_ptr<File>& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len);
}
