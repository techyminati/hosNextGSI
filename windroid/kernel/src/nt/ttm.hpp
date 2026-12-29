// The kernel's terminal manager (ttm.cpp), behind NtPowerInformation.
#pragma once
#include "../thread.hpp"

namespace pn {

constexpr u32 kPowerInternal = 0x57;  // PowerInformationInternal: {u32 what, u32 0, ...}
NTSTATUS power_internal(u32 what, u64 in, u32 in_len, u64 out, u32 out_len);

}  // namespace pn
