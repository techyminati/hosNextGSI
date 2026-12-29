// The events of drivers (wmi.cpp).
#pragma once
#include "../file.hpp"
#include "../syscall.hpp"

namespace pn {

NTSTATUS wmi_ioctl(Call& c, const std::shared_ptr<File>& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len);

}  // namespace pn
