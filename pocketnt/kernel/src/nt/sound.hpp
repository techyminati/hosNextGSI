// The sound device, \Device\PntSound: driver/common/sound.hpp.
#pragma once
#include <memory>

#include "../file.hpp"
#include "../nt.hpp"

namespace pn {
void sound_open(File& f);
NTSTATUS sound_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
}  // namespace pn
