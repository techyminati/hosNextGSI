#pragma once
#include "../../../driver/common/protocol.hpp"
#include "../nt.hpp"

namespace pn::win32k {

// What the driver for the phone's GPU (driver/umd) asks of the kernel.
NTSTATUS gpu_escape(::gpu::Escape& e);
// The number of what was submitted last, whether the GPU has finished a submission (or is gone), and a wait for that.
u32 gpu_submitted();
bool gpu_done(u32 serial);
void gpu_wait(u32 serial);

}  // namespace pn::win32k
