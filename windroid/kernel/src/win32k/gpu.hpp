#pragma once
#include "../../driver/common/protocol.hpp"
#include "../nt.hpp"

namespace pn::win32k {

// What the driver for the phone's GPU (driver/umd) asks of the kernel.
NTSTATUS gpu_escape(::gpu::Escape& e);

// Start, the one program of the phone that is drawn with the GPU: C:\PROGRAMS\Start\StartHost.exe and no other of that name.
bool is_start();
// Whether a program may be told of the GPU's driver now. Starts the Vulkan process if there is none.
bool gpu_fit();
// The one line in the log that says what draws Start: "[start] drawn by GPU <name>" or "[start] drawn by WARP, because ...".
// `why`: a reason of the caller's; without one, that of the session.
void start_uses_warp(const char* why = nullptr);
// An exception that nobody handled is going to end this process: counts as a loss if it draws with the GPU.
void gpu_program_crashed();

}  // namespace pn::win32k
