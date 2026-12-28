// Kernel-side transport between a Windows Vulkan ICD (driver/vulkan) and the Android Vulkan daemon (pntvk).
#pragma once

#include "../../../driver/common/vk_protocol.hpp"
#include "../nt.hpp"

namespace pn::win32k {

NTSTATUS vulkan_escape(::pntvk::Escape& e);
void vulkan_shutdown();

}  // namespace pn::win32k
