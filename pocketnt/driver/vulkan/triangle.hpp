// Minimal end-to-end Vulkan triangle self-test for pntvk (--triangle).
// Builds vertex/fragment SPIR-V modules with driver/gpu/spirv.hpp, renders a
// solid red triangle into a 64x64 offscreen RGBA8 image on the phone's real GPU,
// copies it back to host-visible memory, and verifies center vs. corner pixels.
#pragma once

#include "../common/vk_protocol.hpp"

#include <vulkan/vulkan.h>

#include <cstdint>
#include <vector>

namespace pntvk {

// Generates minimal SPIR-V 1.0 vertex & fragment shaders for the triangle test.
void build_triangle_shaders(std::vector<uint32_t>& vert_spv, std::vector<uint32_t>& frag_spv);

// Renders a 64x64 offscreen triangle on the given physical device and checks the pixels.
// Prints diagnostic output to stdout, populates `out` when non-null, and returns true on success.
bool run_triangle_test(VkPhysicalDevice phys, TriangleTestPayload* out = nullptr);

}  // namespace pntvk
