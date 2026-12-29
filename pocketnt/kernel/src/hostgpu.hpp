// What the phone's Vulkan driver says about its GPU, for Windows programs and the registry.
#pragma once
#include <string>
#include <vector>

#include "nt.hpp"

namespace pn {

struct HostGpuHeap {
    u64 size = 0, budget = 0, usage = 0;
    u32 flags = 0;
};

struct HostGpuInfo {
    bool valid = false;
    std::string name, driver_name, driver_info;
    u32 vendor_id = 0, device_id = 0, device_type = 0;
    u32 api_version = 0, driver_version = 0, driver_id = 0;
    u32 feature_flags = 0;
    u32 max_image_dimension_2d = 0, max_compute_invocations = 0, max_vertex_bindings = 0;
    u8 device_uuid[16] = {}, driver_uuid[16] = {};
    std::vector<HostGpuHeap> heaps;
    bool has_memory_budget = false;
};

// Asks pntgpu --info once in a session. Invalid when Vulkan or pntgpu is not there.
const HostGpuInfo& host_gpu_info();

// The GPU's name as a Windows string, empty if it could not be found.
std::u16string host_gpu_name();

}  // namespace pn
