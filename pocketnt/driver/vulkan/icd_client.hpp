// Portable client-side bridge used by the Windows Vulkan ICD (pntvk.dll) to talk to the
// kernel's PNVK escape handler (kernel/src/win32k/vulkan.cpp) and the shared command ring.
#pragma once

#include <cstdint>
#include <functional>
#include <vector>

#include "../common/vk_protocol.hpp"
#include "ring.hpp"

namespace pntvk {

// Callback invoking the kernel transport (D3DKMTEscape on Windows, or a mock in host tests).
// Returns 0 on success, non-zero NTSTATUS / error code on failure.
using EscapeFn = std::function<i32(Escape&)>;

class IcdClient {
public:
    explicit IcdClient(EscapeFn escape);

    bool connect();
    void disconnect();
    bool connected() const { return header_ != nullptr && !is_lost(); }
    bool is_lost() const { return header_ && __atomic_load_n(&header_->lost, __ATOMIC_ACQUIRE) != 0; }

    u32 protocol_version() const { return header_ ? header_->version : 0; }
    u32 api_version() const { return header_ ? header_->api_version : 0; }

    // Synchronous control-socket query forwarded by the kernel to the pntvk daemon.
    bool query(Op op, const void* in, u32 in_size, void* out, u32 out_size, u32* bytes_written = nullptr);

    // Typed Phase 1 discovery helpers matching driver/vulkan/main.cpp.
    bool get_instance_version(u32& out_version);
    bool enumerate_instance_extensions(std::vector<ExtensionPropertyPayload>& out_exts);
    bool enumerate_physical_devices(std::vector<u64>& out_handles);
    bool get_physical_device_properties(u64 device, PhysicalDevicePropsPayload& out_props);
    bool get_physical_device_queue_families(u64 device, std::vector<QueueFamilyPropsPayload>& out_queues);
    bool get_physical_device_memory_properties(u64 device, MemoryPropertiesPayload& out_memory);
    bool get_physical_device_features(u64 device, PhysicalDeviceFeaturesPayload& out_features);
    bool run_triangle_test(u64 physical_device, TriangleTestPayload& out_result);

    // Real Vulkan resource lifecycle helpers forwarded to the pntvk daemon.
    bool create_shader_module(u64 device, const void* code, u32 code_size, u64& out_handle);
    bool destroy_shader_module(u64 device, u64 handle);
    bool create_buffer(u64 device, u64 size, u32 usage, u32 sharing_mode, u64& out_handle);
    bool destroy_buffer(u64 device, u64 handle);
    bool get_buffer_memory_requirements(u64 device, u64 buffer, MemoryRequirementsPayload& out_req);
    bool allocate_memory(u64 device, u64 size, u32 memory_type_index, u32 flags, u64& out_handle);
    bool free_memory(u64 device, u64 handle);
    bool bind_buffer_memory(u64 device, u64 buffer, u64 memory, u64 offset);
    bool create_image(const CreateImageReq& req, u64& out_handle);
    bool destroy_image(u64 device, u64 handle);
    bool get_image_memory_requirements(u64 device, u64 image, MemoryRequirementsPayload& out_req);
    bool bind_image_memory(u64 device, u64 image, u64 memory, u64 offset);
    bool create_image_view(const CreateImageViewReq& req, u64& out_handle);
    bool destroy_image_view(u64 device, u64 handle);
    bool create_fence(u64 device, u32 flags, u64& out_handle);
    bool destroy_fence(u64 device, u64 handle);
    bool get_fence_status(u64 device, u64 fence, i32& out_vk_result);
    bool wait_for_fence(u64 device, u64 fence, u64 timeout_ns, i32& out_vk_result);
    bool reset_fence(u64 device, u64 fence);
    bool create_semaphore(u64 device, u64& out_handle);
    bool destroy_semaphore(u64 device, u64 handle);
    bool create_command_pool(u64 device, u32 queue_family_index, u32 flags, u64& out_handle);
    bool destroy_command_pool(u64 device, u64 handle);
    bool reset_command_pool(u64 device, u64 pool, u32 flags);
    bool device_wait_idle(u64 device);
    bool queue_wait_idle(u64 device);

    // Offscreen render pass, framebuffer, pipeline, command buffer recording, and submit.
    bool create_render_pass(const CreateRenderPassReq& req, u64& out_handle);
    bool destroy_render_pass(u64 device, u64 handle);
    bool create_framebuffer(const CreateFramebufferReq& req, u64& out_handle);
    bool destroy_framebuffer(u64 device, u64 handle);
    bool create_pipeline_layout(u64 device, u64& out_handle);
    bool destroy_pipeline_layout(u64 device, u64 handle);
    bool create_graphics_pipeline(const CreateGraphicsPipelineReq& req, u64& out_handle);
    bool destroy_pipeline(u64 device, u64 handle);
    bool allocate_command_buffer(u64 device, u64 pool, u32 level, u64& out_handle);
    bool free_command_buffer(u64 device, u64 handle);
    bool begin_command_buffer(u64 device, u64 cmd, u32 flags);
    bool end_command_buffer(u64 device, u64 cmd);
    bool cmd_begin_render_pass(const CmdBeginRenderPassReq& req);
    bool cmd_end_render_pass(u64 device, u64 cmd);
    bool cmd_bind_pipeline(u64 device, u64 cmd, u64 pipeline, u32 bind_point);
    bool cmd_draw(const CmdDrawReq& req);
    bool cmd_draw_indexed(const CmdDrawIndexedReq& req);
    bool queue_submit(const SubmitCmdReq& req);
    bool cmd_copy_image_to_buffer(const CmdCopyImageToBufferReq& req);
    bool read_memory(u64 device, u64 memory, u64 offset, void* out_data, u64 size);
    bool write_memory(u64 device, u64 memory, u64 offset, const void* in_data, u64 size);
    bool cmd_bind_vertex_buffer(const CmdBindVertexBufferReq& req);
    bool cmd_bind_index_buffer(const CmdBindIndexBufferReq& req);
    bool cmd_copy_buffer(const CmdCopyBufferReq& req);
    bool cmd_set_viewport(const CmdSetViewportReq& req);
    bool cmd_set_scissor(const CmdSetScissorReq& req);

    // Maps a page-aligned host-allocated memory FD (e.g. dma_buf / memfd) into guest memory.
    bool map_memory(u32 flags, u64 size, u32& out_id, u64& out_guest_addr);

    // Writes a command to the shared SPSC ring and wakes the daemon if it is sleeping.
    bool submit(const Command& cmd, const void* bytes);

    // Waits until the daemon completes submission serial `serial` or `timeout_ms` elapses.
    bool wait(u32 serial, u32 timeout_ms);

    const RingView& ring() const { return ring_; }

private:
    EscapeFn escape_;
    Header* header_ = nullptr;
    RingView ring_{};
};

}  // namespace pntvk
