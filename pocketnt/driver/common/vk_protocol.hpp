// How a future Windows Vulkan ICD (vulkan-1.dll / pntvk.dll) talks to the Android Vulkan daemon
// (pntvk / pntgpu) over a shared memfd ring and SOCK_SEQPACKET socket, matching driver/common/protocol.hpp.
//
// Phase 1 covers loader/ICD discovery, physical device queries, instance/device lifecycle, memory
// and resource creation, and swapchain presentation framing. Every command header is 8-byte aligned.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace pntvk {

using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i32 = int32_t;

constexpr u32 kProtocolVersion = 1;
constexpr u32 kHeaderBytes = 4096;
constexpr int kSocketFd = 3, kRingFd = 4;  // what the Vulkan process gets from the kernel; 0 to 2 are the usual ones
constexpr u32 kRingSize = 16u << 20;  // power of two; follows the header page
constexpr u32 kMaxCommandBytes = 4u << 20;
constexpr u32 kMaxQueryBytes = 64u << 10;
constexpr u64 kMaxMemoryMapBytes = 4ull << 30;
constexpr u32 kEscapeMagic = 0x4B564E50;  // "PNVK"

static_assert((kRingSize & (kRingSize - 1)) == 0, "kRingSize must be a power of two");
static_assert(kHeaderBytes >= 64, "kHeaderBytes must cover Header");

// Shared-memory control page at offset 0 of the memfd mapping.
struct Header {
    volatile u32 head;       // bytes written by guest ICD (monotonically wrapping u32)
    volatile u32 tail;       // bytes consumed by host daemon
    volatile u32 completed;  // last completed submission serial
    volatile u32 sleeping;   // host is waiting on futex(&sleeping)
    volatile u32 waiting;    // guest waiters active on futex(&completed)
    volatile u32 lost;       // 1 if host daemon failed or disconnected
    volatile u32 ready;      // 1 once host daemon initialized the Vulkan device
    u32 version;             // kProtocolVersion
    u32 api_version;         // VK_MAKE_API_VERSION reported by host device
    u32 max_physical_devices;
    u64 timestamp_frequency;
};

// D3DKMTEscape / kernel transport request for Vulkan daemon lifecycle.
struct Escape {
    static constexpr u32 kMagic = kEscapeMagic;
    enum : u32 {
        Connect = 1,
        MapMemoryFd = 2,
        Wake = 3,
        Wait = 4,
        QueryInfo = 5,
        Disconnect = 6,
        Query = 7,
    };
    u32 magic = kMagic;
    u32 op = 0;
    u32 a = 0;
    u32 b = 0;
    u64 p = 0;
};
static_assert(sizeof(Escape) == 24);

// Guest buffer descriptor pointed to by Escape::p when Escape::op == Escape::Query.
struct QueryBuffer {
    u64 in_ptr;
    u64 out_ptr;
    u32 in_size;
    u32 out_size;
    u32 bytes_written;
    u32 op;
};
static_assert(sizeof(QueryBuffer) == 32);

// Control-socket message header sent over SOCK_SEQPACKET between kernel and pntvk daemon.
enum class ControlKind : u32 {
    MapMemoryFd = 1,
    Query = 2,
};

struct ControlHeader {
    ControlKind kind;
    u32 op;
    u32 size;      // payload bytes following this header
    u32 flags;
    u64 arg;       // MapMemoryFd: requested byte size; Query: reserved / handle
};
static_assert(sizeof(ControlHeader) == 24);

// Reply header returned by pntvk daemon for ControlKind::Query.
struct ControlReply {
    i32 status;    // 0 = OK, negative = error
    u32 size;      // payload bytes following this header
};
static_assert(sizeof(ControlReply) == 8);

// Wire opcodes for the command ring.
enum class Op : u32 {
    Pad = 0,
    Ping = 1,
    GetInstanceVersion = 2,
    EnumerateInstanceExtensions = 3,
    EnumeratePhysicalDevices = 4,
    GetPhysicalDeviceProperties = 5,
    GetPhysicalDeviceQueueFamilies = 6,
    GetPhysicalDeviceMemoryProperties = 7,
    GetPhysicalDeviceFeatures = 8,
    CreateInstance = 9,
    DestroyInstance = 10,
    CreateDevice = 11,
    DestroyDevice = 12,
    AllocateMemory = 13,
    FreeMemory = 14,
    CreateBuffer = 15,
    DestroyBuffer = 16,
    CreateImage = 17,
    DestroyImage = 18,
    Present = 19,
    // Phase 2: SPIR-V shaders, command recording, synchronization, and Win32 swapchain presentation.
    CreateShaderModule = 20,
    DestroyShaderModule = 21,
    CreateCommandPool = 22,
    DestroyCommandPool = 23,
    AllocateCommandBuffers = 24,
    BeginCommandBuffer = 25,
    EndCommandBuffer = 26,
    QueueSubmit = 27,
    CreateWin32Surface = 28,
    DestroySurface = 29,
    CreateSwapchain = 30,
    DestroySwapchain = 31,
    AcquireNextImage = 32,
    QueuePresent = 33,
    CreateSemaphore = 34,
    DestroySemaphore = 35,
    CreateFence = 36,
    DestroyFence = 37,
    WaitForFences = 38,
    ResetFences = 39,
    RunTriangleTest = 40,
    GetBufferMemoryRequirements = 41,
    BindBufferMemory = 42,
    GetImageMemoryRequirements = 43,
    BindImageMemory = 44,
    CreateImageView = 45,
    DestroyImageView = 46,
    GetFenceStatus = 47,
    ResetCommandPool = 48,
    DeviceWaitIdle = 49,
    QueueWaitIdle = 50,
    CreateRenderPass = 51,
    DestroyRenderPass = 52,
    CreateFramebuffer = 53,
    DestroyFramebuffer = 54,
    CreatePipelineLayout = 55,
    DestroyPipelineLayout = 56,
    CreateGraphicsPipeline = 57,
    DestroyPipeline = 58,
    FreeCommandBuffers = 59,
    CmdBeginRenderPass = 60,
    CmdEndRenderPass = 61,
    CmdBindPipeline = 62,
    CmdDraw = 63,
    CmdDrawIndexed = 64,
    CmdCopyImageToBuffer = 65,
    ReadMemory = 66,
    WriteMemory = 67,
    CmdBindVertexBuffers = 68,
    CmdBindIndexBuffer = 69,
    CmdCopyBuffer = 70,
    CmdSetViewport = 71,
    CmdSetScissor = 72,
};

// Common header for every ring command; `size` includes this header and must be a multiple of 8.
struct Command {
    Op op;
    u32 size;
};
static_assert(sizeof(Command) == 8);

struct SerialCmd : Command {
    u32 serial;
    u32 reserved;
};
static_assert(sizeof(SerialCmd) == 16);

struct HandleCmd : Command {
    u64 handle;
};
static_assert(sizeof(HandleCmd) == 16);

struct AllocateMemoryCmd : Command {
    u64 device;
    u64 size;
    u32 memory_type_index;
    u32 flags;
    u64 guest_handle;
};
static_assert(sizeof(AllocateMemoryCmd) == 40);

struct CreateBufferCmd : Command {
    u64 device;
    u64 size;
    u32 usage;
    u32 sharing_mode;
    u64 guest_handle;
};
static_assert(sizeof(CreateBufferCmd) == 40);

struct CreateImageCmd : Command {
    u64 device;
    u32 image_type;
    u32 format;
    u32 width;
    u32 height;
    u32 depth;
    u32 mip_levels;
    u32 array_layers;
    u32 samples;
    u32 tiling;
    u32 usage;
    u64 guest_handle;
};
static_assert(sizeof(CreateImageCmd) == 64);

struct PresentCmd : Command {
    u64 device;
    u64 image;
    u32 width;
    u32 height;
    u32 pitch;
    u32 format;
    u64 dst_offset;
};
static_assert(sizeof(PresentCmd) == 48);

// Phase 2 command structs (all 8-byte aligned).
struct CreateShaderModuleCmd : Command {
    u64 device;
    u64 guest_handle;
    u32 code_size;  // byte size of SPIR-V payload immediately following this struct
    u32 reserved;
};
static_assert(sizeof(CreateShaderModuleCmd) == 32);

struct CreateCommandPoolCmd : Command {
    u64 device;
    u64 guest_handle;
    u32 queue_family_index;
    u32 flags;
};
static_assert(sizeof(CreateCommandPoolCmd) == 32);

struct QueueSubmitCmd : Command {
    u64 device;
    u64 queue;
    u64 command_buffer;
    u64 fence;
    u32 serial;
    u32 flags;
};
static_assert(sizeof(QueueSubmitCmd) == 48);

struct CreateWin32SurfaceCmd : Command {
    u64 instance;
    u64 hwnd;
    u64 guest_handle;
};
static_assert(sizeof(CreateWin32SurfaceCmd) == 32);

struct CreateSwapchainCmd : Command {
    u64 device;
    u64 surface;
    u64 guest_handle;
    u32 width;
    u32 height;
    u32 format;
    u32 image_count;
    u32 present_mode;
    u32 reserved;
};
static_assert(sizeof(CreateSwapchainCmd) == 56);

struct QueuePresentCmd : Command {
    u64 device;
    u64 swapchain;
    u32 image_index;
    u32 serial;
};
static_assert(sizeof(QueuePresentCmd) == 32);

// Reply payload for Op::RunTriangleTest (end-to-end guest -> pntvk.dll -> kernel -> daemon GPU test).
struct TriangleTestPayload {
    u8 center_rgba[4];
    u8 corner_rgba[4];
    u32 ok;        // 1 if center is red and corner is black
    i32 vk_result; // last VkResult (0 = VK_SUCCESS)
};
static_assert(sizeof(TriangleTestPayload) == 16);

// Synchronous query request/reply payloads for Vulkan resource lifecycle calls.
struct CreateShaderModuleReq {
    u64 device;
    u32 code_size;  // byte size of SPIR-V payload immediately following this struct
    u32 reserved;
};
static_assert(sizeof(CreateShaderModuleReq) == 16);

struct CreateBufferReq {
    u64 device;
    u64 size;
    u32 usage;
    u32 sharing_mode;
};
static_assert(sizeof(CreateBufferReq) == 24);

struct AllocateMemoryReq {
    u64 device;
    u64 size;
    u32 memory_type_index;
    u32 flags;
};
static_assert(sizeof(AllocateMemoryReq) == 24);

struct BindBufferMemoryReq {
    u64 device;
    u64 buffer;
    u64 memory;
    u64 offset;
};
static_assert(sizeof(BindBufferMemoryReq) == 32);

struct DestroyResourceReq {
    u64 device;
    u64 handle;
};
static_assert(sizeof(DestroyResourceReq) == 16);

struct MemoryRequirementsPayload {
    u64 size;
    u64 alignment;
    u32 memory_type_bits;
    u32 reserved;
};
static_assert(sizeof(MemoryRequirementsPayload) == 24);

struct CreateImageReq {
    u64 device;
    u32 image_type;
    u32 format;
    u32 width;
    u32 height;
    u32 depth;
    u32 mip_levels;
    u32 array_layers;
    u32 samples;
    u32 tiling;
    u32 usage;
    u32 sharing_mode;
    u32 initial_layout;
};
static_assert(sizeof(CreateImageReq) == 56);

struct BindImageMemoryReq {
    u64 device;
    u64 image;
    u64 memory;
    u64 offset;
};
static_assert(sizeof(BindImageMemoryReq) == 32);

struct CreateImageViewReq {
    u64 device;
    u64 image;
    u32 view_type;
    u32 format;
    u32 aspect_mask;
    u32 base_mip_level;
    u32 level_count;
    u32 base_array_layer;
    u32 layer_count;
    u32 reserved;
};
static_assert(sizeof(CreateImageViewReq) == 48);

struct CreateFenceReq {
    u64 device;
    u32 flags;  // bit 0 = VK_FENCE_CREATE_SIGNALED_BIT
    u32 reserved;
};
static_assert(sizeof(CreateFenceReq) == 16);

struct WaitFenceReq {
    u64 device;
    u64 fence;
    u64 timeout_ns;
};
static_assert(sizeof(WaitFenceReq) == 24);

struct ResetCommandPoolReq {
    u64 device;
    u64 pool;
    u32 flags;
    u32 reserved;
};
static_assert(sizeof(ResetCommandPoolReq) == 24);

struct CreateCommandPoolReq {
    u64 device;
    u32 queue_family_index;
    u32 flags;
};
static_assert(sizeof(CreateCommandPoolReq) == 16);

struct CreateRenderPassReq {
    u64 device;
    u32 color_format;
    u32 load_op;
    u32 store_op;
    u32 initial_layout;
    u32 final_layout;
    u32 attachment_layout;  // while it is drawn on
};
static_assert(sizeof(CreateRenderPassReq) == 32);

struct CreateFramebufferReq {
    u64 device;
    u64 render_pass;
    u64 color_view;
    u32 width;
    u32 height;
    u32 layers;
    u32 reserved;
};
static_assert(sizeof(CreateFramebufferReq) == 40);

struct CreateGraphicsPipelineReq {
    u64 device;
    u64 render_pass;
    u64 layout;
    u64 vert_shader;
    u64 frag_shader;
    float viewport[6];  // x, y, width, height, depths
    i32 scissor_x, scissor_y;
    u32 scissor_width, scissor_height;
    u32 topology;
    u32 cull_mode;
    u32 front_face;
    float line_width;
    u32 color_write_mask;
    u32 reserved;
};
static_assert(sizeof(CreateGraphicsPipelineReq) == 104);

struct AllocateCmdBufReq {
    u64 device;
    u64 command_pool;
    u32 level;
    u32 reserved;
};
static_assert(sizeof(AllocateCmdBufReq) == 24);

struct BeginCmdBufReq {
    u64 device;
    u64 cmd;
    u32 flags;
    u32 reserved;
};
static_assert(sizeof(BeginCmdBufReq) == 24);

struct CmdBeginRenderPassReq {
    u64 device;
    u64 cmd;
    u64 render_pass;
    u64 framebuffer;
    i32 x;
    i32 y;
    u32 width;
    u32 height;
    float clear_rgba[4];
};
static_assert(sizeof(CmdBeginRenderPassReq) == 64);

struct CmdBindPipelineReq {
    u64 device;
    u64 cmd;
    u64 pipeline;
    u32 bind_point;
    u32 reserved;
};
static_assert(sizeof(CmdBindPipelineReq) == 32);

struct CmdDrawReq {
    u64 device;
    u64 cmd;
    u32 vertex_count;
    u32 instance_count;
    u32 first_vertex;
    u32 first_instance;
};
static_assert(sizeof(CmdDrawReq) == 32);

struct CmdDrawIndexedReq {
    u64 device;
    u64 cmd;
    u32 index_count;
    u32 instance_count;
    u32 first_index;
    i32 vertex_offset;
    u32 first_instance;
    u32 reserved;
};
static_assert(sizeof(CmdDrawIndexedReq) == 40);

struct SubmitCmdReq {
    u64 device;
    u64 cmd;
    u64 fence;
    u64 wait_semaphore;
    u64 signal_semaphore;
    u32 wait_stage;
    u32 reserved;
};
static_assert(sizeof(SubmitCmdReq) == 48);

struct CmdCopyImageToBufferReq {
    u64 device;
    u64 cmd;
    u64 src_image;
    u64 dst_buffer;
    u64 buffer_offset;
    u32 row_length;
    u32 image_height;
    u32 src_layout;
    u32 aspect_mask;
    u32 mip_level;
    u32 base_layer;
    u32 layer_count;
    i32 x, y, z;
    u32 width;
    u32 height;
    u32 depth;
    u32 reserved;
};
static_assert(sizeof(CmdCopyImageToBufferReq) == 96);

struct MemoryIoReq {
    u64 device;
    u64 memory;
    u64 offset;
    u32 size;
    u32 reserved;
};
static_assert(sizeof(MemoryIoReq) == 32);

struct CmdBindVertexBufferReq {
    u64 device;
    u64 cmd;
    u64 buffer;
    u64 offset;
    u32 binding;
    u32 reserved;
};
static_assert(sizeof(CmdBindVertexBufferReq) == 40);

struct CmdBindIndexBufferReq {
    u64 device;
    u64 cmd;
    u64 buffer;
    u64 offset;
    u32 index_type;
    u32 reserved;
};
static_assert(sizeof(CmdBindIndexBufferReq) == 40);

struct CmdCopyBufferReq {
    u64 device;
    u64 cmd;
    u64 src_buffer;
    u64 dst_buffer;
    u64 src_offset;
    u64 dst_offset;
    u64 size;
};
static_assert(sizeof(CmdCopyBufferReq) == 56);

struct CmdSetViewportReq {
    u64 device;
    u64 cmd;
    float x;
    float y;
    float width;
    float height;
    float min_depth;
    float max_depth;
};
static_assert(sizeof(CmdSetViewportReq) == 40);

struct CmdSetScissorReq {
    u64 device;
    u64 cmd;
    i32 x;
    i32 y;
    u32 width;
    u32 height;
};
static_assert(sizeof(CmdSetScissorReq) == 32);

struct SyncObjCmd : Command {
    u64 device;
    u64 guest_handle;
    u32 flags;
    u32 reserved;
};
static_assert(sizeof(SyncObjCmd) == 32);

// Minimum valid byte size for each opcode; returns 0 for unknown opcodes.
inline constexpr u32 min_command_size(Op op) {
    switch (op) {
    case Op::Pad: return sizeof(Command);
    case Op::Ping:
    case Op::GetInstanceVersion:
    case Op::EnumerateInstanceExtensions:
    case Op::EnumeratePhysicalDevices: return sizeof(SerialCmd);
    case Op::GetPhysicalDeviceProperties:
    case Op::GetPhysicalDeviceQueueFamilies:
    case Op::GetPhysicalDeviceMemoryProperties:
    case Op::GetPhysicalDeviceFeatures:
    case Op::CreateInstance:
    case Op::DestroyInstance:
    case Op::CreateDevice:
    case Op::DestroyDevice:
    case Op::FreeMemory:
    case Op::DestroyBuffer:
    case Op::DestroyImage:
    case Op::DestroyShaderModule:
    case Op::DestroyCommandPool:
    case Op::AllocateCommandBuffers:
    case Op::BeginCommandBuffer:
    case Op::EndCommandBuffer:
    case Op::DestroySurface:
    case Op::DestroySwapchain:
    case Op::AcquireNextImage:
    case Op::DestroySemaphore:
    case Op::DestroyFence:
    case Op::WaitForFences:
    case Op::ResetFences:
    case Op::RunTriangleTest:
    case Op::GetBufferMemoryRequirements:
    case Op::BindBufferMemory:
    case Op::GetImageMemoryRequirements:
    case Op::BindImageMemory:
    case Op::CreateImageView:
    case Op::DestroyImageView:
    case Op::GetFenceStatus:
    case Op::ResetCommandPool:
    case Op::DeviceWaitIdle:
    case Op::QueueWaitIdle:
    case Op::CreateRenderPass:
    case Op::DestroyRenderPass:
    case Op::CreateFramebuffer:
    case Op::DestroyFramebuffer:
    case Op::CreatePipelineLayout:
    case Op::DestroyPipelineLayout:
    case Op::CreateGraphicsPipeline:
    case Op::DestroyPipeline:
    case Op::FreeCommandBuffers:
    case Op::CmdBeginRenderPass:
    case Op::CmdEndRenderPass:
    case Op::CmdBindPipeline:
    case Op::CmdDraw:
    case Op::CmdDrawIndexed:
    case Op::CmdCopyImageToBuffer:
    case Op::ReadMemory:
    case Op::WriteMemory:
    case Op::CmdBindVertexBuffers:
    case Op::CmdBindIndexBuffer:
    case Op::CmdCopyBuffer:
    case Op::CmdSetViewport:
    case Op::CmdSetScissor: return sizeof(HandleCmd);
    case Op::AllocateMemory: return sizeof(AllocateMemoryCmd);
    case Op::CreateBuffer: return sizeof(CreateBufferCmd);
    case Op::CreateImage: return sizeof(CreateImageCmd);
    case Op::Present: return sizeof(PresentCmd);
    case Op::CreateShaderModule: return sizeof(CreateShaderModuleCmd);
    case Op::CreateCommandPool: return sizeof(CreateCommandPoolCmd);
    case Op::QueueSubmit: return sizeof(QueueSubmitCmd);
    case Op::CreateWin32Surface: return sizeof(CreateWin32SurfaceCmd);
    case Op::CreateSwapchain: return sizeof(CreateSwapchainCmd);
    case Op::QueuePresent: return sizeof(QueuePresentCmd);
    case Op::CreateSemaphore:
    case Op::CreateFence: return sizeof(SyncObjCmd);
    }
    return 0;
}

inline constexpr bool is_valid_command_header(const Command& cmd) {
    if ((cmd.size & 7u) != 0) return false;
    if (cmd.size < sizeof(Command) || cmd.size > kMaxCommandBytes) return false;
    const u32 min_sz = min_command_size(cmd.op);
    return min_sz != 0 && cmd.size >= min_sz;
}

// Phase 1 query response payloads returned over the daemon's reply socket (no Vulkan headers needed).
constexpr u32 kMaxNameBytes = 256;
constexpr u32 kMaxMemoryTypes = 32;
constexpr u32 kMaxMemoryHeaps = 16;

struct ExtensionPropertyPayload {
    char name[kMaxNameBytes];
    u32 spec_version;
    u32 reserved;
};
static_assert(sizeof(ExtensionPropertyPayload) == 264);

struct PhysicalDevicePropsPayload {
    u32 api_version;
    u32 driver_version;
    u32 vendor_id;
    u32 device_id;
    u32 device_type;
    u32 max_image_dimension_2d;
    u32 max_bound_descriptor_sets;
    u32 max_push_constants_size;
    u64 min_uniform_buffer_offset_alignment;
    u64 min_storage_buffer_offset_alignment;
    char device_name[kMaxNameBytes];
    u8 pipeline_cache_uuid[16];
};
static_assert(sizeof(PhysicalDevicePropsPayload) == 320);

struct QueueFamilyPropsPayload {
    u32 queue_flags;
    u32 queue_count;
    u32 timestamp_valid_bits;
    u32 min_image_transfer_granularity[3];
};
static_assert(sizeof(QueueFamilyPropsPayload) == 24);

struct MemoryTypePayload {
    u32 property_flags;
    u32 heap_index;
};
static_assert(sizeof(MemoryTypePayload) == 8);

struct MemoryHeapPayload {
    u64 size;
    u32 flags;
    u32 reserved;
};
static_assert(sizeof(MemoryHeapPayload) == 16);

struct MemoryPropertiesPayload {
    u32 memory_type_count;
    u32 memory_heap_count;
    MemoryTypePayload memory_types[kMaxMemoryTypes];
    MemoryHeapPayload memory_heaps[kMaxMemoryHeaps];
};
static_assert(sizeof(MemoryPropertiesPayload) == 520);

struct PhysicalDeviceFeaturesPayload {
    u64 bitmask_lo;  // packed core Vulkan 1.0 VkPhysicalDeviceFeatures flags
    u64 bitmask_hi;
};
static_assert(sizeof(PhysicalDeviceFeaturesPayload) == 16);

}  // namespace pntvk
