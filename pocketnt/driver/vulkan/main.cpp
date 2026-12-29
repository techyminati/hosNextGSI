// pntvk: Android-side Vulkan daemon for Windows Vulkan programs (driver/vulkan).
// Mirrors pntgpu (driver/gpu/server.cpp):
//   descriptor 3: SOCK_SEQPACKET control socket to the kernel (queries + memory FD passing)
//   descriptor 4: shared memfd containing pntvk::Header + pntvk::kRingSize command ring
//
// Supports `pntvk --probe` to check Vulkan availability and print basic device info.
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/memfd.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "../common/vk_protocol.hpp"
#include "daemon_loop.hpp"
#include "handle_table.hpp"
#include "ring.hpp"
#include "server_dispatch.hpp"
#include "triangle.hpp"

using namespace pntvk;

namespace {

void wake_all(volatile u32* word) {
    syscall(SYS_futex, word, FUTEX_WAKE, INT32_MAX, nullptr, nullptr, 0);
}

struct PhysicalDeviceState {
    VkPhysicalDevice device = VK_NULL_HANDLE;
    VkPhysicalDeviceProperties props{};
    VkPhysicalDeviceFeatures features{};
    VkPhysicalDeviceMemoryProperties memory{};
    std::vector<VkQueueFamilyProperties> queues;
};

struct LogicalDeviceState {
    VkDevice device = VK_NULL_HANDLE;
    VkQueue queue = VK_NULL_HANDLE;
    u32 queue_family = 0;
};

struct ShaderModuleState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkShaderModule module = VK_NULL_HANDLE;
};

struct BufferState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkBuffer buffer = VK_NULL_HANDLE;
    u64 size = 0;
};

struct MemoryState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkDeviceMemory memory = VK_NULL_HANDLE;
    u64 size = 0;
};

struct ImageState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkImage image = VK_NULL_HANDLE;
};

struct ImageViewState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkImageView view = VK_NULL_HANDLE;
};

struct FenceState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;
};

struct SemaphoreState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkSemaphore semaphore = VK_NULL_HANDLE;
};

struct CommandPoolState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkCommandPool pool = VK_NULL_HANDLE;
};

struct RenderPassState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkRenderPass rp = VK_NULL_HANDLE;
};

struct FramebufferState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkFramebuffer fb = VK_NULL_HANDLE;
};

struct PipelineLayoutState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkPipelineLayout layout = VK_NULL_HANDLE;
};

struct PipelineState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkPipeline pipeline = VK_NULL_HANDLE;
};

struct CommandBufferState {
    u64 owner_device = 0;
    VkDevice device = VK_NULL_HANDLE;
    VkCommandPool pool = VK_NULL_HANDLE;
    VkCommandBuffer cmd = VK_NULL_HANDLE;
};

struct VulkanDaemon final : ControlHandler, Backend {
    Header* header = nullptr;
    VkInstance instance = VK_NULL_HANDLE;
    u32 api_version = VK_API_VERSION_1_0;
    std::vector<VkExtensionProperties> instance_exts;
    std::vector<u64> physical_handles;
    HandleTable<PhysicalDeviceState> physicals;
    HandleTable<LogicalDeviceState> devices;
    HandleTable<ShaderModuleState> shaders;
    HandleTable<BufferState> buffers;
    HandleTable<MemoryState> memories;
    HandleTable<ImageState> images;
    HandleTable<ImageViewState> image_views;
    HandleTable<FenceState> fences;
    HandleTable<SemaphoreState> semaphores;
    HandleTable<CommandPoolState> command_pools;
    HandleTable<RenderPassState> render_passes;
    HandleTable<FramebufferState> framebuffers;
    HandleTable<PipelineLayoutState> pipeline_layouts;
    HandleTable<PipelineState> pipelines;
    HandleTable<CommandBufferState> command_buffers;
    u32 next_mem_id = 1;

    bool init(bool probe) {
        if (vkEnumerateInstanceVersion) {
            if (vkEnumerateInstanceVersion(&api_version) != VK_SUCCESS) api_version = VK_API_VERSION_1_0;
        }
        u32 ext_count = 0;
        if (vkEnumerateInstanceExtensionProperties(nullptr, &ext_count, nullptr) == VK_SUCCESS && ext_count) {
            instance_exts.resize(ext_count);
            if (vkEnumerateInstanceExtensionProperties(nullptr, &ext_count, instance_exts.data()) != VK_SUCCESS) {
                instance_exts.clear();
            } else {
                instance_exts.resize(ext_count);
            }
        }

        VkApplicationInfo app{};
        app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        app.pApplicationName = "PocketNT pntvk";
        app.apiVersion = api_version;

        VkInstanceCreateInfo ci{};
        ci.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        ci.pApplicationInfo = &app;
        if (vkCreateInstance(&ci, nullptr, &instance) != VK_SUCCESS) {
            if (probe) std::puts("no: vkCreateInstance failed");
            return false;
        }

        u32 dev_count = 0;
        if (vkEnumeratePhysicalDevices(instance, &dev_count, nullptr) != VK_SUCCESS || dev_count == 0) {
            if (probe) std::puts("no: no Vulkan physical device");
            return false;
        }
        std::vector<VkPhysicalDevice> devs(dev_count);
        if (vkEnumeratePhysicalDevices(instance, &dev_count, devs.data()) != VK_SUCCESS || dev_count == 0) {
            if (probe) std::puts("no: vkEnumeratePhysicalDevices failed");
            return false;
        }
        devs.resize(dev_count);

        for (VkPhysicalDevice pd : devs) {
            auto st = std::make_shared<PhysicalDeviceState>();
            st->device = pd;
            vkGetPhysicalDeviceProperties(pd, &st->props);
            vkGetPhysicalDeviceFeatures(pd, &st->features);
            vkGetPhysicalDeviceMemoryProperties(pd, &st->memory);
            u32 qn = 0;
            vkGetPhysicalDeviceQueueFamilyProperties(pd, &qn, nullptr);
            if (qn) {
                st->queues.resize(qn);
                vkGetPhysicalDeviceQueueFamilyProperties(pd, &qn, st->queues.data());
                st->queues.resize(qn);
            }
            const u64 h = physicals.insert(std::move(st));
            if (h) physical_handles.push_back(h);
        }

        if (probe) {
            auto first = physicals.get(physical_handles[0]);
            const u32 v = first ? first->props.apiVersion : api_version;
            std::printf("gpu %s\nvulkan %u.%u.%u\ndevices %zu\nok\n",
                        first ? first->props.deviceName : "unknown",
                        VK_API_VERSION_MAJOR(v), VK_API_VERSION_MINOR(v), VK_API_VERSION_PATCH(v),
                        physical_handles.size());
        }
        return !physical_handles.empty();
    }

    ~VulkanDaemon() override {
        // The process ends with it, and the driver frees what programs left behind, devices too.
        instance = VK_NULL_HANDLE;
    }

    static u64 read_handle(const u8* in, u32 in_size) {
        if (in_size < sizeof(u64)) return 0;
        u64 h = 0;
        std::memcpy(&h, in, sizeof(h));
        return h;
    }

    i32 on_query(Op op, const u8* in, u32 in_size, std::vector<u8>& out) override {
        out.clear();
        switch (op) {
        case Op::Ping:
            return 0;
        case Op::GetInstanceVersion: {
            out.resize(sizeof(u32));
            std::memcpy(out.data(), &api_version, sizeof(u32));
            return 0;
        }
        case Op::EnumerateInstanceExtensions: {
            const size_t max_items = kMaxQueryBytes / sizeof(ExtensionPropertyPayload);
            const size_t count = std::min(instance_exts.size(), max_items);
            out.resize(count * sizeof(ExtensionPropertyPayload));
            for (size_t i = 0; i < count; ++i) {
                ExtensionPropertyPayload p{};
                std::strncpy(p.name, instance_exts[i].extensionName, sizeof(p.name) - 1);
                p.spec_version = instance_exts[i].specVersion;
                std::memcpy(out.data() + i * sizeof(p), &p, sizeof(p));
            }
            return 0;
        }
        case Op::EnumeratePhysicalDevices: {
            out.resize(physical_handles.size() * sizeof(u64));
            if (!physical_handles.empty()) {
                std::memcpy(out.data(), physical_handles.data(), out.size());
            }
            return 0;
        }
        case Op::GetPhysicalDeviceProperties: {
            auto st = physicals.get(read_handle(in, in_size));
            if (!st) return -1;
            PhysicalDevicePropsPayload p{};
            p.api_version = st->props.apiVersion;
            p.driver_version = st->props.driverVersion;
            p.vendor_id = st->props.vendorID;
            p.device_id = st->props.deviceID;
            p.device_type = static_cast<u32>(st->props.deviceType);
            p.max_image_dimension_2d = st->props.limits.maxImageDimension2D;
            p.max_bound_descriptor_sets = st->props.limits.maxBoundDescriptorSets;
            p.max_push_constants_size = st->props.limits.maxPushConstantsSize;
            p.min_uniform_buffer_offset_alignment = st->props.limits.minUniformBufferOffsetAlignment;
            p.min_storage_buffer_offset_alignment = st->props.limits.minStorageBufferOffsetAlignment;
            std::strncpy(p.device_name, st->props.deviceName, sizeof(p.device_name) - 1);
            std::memcpy(p.pipeline_cache_uuid, st->props.pipelineCacheUUID, sizeof(p.pipeline_cache_uuid));
            out.resize(sizeof(p));
            std::memcpy(out.data(), &p, sizeof(p));
            return 0;
        }
        case Op::GetPhysicalDeviceQueueFamilies: {
            auto st = physicals.get(read_handle(in, in_size));
            if (!st) return -1;
            const size_t max_items = kMaxQueryBytes / sizeof(QueueFamilyPropsPayload);
            const size_t count = std::min(st->queues.size(), max_items);
            out.resize(count * sizeof(QueueFamilyPropsPayload));
            for (size_t i = 0; i < count; ++i) {
                QueueFamilyPropsPayload p{};
                p.queue_flags = st->queues[i].queueFlags;
                p.queue_count = st->queues[i].queueCount;
                p.timestamp_valid_bits = st->queues[i].timestampValidBits;
                p.min_image_transfer_granularity[0] = st->queues[i].minImageTransferGranularity.width;
                p.min_image_transfer_granularity[1] = st->queues[i].minImageTransferGranularity.height;
                p.min_image_transfer_granularity[2] = st->queues[i].minImageTransferGranularity.depth;
                std::memcpy(out.data() + i * sizeof(p), &p, sizeof(p));
            }
            return 0;
        }
        case Op::GetPhysicalDeviceMemoryProperties: {
            auto st = physicals.get(read_handle(in, in_size));
            if (!st) return -1;
            MemoryPropertiesPayload p{};
            p.memory_type_count = std::min<u32>(st->memory.memoryTypeCount, kMaxMemoryTypes);
            p.memory_heap_count = std::min<u32>(st->memory.memoryHeapCount, kMaxMemoryHeaps);
            for (u32 i = 0; i < p.memory_type_count; ++i) {
                p.memory_types[i].property_flags = st->memory.memoryTypes[i].propertyFlags;
                p.memory_types[i].heap_index = st->memory.memoryTypes[i].heapIndex;
            }
            for (u32 i = 0; i < p.memory_heap_count; ++i) {
                p.memory_heaps[i].size = st->memory.memoryHeaps[i].size;
                p.memory_heaps[i].flags = st->memory.memoryHeaps[i].flags;
            }
            out.resize(sizeof(p));
            std::memcpy(out.data(), &p, sizeof(p));
            return 0;
        }
        case Op::GetPhysicalDeviceFeatures: {
            auto st = physicals.get(read_handle(in, in_size));
            if (!st) return -1;
            PhysicalDeviceFeaturesPayload p{};
            // Pack the 55 VkBool32 fields of VkPhysicalDeviceFeatures into 64 bits.
            const auto* fields = reinterpret_cast<const VkBool32*>(&st->features);
            for (u32 i = 0; i < 55; ++i) {
                if (fields[i]) p.bitmask_lo |= (1ull << i);
            }
            out.resize(sizeof(p));
            std::memcpy(out.data(), &p, sizeof(p));
            return 0;
        }
        case Op::CreateDevice: {
            auto pd = physicals.get(read_handle(in, in_size));
            if (!pd) return -1;
            u32 qfam = 0;
            for (u32 i = 0; i < pd->queues.size(); ++i) {
                if (pd->queues[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) {
                    qfam = i;
                    break;
                }
            }
            const float prio = 1.0f;
            VkDeviceQueueCreateInfo qci{};
            qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
            qci.queueFamilyIndex = qfam;
            qci.queueCount = 1;
            qci.pQueuePriorities = &prio;
            VkDeviceCreateInfo dci{};
            dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
            dci.queueCreateInfoCount = 1;
            dci.pQueueCreateInfos = &qci;
            VkDevice dev = VK_NULL_HANDLE;
            if (vkCreateDevice(pd->device, &dci, nullptr, &dev) != VK_SUCCESS || dev == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<LogicalDeviceState>();
            st->device = dev;
            st->queue_family = qfam;
            vkGetDeviceQueue(dev, qfam, 0, &st->queue);
            const u64 dh = devices.insert(std::move(st));
            if (!dh) {
                vkDestroyDevice(dev, nullptr);
                return -1;
            }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &dh, sizeof(u64));
            return 0;
        }
        case Op::DestroyDevice: {
            const u64 dh = read_handle(in, in_size);
            auto st = devices.get(dh);
            if (!st) return -1;
            devices.erase(dh);
            if (st->device != VK_NULL_HANDLE) {
                vkDeviceWaitIdle(st->device);
                auto owned = [dh](const auto& o) { return o.owner_device == dh; };
                (void)command_buffers.take_if(owned);
                for (auto& p : command_pools.take_if(owned)) vkDestroyCommandPool(p->device, p->pool, nullptr);
                for (auto& pl : pipelines.take_if(owned)) vkDestroyPipeline(pl->device, pl->pipeline, nullptr);
                for (auto& lo : pipeline_layouts.take_if(owned)) vkDestroyPipelineLayout(lo->device, lo->layout, nullptr);
                for (auto& fb : framebuffers.take_if(owned)) vkDestroyFramebuffer(fb->device, fb->fb, nullptr);
                for (auto& rp : render_passes.take_if(owned)) vkDestroyRenderPass(rp->device, rp->rp, nullptr);
                for (auto& iv : image_views.take_if(owned)) vkDestroyImageView(iv->device, iv->view, nullptr);
                for (auto& im : images.take_if(owned)) vkDestroyImage(im->device, im->image, nullptr);
                for (auto& b : buffers.take_if(owned)) vkDestroyBuffer(b->device, b->buffer, nullptr);
                for (auto& sh : shaders.take_if(owned)) vkDestroyShaderModule(sh->device, sh->module, nullptr);
                for (auto& f : fences.take_if(owned)) vkDestroyFence(f->device, f->fence, nullptr);
                for (auto& s : semaphores.take_if(owned)) vkDestroySemaphore(s->device, s->semaphore, nullptr);
                for (auto& m : memories.take_if(owned)) vkFreeMemory(m->device, m->memory, nullptr);
                vkDestroyDevice(st->device, nullptr);
            }
            return 0;
        }
        case Op::DeviceWaitIdle: {
            auto st = devices.get(read_handle(in, in_size));
            if (!st || st->device == VK_NULL_HANDLE) return -1;
            return vkDeviceWaitIdle(st->device) == VK_SUCCESS ? 0 : -1;
        }
        case Op::QueueWaitIdle: {
            auto st = devices.get(read_handle(in, in_size));
            if (!st || st->queue == VK_NULL_HANDLE) return -1;
            return vkQueueWaitIdle(st->queue) == VK_SUCCESS ? 0 : -1;
        }
        case Op::RunTriangleTest: {
            const u64 ph = in_size >= sizeof(u64) ? read_handle(in, in_size)
                                                  : (physical_handles.empty() ? 0 : physical_handles[0]);
            auto pd = physicals.get(ph);
            if (!pd) return -1;
            TriangleTestPayload res{};
            (void)run_triangle_test(pd->device, &res);
            out.resize(sizeof(res));
            std::memcpy(out.data(), &res, sizeof(res));
            return 0;
        }
        case Op::CreateShaderModule: {
            if (in_size < sizeof(CreateShaderModuleReq)) return -1;
            CreateShaderModuleReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto dev = devices.get(req.device);
            if (!dev || req.code_size < 20 || (req.code_size & 3u) != 0) return -1;
            if (sizeof(req) + req.code_size > in_size) return -1;
            u32 magic = 0;
            std::memcpy(&magic, in + sizeof(req), sizeof(magic));
            if (magic != 0x07230203u) return -1;
            VkShaderModuleCreateInfo smci{};
            smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
            smci.codeSize = req.code_size;
            smci.pCode = reinterpret_cast<const uint32_t*>(in + sizeof(req));
            VkShaderModule mod = VK_NULL_HANDLE;
            if (vkCreateShaderModule(dev->device, &smci, nullptr, &mod) != VK_SUCCESS || mod == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<ShaderModuleState>();
            st->owner_device = req.device;
            st->device = dev->device;
            st->module = mod;
            const u64 h = shaders.insert(std::move(st));
            if (!h) {
                vkDestroyShaderModule(dev->device, mod, nullptr);
                return -1;
            }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(u64));
            return 0;
        }
        case Op::DestroyShaderModule: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = shaders.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            shaders.erase(req.handle);
            if (st->module != VK_NULL_HANDLE) vkDestroyShaderModule(st->device, st->module, nullptr);
            return 0;
        }
        case Op::CreateBuffer: {
            if (in_size < sizeof(CreateBufferReq)) return -1;
            CreateBufferReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto dev = devices.get(req.device);
            if (!dev || !req.size) return -1;
            VkBufferCreateInfo bci{};
            bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
            bci.size = req.size;
            bci.usage = req.usage;
            bci.sharingMode = static_cast<VkSharingMode>(req.sharing_mode);
            VkBuffer buf = VK_NULL_HANDLE;
            if (vkCreateBuffer(dev->device, &bci, nullptr, &buf) != VK_SUCCESS || buf == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<BufferState>();
            st->owner_device = req.device;
            st->device = dev->device;
            st->buffer = buf;
            st->size = req.size;
            const u64 h = buffers.insert(std::move(st));
            if (!h) {
                vkDestroyBuffer(dev->device, buf, nullptr);
                return -1;
            }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(u64));
            return 0;
        }
        case Op::DestroyBuffer: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = buffers.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            buffers.erase(req.handle);
            if (st->buffer != VK_NULL_HANDLE) vkDestroyBuffer(st->device, st->buffer, nullptr);
            return 0;
        }
        case Op::GetBufferMemoryRequirements: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = buffers.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            VkMemoryRequirements mr{};
            vkGetBufferMemoryRequirements(st->device, st->buffer, &mr);
            MemoryRequirementsPayload p{};
            p.size = mr.size;
            p.alignment = mr.alignment;
            p.memory_type_bits = mr.memoryTypeBits;
            out.resize(sizeof(p));
            std::memcpy(out.data(), &p, sizeof(p));
            return 0;
        }
        case Op::AllocateMemory: {
            if (in_size < sizeof(AllocateMemoryReq)) return -1;
            AllocateMemoryReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto dev = devices.get(req.device);
            if (!dev || !req.size || req.size > kMaxMemoryMapBytes) return -1;
            VkMemoryAllocateInfo mai{};
            mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
            mai.allocationSize = req.size;
            mai.memoryTypeIndex = req.memory_type_index;
            VkDeviceMemory mem = VK_NULL_HANDLE;
            if (vkAllocateMemory(dev->device, &mai, nullptr, &mem) != VK_SUCCESS || mem == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<MemoryState>();
            st->owner_device = req.device;
            st->device = dev->device;
            st->memory = mem;
            st->size = req.size;
            const u64 h = memories.insert(std::move(st));
            if (!h) {
                vkFreeMemory(dev->device, mem, nullptr);
                return -1;
            }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(u64));
            return 0;
        }
        case Op::FreeMemory: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = memories.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            memories.erase(req.handle);
            if (st->memory != VK_NULL_HANDLE) vkFreeMemory(st->device, st->memory, nullptr);
            return 0;
        }
        case Op::BindBufferMemory: {
            if (in_size < sizeof(BindBufferMemoryReq)) return -1;
            BindBufferMemoryReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto bst = buffers.get(req.buffer);
            auto mst = memories.get(req.memory);
            if (!bst || !mst || bst->owner_device != req.device || mst->owner_device != req.device) return -1;
            if (req.offset > mst->size) return -1;
            return vkBindBufferMemory(bst->device, bst->buffer, mst->memory, req.offset) == VK_SUCCESS ? 0 : -1;
        }
        case Op::CreateImage: {
            if (in_size < sizeof(CreateImageReq)) return -1;
            CreateImageReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto dev = devices.get(req.device);
            if (!dev || !req.width || !req.height || !req.depth || !req.mip_levels || !req.array_layers) return -1;
            VkImageCreateInfo ici{};
            ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
            ici.imageType = static_cast<VkImageType>(req.image_type);
            ici.format = static_cast<VkFormat>(req.format);
            ici.extent = {req.width, req.height, req.depth};
            ici.mipLevels = req.mip_levels;
            ici.arrayLayers = req.array_layers;
            ici.samples = static_cast<VkSampleCountFlagBits>(req.samples ? req.samples : 1);
            ici.tiling = static_cast<VkImageTiling>(req.tiling);
            ici.usage = req.usage;
            ici.sharingMode = static_cast<VkSharingMode>(req.sharing_mode);
            ici.initialLayout = static_cast<VkImageLayout>(req.initial_layout);
            VkImage img = VK_NULL_HANDLE;
            if (vkCreateImage(dev->device, &ici, nullptr, &img) != VK_SUCCESS || img == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<ImageState>();
            st->owner_device = req.device;
            st->device = dev->device;
            st->image = img;
            const u64 h = images.insert(std::move(st));
            if (!h) {
                vkDestroyImage(dev->device, img, nullptr);
                return -1;
            }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(u64));
            return 0;
        }
        case Op::DestroyImage: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = images.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            images.erase(req.handle);
            if (st->image != VK_NULL_HANDLE) vkDestroyImage(st->device, st->image, nullptr);
            return 0;
        }
        case Op::GetImageMemoryRequirements: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = images.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            VkMemoryRequirements mr{};
            vkGetImageMemoryRequirements(st->device, st->image, &mr);
            MemoryRequirementsPayload p{};
            p.size = mr.size;
            p.alignment = mr.alignment;
            p.memory_type_bits = mr.memoryTypeBits;
            out.resize(sizeof(p));
            std::memcpy(out.data(), &p, sizeof(p));
            return 0;
        }
        case Op::BindImageMemory: {
            if (in_size < sizeof(BindImageMemoryReq)) return -1;
            BindImageMemoryReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto ist = images.get(req.image);
            auto mst = memories.get(req.memory);
            if (!ist || !mst || ist->owner_device != req.device || mst->owner_device != req.device) return -1;
            if (req.offset > mst->size) return -1;
            return vkBindImageMemory(ist->device, ist->image, mst->memory, req.offset) == VK_SUCCESS ? 0 : -1;
        }
        case Op::CreateImageView: {
            if (in_size < sizeof(CreateImageViewReq)) return -1;
            CreateImageViewReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto ist = images.get(req.image);
            if (!ist || ist->owner_device != req.device) return -1;
            VkImageViewCreateInfo ivci{};
            ivci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
            ivci.image = ist->image;
            ivci.viewType = static_cast<VkImageViewType>(req.view_type);
            ivci.format = static_cast<VkFormat>(req.format);
            ivci.subresourceRange = {req.aspect_mask, req.base_mip_level, req.level_count,
                                     req.base_array_layer, req.layer_count};
            VkImageView view = VK_NULL_HANDLE;
            if (vkCreateImageView(ist->device, &ivci, nullptr, &view) != VK_SUCCESS || view == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<ImageViewState>();
            st->owner_device = req.device;
            st->device = ist->device;
            st->view = view;
            const u64 h = image_views.insert(std::move(st));
            if (!h) {
                vkDestroyImageView(ist->device, view, nullptr);
                return -1;
            }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(u64));
            return 0;
        }
        case Op::DestroyImageView: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = image_views.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            image_views.erase(req.handle);
            if (st->view != VK_NULL_HANDLE) vkDestroyImageView(st->device, st->view, nullptr);
            return 0;
        }
        case Op::CreateFence: {
            if (in_size < sizeof(CreateFenceReq)) return -1;
            CreateFenceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto dev = devices.get(req.device);
            if (!dev) return -1;
            VkFenceCreateInfo fci{};
            fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
            fci.flags = req.flags;
            VkFence f = VK_NULL_HANDLE;
            if (vkCreateFence(dev->device, &fci, nullptr, &f) != VK_SUCCESS || f == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<FenceState>();
            st->owner_device = req.device;
            st->device = dev->device;
            st->fence = f;
            const u64 h = fences.insert(std::move(st));
            if (!h) {
                vkDestroyFence(dev->device, f, nullptr);
                return -1;
            }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(u64));
            return 0;
        }
        case Op::DestroyFence: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = fences.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            fences.erase(req.handle);
            if (st->fence != VK_NULL_HANDLE) vkDestroyFence(st->device, st->fence, nullptr);
            return 0;
        }
        case Op::GetFenceStatus: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = fences.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            const i32 status = static_cast<i32>(vkGetFenceStatus(st->device, st->fence));
            out.resize(sizeof(i32));
            std::memcpy(out.data(), &status, sizeof(status));
            return 0;
        }
        case Op::WaitForFences: {
            if (in_size < sizeof(WaitFenceReq)) return -1;
            WaitFenceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = fences.get(req.fence);
            if (!st || st->owner_device != req.device) return -1;
            const i32 res = static_cast<i32>(vkWaitForFences(st->device, 1, &st->fence, VK_TRUE, req.timeout_ns));
            out.resize(sizeof(i32));
            std::memcpy(out.data(), &res, sizeof(res));
            return 0;
        }
        case Op::ResetFences: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = fences.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            return vkResetFences(st->device, 1, &st->fence) == VK_SUCCESS ? 0 : -1;
        }
        case Op::CreateSemaphore: {
            const u64 dh = read_handle(in, in_size);
            auto dev = devices.get(dh);
            if (!dev) return -1;
            VkSemaphoreCreateInfo sci{};
            sci.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO;
            VkSemaphore sem = VK_NULL_HANDLE;
            if (vkCreateSemaphore(dev->device, &sci, nullptr, &sem) != VK_SUCCESS || sem == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<SemaphoreState>();
            st->owner_device = dh;
            st->device = dev->device;
            st->semaphore = sem;
            const u64 h = semaphores.insert(std::move(st));
            if (!h) {
                vkDestroySemaphore(dev->device, sem, nullptr);
                return -1;
            }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(u64));
            return 0;
        }
        case Op::DestroySemaphore: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = semaphores.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            semaphores.erase(req.handle);
            if (st->semaphore != VK_NULL_HANDLE) vkDestroySemaphore(st->device, st->semaphore, nullptr);
            return 0;
        }
        case Op::CreateCommandPool: {
            if (in_size < sizeof(CreateCommandPoolReq)) return -1;
            CreateCommandPoolReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto dev = devices.get(req.device);
            if (!dev) return -1;
            VkCommandPoolCreateInfo cpci{};
            cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
            cpci.queueFamilyIndex = req.queue_family_index;
            cpci.flags = req.flags;
            VkCommandPool pool = VK_NULL_HANDLE;
            if (vkCreateCommandPool(dev->device, &cpci, nullptr, &pool) != VK_SUCCESS || pool == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<CommandPoolState>();
            st->owner_device = req.device;
            st->device = dev->device;
            st->pool = pool;
            const u64 h = command_pools.insert(std::move(st));
            if (!h) {
                vkDestroyCommandPool(dev->device, pool, nullptr);
                return -1;
            }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(u64));
            return 0;
        }
        case Op::DestroyCommandPool: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = command_pools.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            command_pools.erase(req.handle);
            (void)command_buffers.take_if([&](const CommandBufferState& c) { return c.pool == st->pool; });  // they go with it
            if (st->pool != VK_NULL_HANDLE) vkDestroyCommandPool(st->device, st->pool, nullptr);
            return 0;
        }
        case Op::ResetCommandPool: {
            if (in_size < sizeof(ResetCommandPoolReq)) return -1;
            ResetCommandPoolReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = command_pools.get(req.pool);
            if (!st || st->owner_device != req.device) return -1;
            return vkResetCommandPool(st->device, st->pool, req.flags) == VK_SUCCESS ? 0 : -1;
        }
        case Op::CreateRenderPass: {
            if (in_size < sizeof(CreateRenderPassReq)) return -1;
            CreateRenderPassReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto dev = devices.get(req.device);
            if (!dev) return -1;
            VkAttachmentDescription att{};
            att.format = static_cast<VkFormat>(req.color_format);
            att.samples = VK_SAMPLE_COUNT_1_BIT;
            att.loadOp = static_cast<VkAttachmentLoadOp>(req.load_op);
            att.storeOp = static_cast<VkAttachmentStoreOp>(req.store_op);
            att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
            att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
            att.initialLayout = static_cast<VkImageLayout>(req.initial_layout);
            att.finalLayout = static_cast<VkImageLayout>(req.final_layout);
            VkAttachmentReference cref{0, static_cast<VkImageLayout>(req.attachment_layout)};
            VkSubpassDescription sub{};
            sub.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
            sub.colorAttachmentCount = 1;
            sub.pColorAttachments = &cref;
            VkRenderPassCreateInfo rci{};
            rci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
            rci.attachmentCount = 1;
            rci.pAttachments = &att;
            rci.subpassCount = 1;
            rci.pSubpasses = &sub;
            VkRenderPass rp = VK_NULL_HANDLE;
            if (vkCreateRenderPass(dev->device, &rci, nullptr, &rp) != VK_SUCCESS || rp == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<RenderPassState>();
            st->owner_device = req.device;
            st->device = dev->device;
            st->rp = rp;
            const u64 h = render_passes.insert(std::move(st));
            if (!h) { vkDestroyRenderPass(dev->device, rp, nullptr); return -1; }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(h));
            return 0;
        }
        case Op::DestroyRenderPass: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = render_passes.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            render_passes.erase(req.handle);
            vkDestroyRenderPass(st->device, st->rp, nullptr);
            return 0;
        }
        case Op::CreateFramebuffer: {
            if (in_size < sizeof(CreateFramebufferReq)) return -1;
            CreateFramebufferReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto rps = render_passes.get(req.render_pass);
            auto ivs = image_views.get(req.color_view);
            if (!rps || !ivs || rps->owner_device != req.device || ivs->owner_device != req.device) return -1;
            if (!req.width || !req.height || !req.layers) return -1;
            VkFramebufferCreateInfo fci{};
            fci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
            fci.renderPass = rps->rp;
            fci.attachmentCount = 1;
            fci.pAttachments = &ivs->view;
            fci.width = req.width;
            fci.height = req.height;
            fci.layers = req.layers;
            VkFramebuffer fb = VK_NULL_HANDLE;
            if (vkCreateFramebuffer(rps->device, &fci, nullptr, &fb) != VK_SUCCESS || fb == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<FramebufferState>();
            st->owner_device = req.device;
            st->device = rps->device;
            st->fb = fb;
            const u64 h = framebuffers.insert(std::move(st));
            if (!h) { vkDestroyFramebuffer(rps->device, fb, nullptr); return -1; }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(h));
            return 0;
        }
        case Op::DestroyFramebuffer: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = framebuffers.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            framebuffers.erase(req.handle);
            vkDestroyFramebuffer(st->device, st->fb, nullptr);
            return 0;
        }
        case Op::CreatePipelineLayout: {
            const u64 dh = read_handle(in, in_size);
            auto dev = devices.get(dh);
            if (!dev) return -1;
            VkPipelineLayoutCreateInfo lci{};
            lci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
            VkPipelineLayout lo = VK_NULL_HANDLE;
            if (vkCreatePipelineLayout(dev->device, &lci, nullptr, &lo) != VK_SUCCESS || lo == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<PipelineLayoutState>();
            st->owner_device = dh;
            st->device = dev->device;
            st->layout = lo;
            const u64 h = pipeline_layouts.insert(std::move(st));
            if (!h) { vkDestroyPipelineLayout(dev->device, lo, nullptr); return -1; }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(h));
            return 0;
        }
        case Op::DestroyPipelineLayout: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = pipeline_layouts.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            pipeline_layouts.erase(req.handle);
            vkDestroyPipelineLayout(st->device, st->layout, nullptr);
            return 0;
        }
        case Op::CreateGraphicsPipeline: {
            if (in_size < sizeof(CreateGraphicsPipelineReq)) return -1;
            CreateGraphicsPipelineReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto rps = render_passes.get(req.render_pass);
            auto los = pipeline_layouts.get(req.layout);
            auto vsh = shaders.get(req.vert_shader);
            auto fsh = shaders.get(req.frag_shader);
            if (!rps || !los || !vsh || !fsh) return -1;
            if (rps->owner_device != req.device || los->owner_device != req.device ||
                vsh->owner_device != req.device || fsh->owner_device != req.device) return -1;
            VkPipelineShaderStageCreateInfo stages[2]{};
            stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
            stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
            stages[0].module = vsh->module;
            stages[0].pName = "main";
            stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
            stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
            stages[1].module = fsh->module;
            stages[1].pName = "main";
            VkPipelineVertexInputStateCreateInfo vis{VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
            VkPipelineInputAssemblyStateCreateInfo ias{};
            ias.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
            ias.topology = static_cast<VkPrimitiveTopology>(req.topology);
            VkViewport vp{req.viewport[0], req.viewport[1], req.viewport[2], req.viewport[3], req.viewport[4], req.viewport[5]};
            VkRect2D sc{{req.scissor_x, req.scissor_y}, {req.scissor_width, req.scissor_height}};
            VkPipelineViewportStateCreateInfo vps{};
            vps.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
            vps.viewportCount = 1;
            vps.pViewports = &vp;
            vps.scissorCount = 1;
            vps.pScissors = &sc;
            VkPipelineRasterizationStateCreateInfo rs{};
            rs.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
            rs.polygonMode = VK_POLYGON_MODE_FILL;
            rs.cullMode = req.cull_mode;
            rs.frontFace = static_cast<VkFrontFace>(req.front_face);
            rs.lineWidth = req.line_width;
            VkPipelineMultisampleStateCreateInfo ms{};
            ms.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
            ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;
            VkPipelineColorBlendAttachmentState cba{};
            cba.colorWriteMask = req.color_write_mask;
            VkPipelineColorBlendStateCreateInfo cb{};
            cb.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
            cb.attachmentCount = 1;
            cb.pAttachments = &cba;
            VkGraphicsPipelineCreateInfo pci{};
            pci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
            pci.stageCount = 2;
            pci.pStages = stages;
            pci.pVertexInputState = &vis;
            pci.pInputAssemblyState = &ias;
            pci.pViewportState = &vps;
            pci.pRasterizationState = &rs;
            pci.pMultisampleState = &ms;
            pci.pColorBlendState = &cb;
            pci.layout = los->layout;
            pci.renderPass = rps->rp;
            VkPipeline pl = VK_NULL_HANDLE;
            if (vkCreateGraphicsPipelines(rps->device, VK_NULL_HANDLE, 1, &pci, nullptr, &pl) != VK_SUCCESS || pl == VK_NULL_HANDLE)
                return -1;
            auto st = std::make_shared<PipelineState>();
            st->owner_device = req.device;
            st->device = rps->device;
            st->pipeline = pl;
            const u64 h = pipelines.insert(std::move(st));
            if (!h) { vkDestroyPipeline(rps->device, pl, nullptr); return -1; }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(h));
            return 0;
        }
        case Op::DestroyPipeline: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = pipelines.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            pipelines.erase(req.handle);
            vkDestroyPipeline(st->device, st->pipeline, nullptr);
            return 0;
        }
        case Op::AllocateCommandBuffers: {
            if (in_size < sizeof(AllocateCmdBufReq)) return -1;
            AllocateCmdBufReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto ps = command_pools.get(req.command_pool);
            if (!ps || ps->owner_device != req.device) return -1;
            VkCommandBufferAllocateInfo ai{};
            ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
            ai.commandPool = ps->pool;
            ai.level = static_cast<VkCommandBufferLevel>(req.level);
            ai.commandBufferCount = 1;
            VkCommandBuffer cmd = VK_NULL_HANDLE;
            if (vkAllocateCommandBuffers(ps->device, &ai, &cmd) != VK_SUCCESS || cmd == VK_NULL_HANDLE) return -1;
            auto st = std::make_shared<CommandBufferState>();
            st->owner_device = req.device;
            st->device = ps->device;
            st->pool = ps->pool;
            st->cmd = cmd;
            const u64 h = command_buffers.insert(std::move(st));
            if (!h) { vkFreeCommandBuffers(ps->device, ps->pool, 1, &cmd); return -1; }
            out.resize(sizeof(u64));
            std::memcpy(out.data(), &h, sizeof(h));
            return 0;
        }
        case Op::FreeCommandBuffers: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = command_buffers.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            command_buffers.erase(req.handle);
            vkFreeCommandBuffers(st->device, st->pool, 1, &st->cmd);
            return 0;
        }
        case Op::BeginCommandBuffer: {
            if (in_size < sizeof(BeginCmdBufReq)) return -1;
            BeginCmdBufReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = command_buffers.get(req.cmd);
            if (!st || st->owner_device != req.device) return -1;
            VkCommandBufferBeginInfo bi{};
            bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
            bi.flags = req.flags;
            return vkBeginCommandBuffer(st->cmd, &bi) == VK_SUCCESS ? 0 : -1;
        }
        case Op::EndCommandBuffer: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto st = command_buffers.get(req.handle);
            if (!st || st->owner_device != req.device) return -1;
            return vkEndCommandBuffer(st->cmd) == VK_SUCCESS ? 0 : -1;
        }
        case Op::CmdBeginRenderPass: {
            if (in_size < sizeof(CmdBeginRenderPassReq)) return -1;
            CmdBeginRenderPassReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            auto rps = render_passes.get(req.render_pass);
            auto fbs = framebuffers.get(req.framebuffer);
            if (!cs || !rps || !fbs) return -1;
            if (cs->owner_device != req.device || rps->owner_device != req.device || fbs->owner_device != req.device) return -1;
            VkClearValue clear{};
            std::memcpy(clear.color.float32, req.clear_rgba, sizeof(req.clear_rgba));
            VkRenderPassBeginInfo bi{};
            bi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
            bi.renderPass = rps->rp;
            bi.framebuffer = fbs->fb;
            bi.renderArea = {{req.x, req.y}, {req.width, req.height}};
            bi.clearValueCount = 1;
            bi.pClearValues = &clear;
            vkCmdBeginRenderPass(cs->cmd, &bi, VK_SUBPASS_CONTENTS_INLINE);
            return 0;
        }
        case Op::CmdEndRenderPass: {
            if (in_size < sizeof(DestroyResourceReq)) return -1;
            DestroyResourceReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.handle);
            if (!cs || cs->owner_device != req.device) return -1;
            vkCmdEndRenderPass(cs->cmd);
            return 0;
        }
        case Op::CmdBindPipeline: {
            if (in_size < sizeof(CmdBindPipelineReq)) return -1;
            CmdBindPipelineReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            auto pl = pipelines.get(req.pipeline);
            if (!cs || !pl || cs->owner_device != req.device || pl->owner_device != req.device) return -1;
            vkCmdBindPipeline(cs->cmd, static_cast<VkPipelineBindPoint>(req.bind_point), pl->pipeline);
            return 0;
        }
        case Op::CmdDraw: {
            if (in_size < sizeof(CmdDrawReq)) return -1;
            CmdDrawReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            if (!cs || cs->owner_device != req.device) return -1;
            vkCmdDraw(cs->cmd, req.vertex_count, req.instance_count, req.first_vertex, req.first_instance);
            return 0;
        }
        case Op::CmdDrawIndexed: {
            if (in_size < sizeof(CmdDrawIndexedReq)) return -1;
            CmdDrawIndexedReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            if (!cs || cs->owner_device != req.device) return -1;
            vkCmdDrawIndexed(cs->cmd, req.index_count, req.instance_count, req.first_index, req.vertex_offset,
                             req.first_instance);
            return 0;
        }
        case Op::QueueSubmit: {
            if (in_size < sizeof(SubmitCmdReq)) return -1;
            SubmitCmdReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto dev = devices.get(req.device);
            auto cs = command_buffers.get(req.cmd);
            if (!dev || !cs || cs->owner_device != req.device) return -1;
            VkFence fence = VK_NULL_HANDLE;
            if (req.fence) {
                auto fs = fences.get(req.fence);
                if (!fs || fs->owner_device != req.device) return -1;
                fence = fs->fence;
            }
            VkSemaphore wait_sem = VK_NULL_HANDLE, sig_sem = VK_NULL_HANDLE;
            VkPipelineStageFlags wait_stage = req.wait_stage;
            if (req.wait_semaphore) {
                auto ws = semaphores.get(req.wait_semaphore);
                if (!ws || ws->owner_device != req.device) return -1;
                wait_sem = ws->semaphore;
            }
            if (req.signal_semaphore) {
                auto ss = semaphores.get(req.signal_semaphore);
                if (!ss || ss->owner_device != req.device) return -1;
                sig_sem = ss->semaphore;
            }
            VkSubmitInfo si{};
            si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
            si.waitSemaphoreCount = wait_sem ? 1 : 0;
            si.pWaitSemaphores = wait_sem ? &wait_sem : nullptr;
            si.pWaitDstStageMask = wait_sem ? &wait_stage : nullptr;
            si.commandBufferCount = 1;
            si.pCommandBuffers = &cs->cmd;
            si.signalSemaphoreCount = sig_sem ? 1 : 0;
            si.pSignalSemaphores = sig_sem ? &sig_sem : nullptr;
            return vkQueueSubmit(dev->queue, 1, &si, fence) == VK_SUCCESS ? 0 : -1;
        }
        case Op::CmdCopyImageToBuffer: {
            if (in_size < sizeof(CmdCopyImageToBufferReq)) return -1;
            CmdCopyImageToBufferReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            auto im = images.get(req.src_image);
            auto buf = buffers.get(req.dst_buffer);
            if (!cs || !im || !buf) return -1;
            if (cs->owner_device != req.device || im->owner_device != req.device || buf->owner_device != req.device) return -1;
            if (!req.width || !req.height || !req.depth) return -1;
            VkBufferImageCopy region{};
            region.bufferOffset = req.buffer_offset;
            region.bufferRowLength = req.row_length;
            region.bufferImageHeight = req.image_height;
            region.imageSubresource = {req.aspect_mask, req.mip_level, req.base_layer, req.layer_count};
            region.imageOffset = {req.x, req.y, req.z};
            region.imageExtent = {req.width, req.height, req.depth};
            vkCmdCopyImageToBuffer(cs->cmd, im->image, static_cast<VkImageLayout>(req.src_layout), buf->buffer, 1, &region);
            return 0;
        }
        case Op::ReadMemory: {
            if (in_size < sizeof(MemoryIoReq)) return -1;
            MemoryIoReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto mst = memories.get(req.memory);
            if (!mst || mst->owner_device != req.device) return -1;
            if (!req.size || req.size > kMaxQueryBytes || req.offset > mst->size || req.size > mst->size - req.offset)
                return -1;
            void* mapped = nullptr;
            if (vkMapMemory(mst->device, mst->memory, req.offset, req.size, 0, &mapped) != VK_SUCCESS || !mapped)
                return -1;
            out.resize(req.size);
            std::memcpy(out.data(), mapped, req.size);
            vkUnmapMemory(mst->device, mst->memory);
            return 0;
        }
        case Op::WriteMemory: {
            if (in_size < sizeof(MemoryIoReq)) return -1;
            MemoryIoReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto mst = memories.get(req.memory);
            if (!mst || mst->owner_device != req.device) return -1;
            if (!req.size || req.size > kMaxQueryBytes || req.offset > mst->size || req.size > mst->size - req.offset)
                return -1;
            if (sizeof(req) + req.size > in_size) return -1;
            void* mapped = nullptr;
            if (vkMapMemory(mst->device, mst->memory, req.offset, req.size, 0, &mapped) != VK_SUCCESS || !mapped)
                return -1;
            std::memcpy(mapped, in + sizeof(req), req.size);
            vkUnmapMemory(mst->device, mst->memory);
            return 0;
        }
        case Op::CmdBindVertexBuffers: {
            if (in_size < sizeof(CmdBindVertexBufferReq)) return -1;
            CmdBindVertexBufferReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            auto buf = buffers.get(req.buffer);
            if (!cs || !buf || cs->owner_device != req.device || buf->owner_device != req.device) return -1;
            const VkDeviceSize off = req.offset;
            vkCmdBindVertexBuffers(cs->cmd, req.binding, 1, &buf->buffer, &off);
            return 0;
        }
        case Op::CmdBindIndexBuffer: {
            if (in_size < sizeof(CmdBindIndexBufferReq)) return -1;
            CmdBindIndexBufferReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            auto buf = buffers.get(req.buffer);
            if (!cs || !buf || cs->owner_device != req.device || buf->owner_device != req.device) return -1;
            vkCmdBindIndexBuffer(cs->cmd, buf->buffer, req.offset, static_cast<VkIndexType>(req.index_type));
            return 0;
        }
        case Op::CmdCopyBuffer: {
            if (in_size < sizeof(CmdCopyBufferReq)) return -1;
            CmdCopyBufferReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            auto src = buffers.get(req.src_buffer);
            auto dst = buffers.get(req.dst_buffer);
            if (!cs || !src || !dst || cs->owner_device != req.device || src->owner_device != req.device ||
                dst->owner_device != req.device || !req.size) return -1;
            if (req.src_offset > src->size || req.size > src->size - req.src_offset) return -1;
            if (req.dst_offset > dst->size || req.size > dst->size - req.dst_offset) return -1;
            VkBufferCopy copy{req.src_offset, req.dst_offset, req.size};
            vkCmdCopyBuffer(cs->cmd, src->buffer, dst->buffer, 1, &copy);
            return 0;
        }
        case Op::CmdSetViewport: {
            if (in_size < sizeof(CmdSetViewportReq)) return -1;
            CmdSetViewportReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            if (!cs || cs->owner_device != req.device) return -1;
            VkViewport vp{req.x, req.y, req.width, req.height, req.min_depth, req.max_depth};
            vkCmdSetViewport(cs->cmd, 0, 1, &vp);
            return 0;
        }
        case Op::CmdSetScissor: {
            if (in_size < sizeof(CmdSetScissorReq)) return -1;
            CmdSetScissorReq req{};
            std::memcpy(&req, in, sizeof(req));
            auto cs = command_buffers.get(req.cmd);
            if (!cs || cs->owner_device != req.device) return -1;
            VkRect2D sc{{req.x, req.y}, {req.width, req.height}};
            vkCmdSetScissor(cs->cmd, 0, 1, &sc);
            return 0;
        }
        default:
            return -1;
        }
    }

    bool on_map_memory(u32, u64 size, u32& out_id, int& out_fd) override {
        if (!size || size > kMaxMemoryMapBytes || (size & 0xFFFull) != 0) return false;
        int fd = static_cast<int>(syscall(SYS_memfd_create, "pntvk-mem", MFD_CLOEXEC));
        if (fd < 0) return false;
        if (ftruncate(fd, static_cast<off_t>(size)) != 0) {
            ::close(fd);
            return false;
        }
        out_id = next_mem_id++;
        out_fd = fd;
        return true;
    }

    bool on_command(const Command& hdr, const u8* payload, u32 size) override {
        if (hdr.op == Op::Ping && size >= sizeof(SerialCmd)) {
            SerialCmd cmd{};
            std::memcpy(&cmd, payload, sizeof(cmd));
            if (header) {
                __atomic_store_n(&header->completed, cmd.serial, __ATOMIC_RELEASE);
                if (__atomic_load_n(&header->waiting, __ATOMIC_ACQUIRE) != 0) wake_all(&header->completed);
            }
            return true;
        }
        return true;
    }
};

}  // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::strcmp(argv[1], "--probe") == 0) {
        VulkanDaemon daemon;
        return daemon.init(true) ? 0 : 1;
    }
    if (argc > 1 && std::strcmp(argv[1], "--triangle") == 0) {
        VulkanDaemon daemon;
        if (!daemon.init(false) || daemon.physical_handles.empty()) return 1;
        auto first = daemon.physicals.get(daemon.physical_handles[0]);
        return first && run_triangle_test(first->device) ? 0 : 1;
    }

    const size_t map_size = static_cast<size_t>(kHeaderBytes) + kRingSize;
    void* map = mmap(nullptr, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, kRingFd, 0);
    if (map == MAP_FAILED) return 1;

    auto* header = reinterpret_cast<Header*>(map);
    VulkanDaemon daemon;
    daemon.header = header;
    header->version = kProtocolVersion;
    if (!daemon.init(false)) {
        __atomic_store_n(&header->lost, 1u, __ATOMIC_RELEASE);
        wake_all(&header->ready);
        munmap(map, map_size);
        return 1;
    }
    header->api_version = daemon.api_version;
    header->max_physical_devices = static_cast<u32>(daemon.physical_handles.size());
    __atomic_store_n(&header->ready, 1u, __ATOMIC_RELEASE);
    wake_all(&header->ready);

    RingView ring{reinterpret_cast<u8*>(map) + kHeaderBytes, kRingSize, &header->head, &header->tail};
    for (;;) {
        const int cr = serve_control_once(kSocketFd, daemon);
        if (cr < 0) break;
        const DispatchStatus rs = serve_ring_once(*header, ring, daemon, 64);
        if (rs == DispatchStatus::Malformed || rs == DispatchStatus::HandlerError) break;
        if (cr == 0 && rs == DispatchStatus::Empty) {
            pollfd p{kSocketFd, POLLIN, 0};
            (void)poll(&p, 1, 2);
            if (p.revents & (POLLHUP | POLLERR | POLLNVAL)) break;
        }
    }

    __atomic_store_n(&header->lost, 1u, __ATOMIC_RELEASE);
    wake_all(&header->completed);
    munmap(map, map_size);
    return 0;
}
