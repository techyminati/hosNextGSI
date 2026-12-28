// Windows Vulkan ICD (pntvk.dll / pntvk64.dll) for PocketNT.
// Exports the standard Vulkan loader ICD entry points and forwards Phase 1 discovery calls over
// D3DKMTEscape ("PNVK") -> kernel/src/win32k/vulkan.cpp -> Android pntvk daemon.
//
// Clean-room self-contained ABI definitions: no external Vulkan SDK headers required.
#include <windows.h>

#ifndef VKAPI_CALL
#define VKAPI_CALL WINAPI
#endif

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "../common/protocol.hpp"
#include "../common/vk_protocol.hpp"
#include "icd_client.hpp"

namespace {

// Minimal standard Vulkan C ABI constants & types (Phase 1 discovery surface).
using VkResult = int32_t;
using VkFlags = uint32_t;
using VkBool32 = uint32_t;
using VkDeviceSize = uint64_t;
using VkInstance = void*;
using VkPhysicalDevice = void*;
using PFN_vkVoidFunction = void (*)();

constexpr VkResult VK_SUCCESS = 0;
constexpr VkResult VK_TIMEOUT = 2;
constexpr VkResult VK_INCOMPLETE = 5;
constexpr VkResult VK_ERROR_OUT_OF_HOST_MEMORY = -1;
constexpr VkResult VK_ERROR_INITIALIZATION_FAILED = -3;
constexpr VkResult VK_ERROR_DEVICE_LOST = -4;
constexpr VkResult VK_ERROR_EXTENSION_NOT_PRESENT = -7;

constexpr uint32_t kIcdMagic = 0x01CDC0DEu;
constexpr uint32_t kSupportedIcdVersion = 5;

struct KmtEscape {  // D3DKMT_ESCAPE
    UINT adapter, device, type, flags;
    void* data;
    UINT size, context;
};

using D3DKMTEscapeFn = LONG(WINAPI*)(const KmtEscape*);

struct DispatchableObject {
    uintptr_t loader_magic = kIcdMagic;
    uint64_t remote_handle = 0;
};

struct VkExtensionProperties {
    char extensionName[256];
    uint32_t specVersion;
};

struct VkExtent3D {
    uint32_t width, height, depth;
};

struct VkQueueFamilyProperties {
    VkFlags queueFlags;
    uint32_t queueCount;
    uint32_t timestampValidBits;
    VkExtent3D minImageTransferGranularity;
};

struct VkMemoryType {
    VkFlags propertyFlags;
    uint32_t heapIndex;
};

struct VkMemoryHeap {
    VkDeviceSize size;
    VkFlags flags;
};

struct VkPhysicalDeviceMemoryProperties {
    uint32_t memoryTypeCount;
    VkMemoryType memoryTypes[32];
    uint32_t memoryHeapCount;
    VkMemoryHeap memoryHeaps[16];
};
static_assert(sizeof(VkPhysicalDeviceMemoryProperties) == 520);

struct VkPhysicalDeviceFeatures {
    VkBool32 fields[55];
};
static_assert(sizeof(VkPhysicalDeviceFeatures) == 220);

// Exact Khronos Vulkan 1.0 VkPhysicalDeviceLimits ABI layout (504 bytes).
struct VkPhysicalDeviceLimits {
    uint32_t maxImageDimension1D;                 // +0
    uint32_t maxImageDimension2D;                 // +4
    uint32_t maxImageDimension3D;                 // +8
    uint32_t maxImageDimensionCube;               // +12
    uint32_t maxImageArrayLayers;                 // +16
    uint32_t maxTexelBufferElements;              // +20
    uint32_t maxUniformBufferRange;               // +24
    uint32_t maxStorageBufferRange;               // +28
    uint32_t maxPushConstantsSize;                // +32
    uint32_t maxMemoryAllocationCount;            // +36
    uint32_t maxSamplerAllocationCount;           // +40
    uint32_t pad_pre_granularity;                 // +44 (align 8)
    VkDeviceSize bufferImageGranularity;          // +48
    VkDeviceSize sparseAddressSpaceSize;          // +56
    uint32_t maxBoundDescriptorSets;              // +64
    uint32_t pad_mid[63];                         // +68 .. +319
    VkDeviceSize minUniformBufferOffsetAlignment; // +320
    VkDeviceSize minStorageBufferOffsetAlignment; // +328
    uint32_t pad_tail[42];                        // +336 .. +503
};
static_assert(sizeof(VkPhysicalDeviceLimits) == 504);
static_assert(offsetof(VkPhysicalDeviceLimits, maxImageDimension2D) == 4);
static_assert(offsetof(VkPhysicalDeviceLimits, maxPushConstantsSize) == 32);
static_assert(offsetof(VkPhysicalDeviceLimits, maxBoundDescriptorSets) == 64);
static_assert(offsetof(VkPhysicalDeviceLimits, minUniformBufferOffsetAlignment) == 320);
static_assert(offsetof(VkPhysicalDeviceLimits, minStorageBufferOffsetAlignment) == 328);

struct VkPhysicalDeviceProperties {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
    VkPhysicalDeviceLimits limits;
    uint8_t sparseProperties[20];
};
static_assert(sizeof(VkPhysicalDeviceProperties) == 824);
static_assert(offsetof(VkPhysicalDeviceProperties, deviceName) == 20);
static_assert(offsetof(VkPhysicalDeviceProperties, limits) == 296);

D3DKMTEscapeFn g_escape_fn = nullptr;
SRWLOCK g_lock = SRWLOCK_INIT;
pntvk::IcdClient* g_client = nullptr;
std::vector<DispatchableObject*> g_physicals;

pntvk::i32 invoke_escape(pntvk::Escape& e) {
    if (!g_escape_fn) return -1;
    KmtEscape k{gpu::kGpuAdapter, 0, 0, 0, &e, sizeof(e), 0};
    return static_cast<pntvk::i32>(g_escape_fn(&k));
}

pntvk::IcdClient* get_client() {
    AcquireSRWLockExclusive(&g_lock);
    if (!g_client) {
        if (!g_escape_fn) {
            HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
            if (!gdi) gdi = LoadLibraryW(L"gdi32.dll");
            if (gdi) g_escape_fn = reinterpret_cast<D3DKMTEscapeFn>(reinterpret_cast<void*>(GetProcAddress(gdi, "D3DKMTEscape")));
        }
        if (g_escape_fn) {
            auto* c = new pntvk::IcdClient(invoke_escape);
            if (c->connect()) g_client = c;
            else delete c;
        }
    }
    pntvk::IcdClient* out = g_client;
    ReleaseSRWLockExclusive(&g_lock);
    return out;
}

uint64_t handle_of(VkPhysicalDevice pd) {
    return pd ? reinterpret_cast<DispatchableObject*>(pd)->remote_handle : 0;
}

VkResult VKAPI_CALL pnt_vkEnumerateInstanceVersion(uint32_t* pApiVersion) {
    if (!pApiVersion) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) {
        *pApiVersion = (1u << 22);  // Vulkan 1.0 fallback when daemon is unavailable
        return VK_SUCCESS;
    }
    pntvk::u32 ver = 0;
    if (!c->get_instance_version(ver)) return VK_ERROR_DEVICE_LOST;
    *pApiVersion = ver;
    return VK_SUCCESS;
}

VkResult VKAPI_CALL pnt_vkEnumerateInstanceExtensionProperties(const char* pLayerName, uint32_t* pCount,
                                                               VkExtensionProperties* pProps) {
    if (pLayerName) return VK_ERROR_EXTENSION_NOT_PRESENT;
    if (!pCount) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) {
        *pCount = 0;
        return VK_SUCCESS;
    }
    std::vector<pntvk::ExtensionPropertyPayload> exts;
    if (!c->enumerate_instance_extensions(exts)) return VK_ERROR_DEVICE_LOST;
    if (!pProps) {
        *pCount = static_cast<uint32_t>(exts.size());
        return VK_SUCCESS;
    }
    const uint32_t copy = std::min<uint32_t>(*pCount, static_cast<uint32_t>(exts.size()));
    for (uint32_t i = 0; i < copy; ++i) {
        std::memset(&pProps[i], 0, sizeof(VkExtensionProperties));
        std::strncpy(pProps[i].extensionName, exts[i].name, sizeof(pProps[i].extensionName) - 1);
        pProps[i].specVersion = exts[i].spec_version;
    }
    *pCount = copy;
    return copy < exts.size() ? VK_INCOMPLETE : VK_SUCCESS;
}

VkResult VKAPI_CALL pnt_vkCreateInstance(const void*, const void*, VkInstance* pInstance) {
    if (!pInstance) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_INITIALIZATION_FAILED;
    auto* inst = new DispatchableObject{};
    inst->remote_handle = 1;
    *pInstance = inst;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkDestroyInstance(VkInstance instance, const void*) {
    delete reinterpret_cast<DispatchableObject*>(instance);
}

VkResult VKAPI_CALL pnt_vkEnumeratePhysicalDevices(VkInstance, uint32_t* pCount, VkPhysicalDevice* pDevices) {
    if (!pCount) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    std::vector<pntvk::u64> handles;
    if (!c->enumerate_physical_devices(handles)) return VK_ERROR_DEVICE_LOST;

    AcquireSRWLockExclusive(&g_lock);
    if (g_physicals.size() < handles.size()) g_physicals.resize(handles.size(), nullptr);
    for (size_t i = 0; i < handles.size(); ++i) {
        if (!g_physicals[i]) g_physicals[i] = new DispatchableObject{};
        g_physicals[i]->remote_handle = handles[i];
    }
    const uint32_t total = static_cast<uint32_t>(handles.size());
    if (!pDevices) {
        *pCount = total;
        ReleaseSRWLockExclusive(&g_lock);
        return VK_SUCCESS;
    }
    const uint32_t copy = std::min<uint32_t>(*pCount, total);
    for (uint32_t i = 0; i < copy; ++i) pDevices[i] = g_physicals[i];
    *pCount = copy;
    ReleaseSRWLockExclusive(&g_lock);
    return copy < total ? VK_INCOMPLETE : VK_SUCCESS;
}

void VKAPI_CALL pnt_vkGetPhysicalDeviceProperties(VkPhysicalDevice pd, VkPhysicalDeviceProperties* pProps) {
    if (!pProps) return;
    std::memset(pProps, 0, sizeof(*pProps));
    pntvk::IcdClient* c = get_client();
    if (!c) return;
    pntvk::PhysicalDevicePropsPayload p{};
    if (!c->get_physical_device_properties(handle_of(pd), p)) return;
    pProps->apiVersion = p.api_version;
    pProps->driverVersion = p.driver_version;
    pProps->vendorID = p.vendor_id;
    pProps->deviceID = p.device_id;
    pProps->deviceType = p.device_type;
    std::strncpy(pProps->deviceName, p.device_name, sizeof(pProps->deviceName) - 1);
    std::memcpy(pProps->pipelineCacheUUID, p.pipeline_cache_uuid, sizeof(pProps->pipelineCacheUUID));
    pProps->limits.maxImageDimension2D = p.max_image_dimension_2d;
    pProps->limits.maxBoundDescriptorSets = p.max_bound_descriptor_sets;
    pProps->limits.maxPushConstantsSize = p.max_push_constants_size;
    pProps->limits.minUniformBufferOffsetAlignment = p.min_uniform_buffer_offset_alignment;
    pProps->limits.minStorageBufferOffsetAlignment = p.min_storage_buffer_offset_alignment;
}

void VKAPI_CALL pnt_vkGetPhysicalDeviceFeatures(VkPhysicalDevice pd, VkPhysicalDeviceFeatures* pFeatures) {
    if (!pFeatures) return;
    std::memset(pFeatures, 0, sizeof(*pFeatures));
    pntvk::IcdClient* c = get_client();
    if (!c) return;
    pntvk::PhysicalDeviceFeaturesPayload p{};
    if (!c->get_physical_device_features(handle_of(pd), p)) return;
    for (uint32_t i = 0; i < 55; ++i) pFeatures->fields[i] = (p.bitmask_lo & (1ull << i)) ? 1u : 0u;
}

void VKAPI_CALL pnt_vkGetPhysicalDeviceMemoryProperties(VkPhysicalDevice pd, VkPhysicalDeviceMemoryProperties* pMem) {
    if (!pMem) return;
    std::memset(pMem, 0, sizeof(*pMem));
    pntvk::IcdClient* c = get_client();
    if (!c) return;
    pntvk::MemoryPropertiesPayload p{};
    if (!c->get_physical_device_memory_properties(handle_of(pd), p)) return;
    pMem->memoryTypeCount = std::min<uint32_t>(p.memory_type_count, 32u);
    pMem->memoryHeapCount = std::min<uint32_t>(p.memory_heap_count, 16u);
    for (uint32_t i = 0; i < pMem->memoryTypeCount; ++i) {
        pMem->memoryTypes[i].propertyFlags = p.memory_types[i].property_flags;
        pMem->memoryTypes[i].heapIndex = p.memory_types[i].heap_index;
    }
    for (uint32_t i = 0; i < pMem->memoryHeapCount; ++i) {
        pMem->memoryHeaps[i].size = p.memory_heaps[i].size;
        pMem->memoryHeaps[i].flags = p.memory_heaps[i].flags;
    }
}

void VKAPI_CALL pnt_vkGetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice pd, uint32_t* pCount,
                                                             VkQueueFamilyProperties* pProps) {
    if (!pCount) return;
    pntvk::IcdClient* c = get_client();
    if (!c) {
        *pCount = 0;
        return;
    }
    std::vector<pntvk::QueueFamilyPropsPayload> qf;
    if (!c->get_physical_device_queue_families(handle_of(pd), qf)) {
        *pCount = 0;
        return;
    }
    if (!pProps) {
        *pCount = static_cast<uint32_t>(qf.size());
        return;
    }
    const uint32_t copy = std::min<uint32_t>(*pCount, static_cast<uint32_t>(qf.size()));
    for (uint32_t i = 0; i < copy; ++i) {
        pProps[i].queueFlags = qf[i].queue_flags;
        pProps[i].queueCount = qf[i].queue_count;
        pProps[i].timestampValidBits = qf[i].timestamp_valid_bits;
        pProps[i].minImageTransferGranularity = {
            qf[i].min_image_transfer_granularity[0],
            qf[i].min_image_transfer_granularity[1],
            qf[i].min_image_transfer_granularity[2],
        };
    }
    *pCount = copy;
}

VkResult VKAPI_CALL pnt_vkCreateDevice(VkPhysicalDevice pd, const void*, const void*, VkInstance* pDevice) {
    if (!pDevice) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    pntvk::u64 pd_handle = handle_of(pd);
    pntvk::u64 dev_handle = 0;
    pntvk::u32 written = 0;
    if (!c->query(pntvk::Op::CreateDevice, &pd_handle, sizeof(pd_handle), &dev_handle, sizeof(dev_handle), &written) ||
        written != sizeof(dev_handle) || !dev_handle) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    auto* dev = new DispatchableObject{};
    dev->remote_handle = dev_handle;
    *pDevice = dev;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkDestroyDevice(VkInstance device, const void*) {
    if (!device) return;
    auto* obj = reinterpret_cast<DispatchableObject*>(device);
    if (pntvk::IcdClient* c = get_client()) {
        pntvk::u64 dh = obj->remote_handle;
        (void)c->query(pntvk::Op::DestroyDevice, &dh, sizeof(dh), nullptr, 0, nullptr);
    }
    delete obj;
}

struct VkShaderModuleCreateInfoAbi {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    size_t codeSize;
    const uint32_t* pCode;
};

struct VkBufferCreateInfoAbi {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    VkDeviceSize size;
    VkFlags usage;
    uint32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t* pQueueFamilyIndices;
};

struct VkMemoryAllocateInfoAbi {
    uint32_t sType;
    const void* pNext;
    VkDeviceSize allocationSize;
    uint32_t memoryTypeIndex;
};

struct VkMemoryRequirementsAbi {
    VkDeviceSize size;
    VkDeviceSize alignment;
    uint32_t memoryTypeBits;
};

VkResult VKAPI_CALL pnt_vkCreateShaderModule(VkInstance device, const VkShaderModuleCreateInfoAbi* pCreateInfo,
                                             const void*, uint64_t* pShaderModule) {
    if (!device || !pCreateInfo || !pShaderModule || !pCreateInfo->pCode) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::u64 handle = 0;
    if (!c->create_shader_module(dev->remote_handle, pCreateInfo->pCode, static_cast<pntvk::u32>(pCreateInfo->codeSize), handle)) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    *pShaderModule = handle;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkDestroyShaderModule(VkInstance device, uint64_t shaderModule, const void*) {
    if (!device || !shaderModule) return;
    if (pntvk::IcdClient* c = get_client()) {
        auto* dev = reinterpret_cast<DispatchableObject*>(device);
        (void)c->destroy_shader_module(dev->remote_handle, shaderModule);
    }
}

VkResult VKAPI_CALL pnt_vkCreateBuffer(VkInstance device, const VkBufferCreateInfoAbi* pCreateInfo,
                                       const void*, uint64_t* pBuffer) {
    if (!device || !pCreateInfo || !pBuffer) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::u64 handle = 0;
    if (!c->create_buffer(dev->remote_handle, pCreateInfo->size, pCreateInfo->usage, pCreateInfo->sharingMode, handle)) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    *pBuffer = handle;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkDestroyBuffer(VkInstance device, uint64_t buffer, const void*) {
    if (!device || !buffer) return;
    if (pntvk::IcdClient* c = get_client()) {
        auto* dev = reinterpret_cast<DispatchableObject*>(device);
        (void)c->destroy_buffer(dev->remote_handle, buffer);
    }
}

void VKAPI_CALL pnt_vkGetBufferMemoryRequirements(VkInstance device, uint64_t buffer,
                                                  VkMemoryRequirementsAbi* pMemoryRequirements) {
    if (!device || !buffer || !pMemoryRequirements) return;
    std::memset(pMemoryRequirements, 0, sizeof(*pMemoryRequirements));
    pntvk::IcdClient* c = get_client();
    if (!c) return;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::MemoryRequirementsPayload req{};
    if (c->get_buffer_memory_requirements(dev->remote_handle, buffer, req)) {
        pMemoryRequirements->size = req.size;
        pMemoryRequirements->alignment = req.alignment;
        pMemoryRequirements->memoryTypeBits = req.memory_type_bits;
    }
}

VkResult VKAPI_CALL pnt_vkAllocateMemory(VkInstance device, const VkMemoryAllocateInfoAbi* pAllocateInfo,
                                         const void*, uint64_t* pMemory) {
    if (!device || !pAllocateInfo || !pMemory) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::u64 handle = 0;
    if (!c->allocate_memory(dev->remote_handle, pAllocateInfo->allocationSize, pAllocateInfo->memoryTypeIndex, 0, handle)) {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    *pMemory = handle;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkFreeMemory(VkInstance device, uint64_t memory, const void*) {
    if (!device || !memory) return;
    if (pntvk::IcdClient* c = get_client()) {
        auto* dev = reinterpret_cast<DispatchableObject*>(device);
        (void)c->free_memory(dev->remote_handle, memory);
    }
}

VkResult VKAPI_CALL pnt_vkBindBufferMemory(VkInstance device, uint64_t buffer, uint64_t memory, VkDeviceSize offset) {
    if (!device || !buffer || !memory) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    return c->bind_buffer_memory(dev->remote_handle, buffer, memory, offset) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

struct VkExtent3DAbi { uint32_t width, height, depth; };
struct VkImageCreateInfoAbi {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    uint32_t imageType;
    uint32_t format;
    VkExtent3DAbi extent;
    uint32_t mipLevels;
    uint32_t arrayLayers;
    uint32_t samples;
    uint32_t tiling;
    VkFlags usage;
    uint32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t* pQueueFamilyIndices;
    uint32_t initialLayout;
};

struct VkComponentMappingAbi { uint32_t r, g, b, a; };
struct VkImageSubresourceRangeAbi {
    VkFlags aspectMask;
    uint32_t baseMipLevel;
    uint32_t levelCount;
    uint32_t baseArrayLayer;
    uint32_t layerCount;
};
struct VkImageViewCreateInfoAbi {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    uint64_t image;
    uint32_t viewType;
    uint32_t format;
    VkComponentMappingAbi components;
    VkImageSubresourceRangeAbi subresourceRange;
};

struct VkFenceCreateInfoAbi { uint32_t sType; const void* pNext; VkFlags flags; };
struct VkCommandPoolCreateInfoAbi { uint32_t sType; const void* pNext; VkFlags flags; uint32_t queueFamilyIndex; };

VkResult VKAPI_CALL pnt_vkCreateImage(VkInstance device, const VkImageCreateInfoAbi* ci, const void*, uint64_t* pImage) {
    if (!device || !ci || !pImage) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::CreateImageReq req{dev->remote_handle, ci->imageType, ci->format, ci->extent.width, ci->extent.height,
                             ci->extent.depth, ci->mipLevels, ci->arrayLayers, ci->samples, ci->tiling, ci->usage,
                             ci->sharingMode, ci->initialLayout};
    pntvk::u64 handle = 0;
    if (!c->create_image(req, handle)) return VK_ERROR_INITIALIZATION_FAILED;
    *pImage = handle;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkDestroyImage(VkInstance device, uint64_t image, const void*) {
    if (!device || !image) return;
    if (pntvk::IcdClient* c = get_client()) {
        auto* dev = reinterpret_cast<DispatchableObject*>(device);
        (void)c->destroy_image(dev->remote_handle, image);
    }
}

void VKAPI_CALL pnt_vkGetImageMemoryRequirements(VkInstance device, uint64_t image, VkMemoryRequirementsAbi* mr) {
    if (!device || !image || !mr) return;
    std::memset(mr, 0, sizeof(*mr));
    pntvk::IcdClient* c = get_client();
    if (!c) return;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::MemoryRequirementsPayload req{};
    if (c->get_image_memory_requirements(dev->remote_handle, image, req)) {
        mr->size = req.size;
        mr->alignment = req.alignment;
        mr->memoryTypeBits = req.memory_type_bits;
    }
}

VkResult VKAPI_CALL pnt_vkBindImageMemory(VkInstance device, uint64_t image, uint64_t memory, VkDeviceSize offset) {
    if (!device || !image || !memory) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    return c->bind_image_memory(dev->remote_handle, image, memory, offset) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

VkResult VKAPI_CALL pnt_vkCreateImageView(VkInstance device, const VkImageViewCreateInfoAbi* ci, const void*, uint64_t* pView) {
    if (!device || !ci || !pView) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::CreateImageViewReq req{dev->remote_handle, ci->image, ci->viewType, ci->format,
                                 ci->subresourceRange.aspectMask, ci->subresourceRange.baseMipLevel,
                                 ci->subresourceRange.levelCount, ci->subresourceRange.baseArrayLayer,
                                 ci->subresourceRange.layerCount, 0};
    pntvk::u64 handle = 0;
    if (!c->create_image_view(req, handle)) return VK_ERROR_INITIALIZATION_FAILED;
    *pView = handle;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkDestroyImageView(VkInstance device, uint64_t view, const void*) {
    if (!device || !view) return;
    if (pntvk::IcdClient* c = get_client()) {
        auto* dev = reinterpret_cast<DispatchableObject*>(device);
        (void)c->destroy_image_view(dev->remote_handle, view);
    }
}

VkResult VKAPI_CALL pnt_vkCreateFence(VkInstance device, const VkFenceCreateInfoAbi* ci, const void*, uint64_t* pFence) {
    if (!device || !ci || !pFence) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::u64 handle = 0;
    if (!c->create_fence(dev->remote_handle, ci->flags, handle)) return VK_ERROR_INITIALIZATION_FAILED;
    *pFence = handle;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkDestroyFence(VkInstance device, uint64_t fence, const void*) {
    if (!device || !fence) return;
    if (pntvk::IcdClient* c = get_client()) {
        auto* dev = reinterpret_cast<DispatchableObject*>(device);
        (void)c->destroy_fence(dev->remote_handle, fence);
    }
}

VkResult VKAPI_CALL pnt_vkGetFenceStatus(VkInstance device, uint64_t fence) {
    if (!device || !fence) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::i32 res = VK_ERROR_DEVICE_LOST;
    return c->get_fence_status(dev->remote_handle, fence, res) ? res : VK_ERROR_DEVICE_LOST;
}

// The daemon answers one question at a time, for all threads, and is given up after 10 seconds. So it never waits long: another
// thread can submit what a fence is waiting for.
VkResult VKAPI_CALL pnt_vkWaitForFences(VkInstance device, uint32_t fenceCount, const uint64_t* pFences,
                                        VkBool32 waitAll, uint64_t timeout) {
    if (!device || !fenceCount || !pFences) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    constexpr uint64_t kSlice = 5'000'000;
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        const uint64_t gone = (GetTickCount64() - start) * 1'000'000;
        uint64_t slice = gone < timeout ? std::min(timeout - gone, kSlice) : 0;
        const bool last = !slice;
        uint32_t signaled = 0;
        for (uint32_t i = 0; i < fenceCount; ++i) {
            pntvk::i32 res = VK_ERROR_DEVICE_LOST;
            if (!c->wait_for_fence(dev->remote_handle, pFences[i], slice, res)) return VK_ERROR_DEVICE_LOST;
            if (res == VK_SUCCESS) {
                if (!waitAll) return VK_SUCCESS;
                ++signaled;
            } else if (res == VK_TIMEOUT) {
                slice = 0;  // one wait each round
            } else {
                return res;
            }
        }
        if (signaled == fenceCount) return VK_SUCCESS;
        if (last) return VK_TIMEOUT;
    }
}

VkResult VKAPI_CALL pnt_vkResetFences(VkInstance device, uint32_t fenceCount, const uint64_t* pFences) {
    if (!device || !fenceCount || !pFences) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    for (uint32_t i = 0; i < fenceCount; ++i) {
        if (!c->reset_fence(dev->remote_handle, pFences[i])) return VK_ERROR_INITIALIZATION_FAILED;
    }
    return VK_SUCCESS;
}

VkResult VKAPI_CALL pnt_vkCreateSemaphore(VkInstance device, const void*, const void*, uint64_t* pSemaphore) {
    if (!device || !pSemaphore) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::u64 handle = 0;
    if (!c->create_semaphore(dev->remote_handle, handle)) return VK_ERROR_INITIALIZATION_FAILED;
    *pSemaphore = handle;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkDestroySemaphore(VkInstance device, uint64_t semaphore, const void*) {
    if (!device || !semaphore) return;
    if (pntvk::IcdClient* c = get_client()) {
        auto* dev = reinterpret_cast<DispatchableObject*>(device);
        (void)c->destroy_semaphore(dev->remote_handle, semaphore);
    }
}

VkResult VKAPI_CALL pnt_vkCreateCommandPool(VkInstance device, const VkCommandPoolCreateInfoAbi* ci, const void*, uint64_t* pPool) {
    if (!device || !ci || !pPool) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    pntvk::u64 handle = 0;
    if (!c->create_command_pool(dev->remote_handle, ci->queueFamilyIndex, ci->flags, handle)) return VK_ERROR_INITIALIZATION_FAILED;
    *pPool = handle;
    return VK_SUCCESS;
}

void VKAPI_CALL pnt_vkDestroyCommandPool(VkInstance device, uint64_t pool, const void*) {
    if (!device || !pool) return;
    if (pntvk::IcdClient* c = get_client()) {
        auto* dev = reinterpret_cast<DispatchableObject*>(device);
        (void)c->destroy_command_pool(dev->remote_handle, pool);
    }
}

VkResult VKAPI_CALL pnt_vkResetCommandPool(VkInstance device, uint64_t pool, VkFlags flags) {
    if (!device || !pool) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    return c->reset_command_pool(dev->remote_handle, pool, flags) ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
}

VkResult VKAPI_CALL pnt_vkDeviceWaitIdle(VkInstance device) {
    if (!device) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    return c->device_wait_idle(dev->remote_handle) ? VK_SUCCESS : VK_ERROR_DEVICE_LOST;
}

VkResult VKAPI_CALL pnt_vkQueueWaitIdle(VkInstance device) {
    if (!device) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* dev = reinterpret_cast<DispatchableObject*>(device);
    return c->queue_wait_idle(dev->remote_handle) ? VK_SUCCESS : VK_ERROR_DEVICE_LOST;
}

VkResult VKAPI_CALL pnt_vkRunTriangleTest(VkPhysicalDevice physicalDevice, pntvk::TriangleTestPayload* pOut) {
    if (!physicalDevice || !pOut) return VK_ERROR_INITIALIZATION_FAILED;
    pntvk::IcdClient* c = get_client();
    if (!c) return VK_ERROR_DEVICE_LOST;
    auto* obj = reinterpret_cast<DispatchableObject*>(physicalDevice);
    if (!c->run_triangle_test(obj->remote_handle, *pOut)) return VK_ERROR_DEVICE_LOST;
    return pOut->ok ? VK_SUCCESS : (pOut->vk_result ? pOut->vk_result : VK_ERROR_INITIALIZATION_FAILED);
}

PFN_vkVoidFunction lookup_proc(const char* name);

PFN_vkVoidFunction VKAPI_CALL pnt_vkGetDeviceProcAddr(VkInstance, const char* pName) {
    return lookup_proc(pName);
}

PFN_vkVoidFunction lookup_proc(const char* name) {
    if (!name) return nullptr;
    if (std::strcmp(name, "vkEnumerateInstanceVersion") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkEnumerateInstanceVersion);
    if (std::strcmp(name, "vkEnumerateInstanceExtensionProperties") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkEnumerateInstanceExtensionProperties);
    if (std::strcmp(name, "vkCreateInstance") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkCreateInstance);
    if (std::strcmp(name, "vkDestroyInstance") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDestroyInstance);
    if (std::strcmp(name, "vkCreateDevice") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkCreateDevice);
    if (std::strcmp(name, "vkDestroyDevice") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDestroyDevice);
    if (std::strcmp(name, "vkGetDeviceProcAddr") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkGetDeviceProcAddr);
    if (std::strcmp(name, "vkEnumeratePhysicalDevices") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkEnumeratePhysicalDevices);
    if (std::strcmp(name, "vkGetPhysicalDeviceProperties") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkGetPhysicalDeviceProperties);
    if (std::strcmp(name, "vkGetPhysicalDeviceFeatures") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkGetPhysicalDeviceFeatures);
    if (std::strcmp(name, "vkGetPhysicalDeviceMemoryProperties") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkGetPhysicalDeviceMemoryProperties);
    if (std::strcmp(name, "vkGetPhysicalDeviceQueueFamilyProperties") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkGetPhysicalDeviceQueueFamilyProperties);
    if (std::strcmp(name, "vkCreateShaderModule") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkCreateShaderModule);
    if (std::strcmp(name, "vkDestroyShaderModule") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDestroyShaderModule);
    if (std::strcmp(name, "vkCreateBuffer") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkCreateBuffer);
    if (std::strcmp(name, "vkDestroyBuffer") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDestroyBuffer);
    if (std::strcmp(name, "vkGetBufferMemoryRequirements") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkGetBufferMemoryRequirements);
    if (std::strcmp(name, "vkAllocateMemory") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkAllocateMemory);
    if (std::strcmp(name, "vkFreeMemory") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkFreeMemory);
    if (std::strcmp(name, "vkBindBufferMemory") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkBindBufferMemory);
    if (std::strcmp(name, "vkCreateImage") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkCreateImage);
    if (std::strcmp(name, "vkDestroyImage") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDestroyImage);
    if (std::strcmp(name, "vkGetImageMemoryRequirements") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkGetImageMemoryRequirements);
    if (std::strcmp(name, "vkBindImageMemory") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkBindImageMemory);
    if (std::strcmp(name, "vkCreateImageView") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkCreateImageView);
    if (std::strcmp(name, "vkDestroyImageView") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDestroyImageView);
    if (std::strcmp(name, "vkCreateFence") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkCreateFence);
    if (std::strcmp(name, "vkDestroyFence") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDestroyFence);
    if (std::strcmp(name, "vkGetFenceStatus") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkGetFenceStatus);
    if (std::strcmp(name, "vkWaitForFences") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkWaitForFences);
    if (std::strcmp(name, "vkResetFences") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkResetFences);
    if (std::strcmp(name, "vkCreateSemaphore") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkCreateSemaphore);
    if (std::strcmp(name, "vkDestroySemaphore") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDestroySemaphore);
    if (std::strcmp(name, "vkCreateCommandPool") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkCreateCommandPool);
    if (std::strcmp(name, "vkDestroyCommandPool") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDestroyCommandPool);
    if (std::strcmp(name, "vkResetCommandPool") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkResetCommandPool);
    if (std::strcmp(name, "vkDeviceWaitIdle") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkDeviceWaitIdle);
    if (std::strcmp(name, "vkQueueWaitIdle") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkQueueWaitIdle);
    if (std::strcmp(name, "vk_pntRunTriangleTest") == 0)
        return reinterpret_cast<PFN_vkVoidFunction>(pnt_vkRunTriangleTest);
    return nullptr;
}

}  // namespace

extern "C" {

VkResult VKAPI_CALL vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t* pSupportedVersion) {
    if (!pSupportedVersion) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (*pSupportedVersion > kSupportedIcdVersion) *pSupportedVersion = kSupportedIcdVersion;
    return VK_SUCCESS;
}

PFN_vkVoidFunction VKAPI_CALL vk_icdGetInstanceProcAddr(VkInstance, const char* pName) {
    return lookup_proc(pName);
}

PFN_vkVoidFunction VKAPI_CALL vk_icdGetPhysicalDeviceProcAddr(VkInstance, const char* pName) {
    return lookup_proc(pName);
}

}  // extern "C"
