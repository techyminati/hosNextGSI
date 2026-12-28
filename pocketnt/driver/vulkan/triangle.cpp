#include "triangle.hpp"

#include "../gpu/spirv.hpp"

#include <cstdio>
#include <cstring>

namespace pntvk {

void build_triangle_shaders(std::vector<uint32_t>& vert_spv, std::vector<uint32_t>& frag_spv) {
    const uint32_t saved_ver = spv::g_spirv;
    spv::g_spirv = 0x00010000;  // SPIR-V 1.0 for universal Vulkan 1.0+ compatibility

    // Vertex shader: selects one of 3 NDC triangle vertices from gl_VertexIndex.
    {
        spv::Module m;
        m.cap(1);  // Capability Shader
        const uint32_t t_void = m.void_();
        const uint32_t t_bool = m.bool_();
        const uint32_t t_sint = m.sint();
        const uint32_t t_f32 = m.f32();
        const uint32_t t_vec4 = m.f32(4);

        const uint32_t vtx_idx = m.global(spv::Input, t_sint);
        m.decorate(vtx_idx, spv::BuiltIn, {spv::BVertexIndex});
        const uint32_t gl_pos = m.global(spv::Output, t_vec4);
        m.decorate(gl_pos, spv::BuiltIn, {spv::BPosition});

        const uint32_t fn_t = m.type(spv::OpTypeFunction, {t_void});
        const uint32_t entry = m.id();
        m.put(spv::OpFunction, {t_void, entry, 0, fn_t});
        m.label(m.id());

        const uint32_t idx = m.op(spv::OpLoad, t_sint, {vtx_idx});
        const uint32_t is0 = m.op(spv::OpIEqual, t_bool, {idx, m.ci(0)});
        const uint32_t is1 = m.op(spv::OpIEqual, t_bool, {idx, m.ci(1)});

        // (-0.6, 0.6), (0.6, 0.6), (0.0, -0.6) -> center (0, 0) inside, corner (-1, -1) outside.
        const uint32_t x1 = m.op(spv::OpSelect, t_f32, {is1, m.cf(0.6f), m.cf(0.0f)});
        const uint32_t x = m.op(spv::OpSelect, t_f32, {is0, m.cf(-0.6f), x1});
        const uint32_t y1 = m.op(spv::OpSelect, t_f32, {is1, m.cf(0.6f), m.cf(-0.6f)});
        const uint32_t y = m.op(spv::OpSelect, t_f32, {is0, m.cf(0.6f), y1});
        const uint32_t pos = m.op(spv::OpCompositeConstruct, t_vec4, {x, y, m.cf(0.0f), m.cf(1.0f)});
        m.put(spv::OpStore, {gl_pos, pos});
        m.put(spv::OpReturn, {});
        m.put(spv::OpFunctionEnd, {});

        vert_spv = m.finish(0, entry);  // ExecutionModel Vertex
    }

    // Fragment shader: outputs solid red (1, 0, 0, 1) to location 0.
    {
        spv::Module m;
        m.cap(1);  // Capability Shader
        const uint32_t t_void = m.void_();
        const uint32_t t_vec4 = m.f32(4);

        const uint32_t out_color = m.global(spv::Output, t_vec4);
        m.decorate(out_color, spv::Location, {0});
        const uint32_t red = m.constant(t_vec4, {m.cf(1.0f), m.cf(0.0f), m.cf(0.0f), m.cf(1.0f)});

        const uint32_t fn_t = m.type(spv::OpTypeFunction, {t_void});
        const uint32_t entry = m.id();
        m.put(spv::OpFunction, {t_void, entry, 0, fn_t});
        m.label(m.id());
        m.put(spv::OpStore, {out_color, red});
        m.put(spv::OpReturn, {});
        m.put(spv::OpFunctionEnd, {});
        m.mode(7);  // ExecutionMode OriginUpperLeft

        frag_spv = m.finish(4, entry);  // ExecutionModel Fragment
    }

    spv::g_spirv = saved_ver;
}

namespace {

constexpr uint32_t kSize = 64;
constexpr VkDeviceSize kReadbackBytes = static_cast<VkDeviceSize>(kSize) * kSize * 4;

int find_graphics_queue_family(VkPhysicalDevice phys) {
    uint32_t count = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &count, nullptr);
    if (!count) return -1;
    std::vector<VkQueueFamilyProperties> props(count);
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &count, props.data());
    for (uint32_t i = 0; i < count; ++i) {
        if (props[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) return static_cast<int>(i);
    }
    return -1;
}

int find_memory_type(const VkPhysicalDeviceMemoryProperties& mem, uint32_t type_bits, VkMemoryPropertyFlags want) {
    for (uint32_t i = 0; i < mem.memoryTypeCount; ++i) {
        if ((type_bits & (1u << i)) && (mem.memoryTypes[i].propertyFlags & want) == want) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

bool fail(const char* step, VkResult r = VK_ERROR_UNKNOWN) {
    std::printf("no: %s (VkResult %d)\n", step, static_cast<int>(r));
    return false;
}

}  // namespace

bool run_triangle_test(VkPhysicalDevice phys, TriangleTestPayload* out) {
    if (out) *out = TriangleTestPayload{};
    VkPhysicalDeviceProperties props{};
    vkGetPhysicalDeviceProperties(phys, &props);
    VkPhysicalDeviceMemoryProperties mem_props{};
    vkGetPhysicalDeviceMemoryProperties(phys, &mem_props);
    if (!out) std::printf("gpu %s\n", props.deviceName);  // who gets the result in a structure needs no words in the log

    const int qfam = find_graphics_queue_family(phys);
    if (qfam < 0) {
        if (out) out->vk_result = static_cast<i32>(VK_ERROR_INITIALIZATION_FAILED);
        return fail("no graphics queue family");
    }

    float qprio = 1.0f;
    VkDeviceQueueCreateInfo qci{};
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = static_cast<uint32_t>(qfam);
    qci.queueCount = 1;
    qci.pQueuePriorities = &qprio;

    VkDeviceCreateInfo dci{};
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;

    VkDevice dev = VK_NULL_HANDLE;
    VkResult r = vkCreateDevice(phys, &dci, nullptr, &dev);
    if (r != VK_SUCCESS) {
        if (out) out->vk_result = static_cast<i32>(r);
        return fail("vkCreateDevice", r);
    }

    VkQueue queue = VK_NULL_HANDLE;
    vkGetDeviceQueue(dev, static_cast<uint32_t>(qfam), 0, &queue);

    // Offscreen 64x64 RGBA8 color attachment.
    VkImageCreateInfo ici{};
    ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
    ici.imageType = VK_IMAGE_TYPE_2D;
    ici.format = VK_FORMAT_R8G8B8A8_UNORM;
    ici.extent = {kSize, kSize, 1};
    ici.mipLevels = 1;
    ici.arrayLayers = 1;
    ici.samples = VK_SAMPLE_COUNT_1_BIT;
    ici.tiling = VK_IMAGE_TILING_OPTIMAL;
    ici.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;

    VkImage image = VK_NULL_HANDLE;
    VkDeviceMemory image_mem = VK_NULL_HANDLE;
    VkImageView view = VK_NULL_HANDLE;
    VkBuffer readback = VK_NULL_HANDLE;
    VkDeviceMemory readback_mem = VK_NULL_HANDLE;
    VkRenderPass rp = VK_NULL_HANDLE;
    VkFramebuffer fb = VK_NULL_HANDLE;
    VkShaderModule vert_mod = VK_NULL_HANDLE;
    VkShaderModule frag_mod = VK_NULL_HANDLE;
    VkPipelineLayout layout = VK_NULL_HANDLE;
    VkPipeline pipeline = VK_NULL_HANDLE;
    VkCommandPool pool = VK_NULL_HANDLE;
    bool ok = false;

    do {
        if ((r = vkCreateImage(dev, &ici, nullptr, &image)) != VK_SUCCESS) {
            fail("vkCreateImage", r);
            break;
        }
        VkMemoryRequirements req{};
        vkGetImageMemoryRequirements(dev, image, &req);
        int mt = find_memory_type(mem_props, req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        if (mt < 0) mt = find_memory_type(mem_props, req.memoryTypeBits, 0);
        if (mt < 0) {
            fail("no image memory type");
            break;
        }
        VkMemoryAllocateInfo mai{};
        mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        mai.allocationSize = req.size;
        mai.memoryTypeIndex = static_cast<uint32_t>(mt);
        if ((r = vkAllocateMemory(dev, &mai, nullptr, &image_mem)) != VK_SUCCESS) {
            fail("vkAllocateMemory(image)", r);
            break;
        }
        if ((r = vkBindImageMemory(dev, image, image_mem, 0)) != VK_SUCCESS) {
            fail("vkBindImageMemory", r);
            break;
        }

        // Host-visible staging buffer for readback.
        VkBufferCreateInfo bci{};
        bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bci.size = kReadbackBytes;
        bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        if ((r = vkCreateBuffer(dev, &bci, nullptr, &readback)) != VK_SUCCESS) {
            fail("vkCreateBuffer", r);
            break;
        }
        vkGetBufferMemoryRequirements(dev, readback, &req);
        mt = find_memory_type(mem_props, req.memoryTypeBits,
                              VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        if (mt < 0) mt = find_memory_type(mem_props, req.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
        if (mt < 0) {
            fail("no host-visible memory type");
            break;
        }
        mai.allocationSize = req.size;
        mai.memoryTypeIndex = static_cast<uint32_t>(mt);
        if ((r = vkAllocateMemory(dev, &mai, nullptr, &readback_mem)) != VK_SUCCESS) {
            fail("vkAllocateMemory(readback)", r);
            break;
        }
        if ((r = vkBindBufferMemory(dev, readback, readback_mem, 0)) != VK_SUCCESS) {
            fail("vkBindBufferMemory", r);
            break;
        }

        VkImageViewCreateInfo vci{};
        vci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
        vci.image = image;
        vci.viewType = VK_IMAGE_VIEW_TYPE_2D;
        vci.format = VK_FORMAT_R8G8B8A8_UNORM;
        vci.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        if ((r = vkCreateImageView(dev, &vci, nullptr, &view)) != VK_SUCCESS) {
            fail("vkCreateImageView", r);
            break;
        }

        VkAttachmentDescription att{};
        att.format = VK_FORMAT_R8G8B8A8_UNORM;
        att.samples = VK_SAMPLE_COUNT_1_BIT;
        att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
        att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
        att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        att.finalLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

        VkAttachmentReference cref{0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
        VkSubpassDescription sub{};
        sub.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
        sub.colorAttachmentCount = 1;
        sub.pColorAttachments = &cref;

        VkSubpassDependency dep{};
        dep.srcSubpass = 0;
        dep.dstSubpass = VK_SUBPASS_EXTERNAL;
        dep.srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
        dep.dstStageMask = VK_PIPELINE_STAGE_TRANSFER_BIT;
        dep.srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
        dep.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;

        VkRenderPassCreateInfo rci{};
        rci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
        rci.attachmentCount = 1;
        rci.pAttachments = &att;
        rci.subpassCount = 1;
        rci.pSubpasses = &sub;
        rci.dependencyCount = 1;
        rci.pDependencies = &dep;
        if ((r = vkCreateRenderPass(dev, &rci, nullptr, &rp)) != VK_SUCCESS) {
            fail("vkCreateRenderPass", r);
            break;
        }

        VkFramebufferCreateInfo fci{};
        fci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
        fci.renderPass = rp;
        fci.attachmentCount = 1;
        fci.pAttachments = &view;
        fci.width = kSize;
        fci.height = kSize;
        fci.layers = 1;
        if ((r = vkCreateFramebuffer(dev, &fci, nullptr, &fb)) != VK_SUCCESS) {
            fail("vkCreateFramebuffer", r);
            break;
        }

        std::vector<uint32_t> vert_spv, frag_spv;
        build_triangle_shaders(vert_spv, frag_spv);

        VkShaderModuleCreateInfo smci{};
        smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        smci.codeSize = vert_spv.size() * sizeof(uint32_t);
        smci.pCode = vert_spv.data();
        if ((r = vkCreateShaderModule(dev, &smci, nullptr, &vert_mod)) != VK_SUCCESS) {
            fail("vkCreateShaderModule(vert)", r);
            break;
        }
        smci.codeSize = frag_spv.size() * sizeof(uint32_t);
        smci.pCode = frag_spv.data();
        if ((r = vkCreateShaderModule(dev, &smci, nullptr, &frag_mod)) != VK_SUCCESS) {
            fail("vkCreateShaderModule(frag)", r);
            break;
        }

        VkPipelineLayoutCreateInfo lci{};
        lci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        if ((r = vkCreatePipelineLayout(dev, &lci, nullptr, &layout)) != VK_SUCCESS) {
            fail("vkCreatePipelineLayout", r);
            break;
        }

        VkPipelineShaderStageCreateInfo stages[2]{};
        stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
        stages[0].module = vert_mod;
        stages[0].pName = "main";
        stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
        stages[1].module = frag_mod;
        stages[1].pName = "main";

        VkPipelineVertexInputStateCreateInfo vis{};
        vis.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;
        VkPipelineInputAssemblyStateCreateInfo ias{};
        ias.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
        ias.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;

        VkViewport vp{0.0f, 0.0f, static_cast<float>(kSize), static_cast<float>(kSize), 0.0f, 1.0f};
        VkRect2D sc{{0, 0}, {kSize, kSize}};
        VkPipelineViewportStateCreateInfo vps{};
        vps.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
        vps.viewportCount = 1;
        vps.pViewports = &vp;
        vps.scissorCount = 1;
        vps.pScissors = &sc;

        VkPipelineRasterizationStateCreateInfo rs{};
        rs.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
        rs.polygonMode = VK_POLYGON_MODE_FILL;
        rs.cullMode = VK_CULL_MODE_NONE;
        rs.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
        rs.lineWidth = 1.0f;

        VkPipelineMultisampleStateCreateInfo ms{};
        ms.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
        ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

        VkPipelineColorBlendAttachmentState cba{};
        cba.colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT | VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT;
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
        pci.layout = layout;
        pci.renderPass = rp;
        pci.subpass = 0;
        if ((r = vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &pci, nullptr, &pipeline)) != VK_SUCCESS) {
            fail("vkCreateGraphicsPipelines", r);
            break;
        }

        VkCommandPoolCreateInfo cpci{};
        cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
        cpci.queueFamilyIndex = static_cast<uint32_t>(qfam);
        if ((r = vkCreateCommandPool(dev, &cpci, nullptr, &pool)) != VK_SUCCESS) {
            fail("vkCreateCommandPool", r);
            break;
        }

        VkCommandBufferAllocateInfo cbai{};
        cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        cbai.commandPool = pool;
        cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        cbai.commandBufferCount = 1;
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        if ((r = vkAllocateCommandBuffers(dev, &cbai, &cmd)) != VK_SUCCESS) {
            fail("vkAllocateCommandBuffers", r);
            break;
        }

        VkCommandBufferBeginInfo bi{};
        bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        vkBeginCommandBuffer(cmd, &bi);

        VkClearValue clear{};
        clear.color = {{0.0f, 0.0f, 0.0f, 1.0f}};
        VkRenderPassBeginInfo rpbi{};
        rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
        rpbi.renderPass = rp;
        rpbi.framebuffer = fb;
        rpbi.renderArea = {{0, 0}, {kSize, kSize}};
        rpbi.clearValueCount = 1;
        rpbi.pClearValues = &clear;
        vkCmdBeginRenderPass(cmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipeline);
        vkCmdDraw(cmd, 3, 1, 0, 0);
        vkCmdEndRenderPass(cmd);

        VkBufferImageCopy region{};
        region.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
        region.imageExtent = {kSize, kSize, 1};
        vkCmdCopyImageToBuffer(cmd, image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, readback, 1, &region);
        vkEndCommandBuffer(cmd);

        VkSubmitInfo si{};
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &cmd;
        if ((r = vkQueueSubmit(queue, 1, &si, VK_NULL_HANDLE)) != VK_SUCCESS) {
            fail("vkQueueSubmit", r);
            break;
        }
        if ((r = vkQueueWaitIdle(queue)) != VK_SUCCESS) {
            fail("vkQueueWaitIdle", r);
            break;
        }

        void* mapped = nullptr;
        if ((r = vkMapMemory(dev, readback_mem, 0, kReadbackBytes, 0, &mapped)) != VK_SUCCESS || !mapped) {
            fail("vkMapMemory", r);
            break;
        }
        const auto* px = static_cast<const uint8_t*>(mapped);
        const size_t center_off = (static_cast<size_t>(kSize / 2) * kSize + (kSize / 2)) * 4;
        const uint8_t cr = px[center_off], cg = px[center_off + 1], cb_px = px[center_off + 2];
        const uint8_t ca = px[center_off + 3];
        const uint8_t br = px[0], bg = px[1], bb = px[2], ba = px[3];
        vkUnmapMemory(dev, readback_mem);

        if (!out) std::printf("center %u,%u,%u\ncorner %u,%u,%u\n", cr, cg, cb_px, br, bg, bb);
        const bool center_red = cr > 200 && cg < 50 && cb_px < 50;
        const bool corner_black = br < 50 && bg < 50 && bb < 50;
        if (out) {
            out->center_rgba[0] = cr;
            out->center_rgba[1] = cg;
            out->center_rgba[2] = cb_px;
            out->center_rgba[3] = ca;
            out->corner_rgba[0] = br;
            out->corner_rgba[1] = bg;
            out->corner_rgba[2] = bb;
            out->corner_rgba[3] = ba;
            out->ok = (center_red && corner_black) ? 1u : 0u;
            out->vk_result = 0;
        }
        if (center_red && corner_black) {
            if (!out) std::puts("triangle ok");
            ok = true;
        } else {
            std::puts("no: unexpected triangle pixels");
        }
    } while (false);

    if (out && !ok && out->vk_result == 0 && r != VK_SUCCESS) {
        out->vk_result = static_cast<i32>(r);
    }

    if (pool) vkDestroyCommandPool(dev, pool, nullptr);
    if (pipeline) vkDestroyPipeline(dev, pipeline, nullptr);
    if (layout) vkDestroyPipelineLayout(dev, layout, nullptr);
    if (frag_mod) vkDestroyShaderModule(dev, frag_mod, nullptr);
    if (vert_mod) vkDestroyShaderModule(dev, vert_mod, nullptr);
    if (fb) vkDestroyFramebuffer(dev, fb, nullptr);
    if (rp) vkDestroyRenderPass(dev, rp, nullptr);
    if (view) vkDestroyImageView(dev, view, nullptr);
    if (readback) vkDestroyBuffer(dev, readback, nullptr);
    if (readback_mem) vkFreeMemory(dev, readback_mem, nullptr);
    if (image) vkDestroyImage(dev, image, nullptr);
    if (image_mem) vkFreeMemory(dev, image_mem, nullptr);
    vkDestroyDevice(dev, nullptr);
    return ok;
}

}  // namespace pntvk
