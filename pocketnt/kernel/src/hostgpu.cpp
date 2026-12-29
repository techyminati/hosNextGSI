#include "hostgpu.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../driver/common/protocol.hpp"
#include "hostinfo.hpp"
#include "log.hpp"
#include "spawn.hpp"
#include "win32k/session.hpp"

namespace pn {

namespace {

// What the session knows. Two processes may ask at the same time; one of the answers is kept.
struct Known {
    std::atomic<u32> state;  // 0: nothing yet, 1: being written, 2: there
    ::gpu::DeviceInfo info;
};

// The first process of a session that wants to know asks the driver, in a process of its own; the others read it here.
bool ask(::gpu::DeviceInfo& info) {
    if (!gpu_available()) return false;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return false;
    int null = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (null < 0) {
        ::close(sv[0]);
        ::close(sv[1]);
        return false;
    }
    const std::vector<int> fds{null, sv[1], log_fd()};
    const int pid = spawn_gpu_info(fds);
    ::close(null);
    ::close(sv[1]);
    if (pid < 0) {
        ::close(sv[0]);
        return false;
    }
    pollfd p{sv[0], POLLIN, 0};
    const int ready = poll(&p, 1, 5000);
    ssize_t got = -1;
    if (ready > 0) {
        do got = recv(sv[0], &info, sizeof info, 0);
        while (got < 0 && errno == EINTR);
    }
    ::close(sv[0]);
    if (got != static_cast<ssize_t>(sizeof info) || info.magic != ::gpu::DeviceInfo::kMagic ||
        info.version != ::gpu::DeviceInfo::kVersion || !info.valid) {
        if (ready <= 0) PN_INFO("[gpu] pntgpu --info did not answer");
        return false;
    }
    return true;
}

HostGpuInfo probe() {
    HostGpuInfo out;
    ::gpu::DeviceInfo info;
    Known& known = win32k::shared_state<Known>(win32k::SLOT_GPU_INFO);
    if (known.state == 2) {
        info = known.info;
    } else {
        if (!ask(info)) info = {};
        u32 none = 0;
        if (known.state.compare_exchange_strong(none, 1)) {
            known.info = info;
            known.state = 2;
        }
    }
    if (!info.valid) return out;
    out.valid = true;
    out.name.assign(info.deviceName, strnlen(info.deviceName, sizeof info.deviceName));
    out.driver_name.assign(info.driverName, strnlen(info.driverName, sizeof info.driverName));
    out.driver_info.assign(info.driverInfo, strnlen(info.driverInfo, sizeof info.driverInfo));
    out.vendor_id = info.vendorId;
    out.device_id = info.deviceId;
    out.device_type = info.deviceType;
    out.api_version = info.apiVersion;
    out.driver_version = info.driverVersion;
    out.driver_id = info.driverId;
    out.feature_flags = info.featureFlags;
    out.max_image_dimension_2d = info.maxImageDimension2D;
    out.max_compute_invocations = info.maxComputeWorkGroupInvocations;
    out.max_vertex_bindings = info.maxVertexInputBindings;
    std::memcpy(out.device_uuid, info.deviceUuid, 16);
    std::memcpy(out.driver_uuid, info.driverUuid, 16);
    out.has_memory_budget = info.hasMemoryBudget != 0;
    const u32 n = info.heapCount < ::gpu::DeviceInfo::kMaxHeaps ? info.heapCount : ::gpu::DeviceInfo::kMaxHeaps;
    for (u32 i = 0; i < n; ++i) {
        const auto& h = info.heaps[i];
        if (!h.size) continue;
        out.heaps.push_back({h.size, h.budget, h.usage, h.flags});
    }
    PN_INFO("[gpu] %s, vendor %04x device %04x, Vulkan %u.%u.%u, driver 0x%x%s", out.name.c_str(), out.vendor_id,
            out.device_id, out.api_version >> 22, (out.api_version >> 12) & 0x3FF, out.api_version & 0xFFF, out.driver_version,
            out.has_memory_budget ? ", memory budget" : "");
    return out;
}

}  // namespace

const HostGpuInfo& host_gpu_info() {
    static const HostGpuInfo info = probe();
    return info;
}

std::u16string host_gpu_name() {
    const HostGpuInfo& g = host_gpu_info();
    return g.valid ? widen(g.name) : std::u16string();
}

}  // namespace pn
