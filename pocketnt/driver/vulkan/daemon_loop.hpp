// Host daemon event loop for pntvk: services SOCK_SEQPACKET control messages (Query, MapMemoryFd)
// and drains the shared SPSC command ring via `drain_ring()`. Backend hooks keep this testable
// without requiring a physical Android Vulkan driver.
#pragma once

#include <vector>

#include "../common/vk_protocol.hpp"
#include "ring.hpp"
#include "server_dispatch.hpp"

namespace pntvk {

struct ControlHandler {
    virtual ~ControlHandler() = default;
    // Handles a synchronous query. Return 0 on success or negative error code.
    virtual i32 on_query(Op op, const u8* in, u32 in_size, std::vector<u8>& out) = 0;
    // Allocates/exports a memory FD for `size` bytes. Return non-zero id and valid fd on success.
    virtual bool on_map_memory(u32 flags, u64 size, u32& out_id, int& out_fd) = 0;
};

// Services one control packet on `sock_fd` if available.
// Returns: 1 = handled a message, 0 = no message ready, -1 = peer closed or fatal error.
int serve_control_once(int sock_fd, ControlHandler& handler);

// Drains available ring commands and updates `header->completed` when Ping/Present complete.
DispatchStatus serve_ring_once(Header& header, const RingView& ring, Backend& backend, u32 max_commands = 64);

}  // namespace pntvk
