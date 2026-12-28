#include "server_dispatch.hpp"

#include <cstring>

namespace pntvk {

DispatchStatus drain_ring(const RingView& ring, Backend& backend, u32 max_commands, u32* handled_out) {
    u32 handled = 0;
    if (handled_out) *handled_out = 0;
    while (handled < max_commands) {
        const u8* ptr = nullptr;
        u32 size = 0;
        const int r = ring.peek(ptr, size);
        if (r == 0) {
            if (handled_out) *handled_out = handled;
            return DispatchStatus::Empty;
        }
        if (r < 0) {
            if (handled_out) *handled_out = handled;
            return DispatchStatus::Malformed;
        }
        Command hdr{};
        std::memcpy(&hdr, ptr, sizeof(hdr));
        const bool ok = backend.on_command(hdr, ptr, size);
        ring.consume(size);
        ++handled;
        if (!ok) {
            if (handled_out) *handled_out = handled;
            return DispatchStatus::HandlerError;
        }
    }
    if (handled_out) *handled_out = handled;
    return DispatchStatus::Ok;
}

}  // namespace pntvk
