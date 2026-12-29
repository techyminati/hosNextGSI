// The power dependency coordinator, a driver (pdc.sys) in Windows (nt/pdc.cpp).
#pragma once
#include "../ke.hpp"

namespace pn {

struct PdcClient {  // one connection to \PdcPort; in shared memory, under ke's lock
    u32 kind = 0;
    u32 references = 0;          // of a task or a profile
    win32k::svector<u64> activations;    // the numbers of those that hold
};

constexpr u32 kPdcMessage = 0x300;  // the length of every message

// Whether a connection message, header and all, is one the driver takes.
bool pdc_accepts(const u8* message, size_t size, u32& kind);
// Turns a request into its answer. False if it gets none.
bool pdc_answer(PdcClient& client, u8* message, size_t size);

}  // namespace pn
