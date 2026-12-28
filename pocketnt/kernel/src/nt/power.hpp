// What programs ask of the display and the machine: not to turn off by themselves.
#pragma once
#include "../nt.hpp"

namespace pn {

struct Thread;

constexpr u32 kSystemRequired = 1, kDisplayRequired = 2;  // as ES_SYSTEM_REQUIRED and ES_DISPLAY_REQUIRED

u32 power_required(u64 now);      // what the session's programs need together; now: win32k::now_ms()
void power_reap();                // forgets processes that died
void power_thread_gone(Thread& th);

}  // namespace pn
