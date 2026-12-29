// What the input thread of the phone's window manager (ISM.dll in dwm.exe) tells the kernel. "MIT" is its name in the
// services: the modern input thread. It reads the devices itself (rim.cpp) and finds the windows that get the input.
#include "../dcomp/driver.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "internal.hpp"
#include "window.hpp"

namespace pn::win32k {

constexpr u64 kLastUserActivity = 0x418B1D24A3BC0835;  // WNF_ISM_LAST_USER_ACTIVITY: no data, only that it changed
constexpr u64 kActivityEvery = 500;                    // ms

// NtMITUpdateInputGlobals(tick count, source, u32, u32, flags): there was input. The third and the fourth are for traces.
// The lock screen and Start learn from the state that somebody uses the phone.
NTSYS(NtMITUpdateInputGlobals) {
    constexpr u32 kQuiet = 0x10;  // nobody did it, so nobody is told
    if (!dcomp::window_manager()) {
        set_last_error(c, 5);  // ERROR_ACCESS_DENIED
        return 0;
    }
    Input& in = input_state();
    in.last_input = now_ms();
    *gp<u32>(server_info() + srv::dwLastInput) = c.arg32(0);
    if (!(c.arg32(4) & kQuiet) && in.last_input - in.activity_told > kActivityEvery) {
        in.activity_told = in.last_input;
        publish_wnf(kLastUserActivity, nullptr, 0);
    }
    return 1;
}

}  // namespace pn::win32k
