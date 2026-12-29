// \Device\MMCSS: threads that play sound or video ask through avrt.dll to be scheduled before
// others. A handle on MmThread is a thread that asked; what a program does with the task index is
// only its own bookkeeping.
#include <sys/resource.h>
#include <unistd.h>

#include <atomic>

#include "../file.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "mmcss.hpp"

namespace pn {

// The name of the task (Pro Audio, Audio, Playback, ...) comes with the open, as an extended
// attribute of no name: {next, flags, name length, value length, name, index, task}.
u32 mmcss_open(File& f, bool thread, u64 ea, u32 ea_len) {
    static std::atomic<u32> next{1};
    u32 index = ea && ea_len >= 0x10 ? *gp<u32>(ea + 0xC) : 0;
    if (!index) index = next++;
    if (thread) {
        const id_t tid = static_cast<id_t>(gettid());
        const int before = getpriority(PRIO_PROCESS, tid);
        // Android's own level for audio; where it is not allowed the thread stays as it is.
        if (setpriority(PRIO_PROCESS, tid, -16) == 0)
            f.state = std::shared_ptr<void>(nullptr, [tid, before](void*) { setpriority(PRIO_PROCESS, tid, before); });
    }
    return index;
}

NTSTATUS mmcss_ioctl(u32 code, u64 out, u32 out_len, u64& info) {
    switch (code) {
        case 0x222007:  // how much of the processor is kept for other programs, in percent
            if (out_len < 4) return st::BUFFER_TOO_SMALL;
            *gp<u32>(out) = 20;
            info = 4;
            return st::SUCCESS;
        case 0x222003: case 0x222017: case 0x22201B: case 0x22201F:  // priority, yield and its end, mode
            return st::SUCCESS;
        case 0x22200F:  // the value of a task index
            if (out_len < 8) return st::BUFFER_TOO_SMALL;
            *gp<u64>(out) = 0;
            info = 8;
            return st::SUCCESS;
    }
    PN_REFUSED("[mmcss] request %x not supported", code);
    return st::INVALID_DEVICE_REQUEST;
}

}  // namespace pn
