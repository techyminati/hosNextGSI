// Power requests. Android looks after power, but it cannot know that a program plays a video: programs say so with
// SetThreadExecutionState and PowerSetRequest, and the display is told whether the screen has to stay on. A thread's request
// ends with the thread, a request object's with its last handle, and all of them with the process.
#include "power.hpp"

#include <cstring>
#include <mutex>

#include "../hostinfo.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../win32k/session.hpp"
#include "../win32k/window.hpp"

namespace pn {
namespace {

using win32k::display;
using win32k::DisplayRequest;

std::mutex g_mu;
u32 g_holds[2];  // of this process: for the system, for the display

DisplayRequest* own(bool make) {
    const u32 pid = static_cast<u32>(process().pid);
    for (auto& r : display().requests)
        if (r.pid == pid) return &r;
    if (!make) return nullptr;
    for (auto& r : display().requests) {
        u32 nobody = 0;
        if (!r.pid.compare_exchange_strong(nobody, pid)) continue;
        r.needs = 0;
        r.until = 0;
        return &r;
    }
    return nullptr;
}

// Under g_mu.
void publish() {
    const u32 needs = (g_holds[0] ? kSystemRequired : 0) | (g_holds[1] ? kDisplayRequired : 0);
    DisplayRequest* r = own(needs != 0);
    if (!r || r->needs == needs) return;
    r->needs = needs;
    PN_INFO("[power] needs %u", needs);
    display().ev.notify_all();
}

void hold(u32 needs, int by) {
    std::lock_guard lk(g_mu);
    for (int i = 0; i < 2; ++i)
        if (needs >> i & 1) g_holds[i] += by;
    publish();
}

constexpr char kPowerRequest[] = "power request";

// PowerCreateRequest's. It counts, as PowerSetRequest and PowerClearRequest do.
struct PowerRequest : Event {
    PowerRequest() : Event(true, false) { kind = kPowerRequest; }
    ~PowerRequest() override {
        for (int i = 0; i < 2; ++i)
            if (count[i]) hold(1u << i, -1);
    }
    u32 count[2] = {};
};

// POWER_REQUEST_ACTION
struct RequestAction {
    u64 request;
    u32 type;  // POWER_REQUEST_TYPE
    u8 set;
    u64 process;
};

NTSTATUS request_action(const RequestAction& a) {
    auto r = std::static_pointer_cast<PowerRequest>(handles().get(a.request));
    if (!r) return st::INVALID_HANDLE;
    if (r->kind != kPowerRequest) return st::OBJECT_TYPE_MISMATCH;
    if (a.type > 1) return st::SUCCESS;  // away mode, and that the process goes on: it does
    const int i = a.type == 0;
    static std::mutex mu;
    std::lock_guard lk(mu);
    if (!a.set && !r->count[i]) return st::INVALID_PARAMETER;
    r->count[i] += a.set ? 1 : -1;
    if (a.set && r->count[i] == 1) hold(1u << i, 1);
    if (!a.set && r->count[i] == 0) hold(1u << i, -1);
    return st::SUCCESS;
}

constexpr u32 ES_AWAYMODE_REQUIRED = 0x40, ES_CONTINUOUS = 0x80000000;
constexpr u64 kOnce = 60000;  // a request that is not continuous starts the display's timer again

}  // namespace

u32 power_required(u64 now) {
    u32 needs = 0;
    for (auto& r : display().requests)
        if (r.pid) needs |= r.needs | (r.until > now ? kDisplayRequired : 0);
    return needs;
}

void power_reap() {
    for (auto& r : display().requests)
        if (u32 pid = r.pid; pid && !win32k::process_alive(pid)) {
            r.needs = 0;
            r.until = 0;
            r.pid = 0;
        }
}

void power_thread_gone(Thread& th) {
    if (const u32 needs = th.execution_state & (kSystemRequired | kDisplayRequired)) hold(needs, -1);
    th.execution_state = 0;
}

// NtSetThreadExecutionState(NewFlags, *PreviousFlags)
NTSYS(NtSetThreadExecutionState) {
    const u32 flags = c.arg32(0);
    if (!flags || (flags & ~(ES_CONTINUOUS | ES_AWAYMODE_REQUIRED | kSystemRequired | kDisplayRequired))) return st::INVALID_PARAMETER;
    if ((flags & ES_AWAYMODE_REQUIRED) && !(flags & ES_CONTINUOUS)) return st::INVALID_PARAMETER;
    if (c.arg(1)) *gp<u32>(c.arg(1)) = c.th->execution_state | ES_CONTINUOUS;
    if (flags & ES_CONTINUOUS) {
        const u32 before = c.th->execution_state;
        c.th->execution_state = flags & ~ES_CONTINUOUS;
        const u32 more = flags & ~before & 3, less = before & ~flags & 3;
        if (more) hold(more, 1);
        if (less) hold(less, -1);
    } else if (flags & kDisplayRequired) {
        std::lock_guard lk(g_mu);
        if (DisplayRequest* r = own(true)) r->until = win32k::now_ms() + kOnce;
        display().ev.notify_all();
    }
    return st::SUCCESS;
}

// NtPowerInformation(Level, In, InLength, Out, OutLength). Questions that are not here get zeros (no sleep
// states), and orders are obeyed by doing nothing.
NTSYS(NtPowerInformation) {
    constexpr u32 ProcessorInformation = 11, ProcessorInformationEx = 46, SystemExecutionState = 16, PowerRequestCreate = 43, PowerRequestAction = 44, PlmPowerRequestCreate = 72;
    const u32 level = c.arg32(0), len = c.arg(3) ? c.arg32(4) : 0;
    PN_TRACE("    power level 0x%x, %u bytes in, %u out", level, c.arg32(2), len);
    if (len) std::memset(gp<void>(c.arg(3)), 0, len);
    if (level == 5) {  // SystemBatteryState
        if (len < 32) return st::BUFFER_TOO_SMALL;
        const u32 b = display().battery.load();
        if (b & 0x100) {
            // Android gives us a percentage, not a charge rate or an estimate of time left.
            const u32 flags = ((b >> 9) & 1) | 0x100 | (((b >> 10) & 1) << 16) | (((b >> 11) & 1) << 24);
            const u32 state[8] = {flags, 0, 100, b & 255, 0x80000000u, 0xffffffffu, 0, 0};
            std::memcpy(gp<void>(c.arg(3)), state, sizeof state);
        }
        return st::SUCCESS;
    }
    if (level == PowerRequestAction && c.arg(1) && c.arg32(2) >= 16) {
        RequestAction a{};
        std::memcpy(&a, gp<void>(c.arg(1)), std::min<size_t>(c.arg32(2), sizeof a));
        return request_action(a);
    }
    if ((level == PowerRequestCreate || level == PlmPowerRequestCreate) && len >= 8)
        put_word(c.arg(3), handles().insert(std::make_shared<PowerRequest>(), 0x1F0003));
    if (level == 0x3A && len >= 8) put_word(c.arg(3), handles().insert(std::make_shared<Event>(true, false), 0x1F0003));
    if (level == ProcessorInformation || level == ProcessorInformationEx) {  // {number, MHz at most, now, allowed, deepest idle state, the one now} of each
        const auto cpus = cpu_times();
        for (u32 i = 0; i < cpus.size() && (i + 1) * 24 <= len; ++i) {
            const u32 v[6] = {i, cpus[i].max_mhz, cpus[i].mhz, cpus[i].max_mhz, 0, 0};
            std::memcpy(gp<void>(c.arg(3) + i * 24), v, sizeof v);
        }
    }
    if (level == SystemExecutionState && len >= 4) *gp<u32>(c.arg(3)) = power_required(win32k::now_ms());
    return st::SUCCESS;
}

}  // namespace pn
