// Starts the driver, takes processes to it and away from it, and passes system calls on.
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "../deaths.hpp"
#include "../fs.hpp"
#include "../image.hpp"
#include "../log.hpp"
#include "../calls.hpp"
#include "../syscall.hpp"
#include "../win32k/host.hpp"
#include "../win32k/window.hpp"
#include "state.hpp"

namespace pn::dcomp {

// Places in the image that nothing exported leads to. They are those of build 10.0.15254.1: the time stamp tells.
//
// The driver's variables: DriverEntry, which does not run, sets the first two, and NtUserRegisterSessionPort the third.
constexpr u32 kStamp = 0xE71B774D;
constexpr u32 kSessionId = 0x162010, kUserProbeAddress = 0x166AF0, kWindowManager = 0x167B78;
// Two locks (ERESOURCE) that the path of presents takes besides the driver's own: the one of USER, only shared, and
// GDI's for the state of the window manager. On Windows the start of win32k makes them.
constexpr const char* kResources[] = {"gpresUser", "ghsemDwmState"};
// The token manager, by which presents reach the window manager. On Windows the start of GDI makes it.
constexpr u32 kTokenManager = 0x167328, kTokenManagerSize = 0x108, kConstructTokenManager = 0x1BC20, kStartTokenManager = 0x1BAD8;
// The entries of win32k's own handle table (gSharedInfo). Windows are kept in win32k/, so here it is a table of one entry
// that is free. An input sink for a window (kind 3, 0x4E180) looks its window up there; not finding it is no error to the
// driver, which then makes a sink without one, but a table must be there.
constexpr u32 kHandleEntries = 0x167388, kHandleEntrySize = 0x20;
// And what redirected windows tell it through, "SFM" in the names. The same.
constexpr u32 kStartTokenEvents = 0x5A648;

State& state() { return win32k::shared_state<State>(win32k::SLOT_COMPOSITION); }

thread_local Cell* t_attached = nullptr;
static thread_local DriverThread* t_thread = nullptr;
static thread_local int t_depth = 0;

Cell* current_process() { return t_attached ? t_attached : process().cell; }
ProcessRecord* record_of(const Cell* p) { return p->type == ObjType::Process ? gp<ProcessRecord>(p->dcomp) : nullptr; }
u64 thread_id() { return static_cast<u64>(gettid()) * 8 + 4; }

DriverThread& self() { return *t_thread; }

static void go_in() {
    if (t_depth++) return;
    const u32 tid = static_cast<u32>(gettid());
    for (u32 i = 0; i < kThreads * 64; ++i) {
        DriverThread& t = state().threads[(tid + i) % kThreads];
        u32 none = 0;
        if (t.tid.load(std::memory_order_relaxed) || !t.tid.compare_exchange_strong(none, tid)) continue;
        t.pid = static_cast<u32>(getpid());
        t_thread = &t;
        return;
    }
    fatal("[dcomp] too many threads use the driver at once");
}

static void go_out() {
    if (t_depth == 1) {
        run_deletes();
        drain_unmaps();
        if (holds_locks(*t_thread)) stop("a call ends with one of the driver's locks held");
        t_thread->tid.store(0);
        t_thread = nullptr;
    }
    --t_depth;
}

template <typename T>
static T& global(u32 rva) {
    return *gp<T>(g_image + rva);
}

// The first one of the session that needs it loads it. State's lock is held: nobody else can do anything with it yet.
static void load() {
    State& s = state();
    ResolvedPath rp;
    resolve_nt_path(u"\\??\\C:\\Windows\\System32\\win32kbase.sys", rp);
    const std::string& file = rp.host;
    // Without it every call of DirectComposition answers STATUS_NOT_IMPLEMENTED, and dwm.exe ends.
    u32 size;
    if (!image_size(file, size)) {
        logf("[dcomp] NO DIRECTCOMPOSITION: C:\\Windows\\System32\\win32kbase.sys (%s) is missing or not a driver for ARM64. "
             "The image has to keep this file.", file.c_str());
        s.ready = 2;
        return;
    }
    // The places of the driver's data and functions that the kernel uses are those of this one file.
    if (u32 stamp = image_stamp(file); stamp != kStamp) {
        logf("[dcomp] NO DIRECTCOMPOSITION: %s has the time stamp %08x; the kernel knows only %08x, of Windows 10 Mobile 15254",
             file.c_str(), stamp, kStamp);
        s.ready = 2;
        return;
    }
    const u64 base = align_up(win32k::shm_alloc(align_up(size, kPage) + kPage), kPage);
    if (!load_image(file, base)) fatal("[dcomp] cannot load %s", file.c_str());
    fill_graphics_table();
    protect_image(base);
    global<u32>(kSessionId) = process().session;
    global<u64>(kUserProbeAddress) = 0x7FFFFFFF0000;
    go_in();
    for (const char* name : kResources)
        if (u64& at = *gp<u64>(image_export(name)); !at) at = new_resource();
    if (u64& entries = global<u64>(kHandleEntries); !entries) {
        entries = reinterpret_cast<u64>(pool_alloc(kHandleEntrySize, 0x64686D55));
        std::memset(gp<void>(entries), 0, kHandleEntrySize);
    }
    NTSTATUS r = static_cast<NTSTATUS>(call(image_export("DCompositionSessionInitialize"), 1));
    if (nt_success(r)) {
        u64 manager = call(base + kConstructTokenManager, reinterpret_cast<u64>(pool_alloc(kTokenManagerSize, 0x6D546D44)));
        r = static_cast<NTSTATUS>(call(base + kStartTokenManager, manager));
        global<u64>(kTokenManager) = manager;
    }
    if (nt_success(r) && !static_cast<u32>(call(base + kStartTokenEvents))) r = st::UNSUCCESSFUL;
    // win32kmin.sys does this at the start of a session, with the table of navigation windows (0x11A80 there). An input
    // sink has an entry for each kind of input; those that nobody takes point into this.
    if (nt_success(r)) r = static_cast<NTSTATUS>(call(image_export("?CreateSessionGlobal@CInputManager@@SAJXZ")));
    go_out();
    if (!nt_success(r)) fatal("[dcomp] the driver does not start: 0x%x", r);
    logf("[dcomp] win32kbase.sys at %llx", static_cast<unsigned long long>(base));
    s.ready = 1;
}

// This process begins to use it.
static void join() {
    Cell* c = process().cell;
    if (!c) return;  // the session's host, which only cleans up
    auto* r = win32k::shm_new<ProcessRecord>(c, getpid(), ++state().sequence);
    r->account = win32k::shm_new<Account>();
    reference(reinterpret_cast<u64>(c));  // until it has ended
    u32 size = *gp<u32>(image_export("W32ProcessSize"));
    auto* w = static_cast<u64*>(pool_alloc(size, 0x70727355));
    w[0] = reinterpret_cast<u64>(c);
    r->win32 = reinterpret_cast<u64>(w);
    c->dcomp = reinterpret_cast<u64>(r);
    {
        Guard g;
        state().processes.push_back(r);
    }
    go_in();
    NTSTATUS s = static_cast<NTSTATUS>(call(image_export("DCompositionProcessCallout"), r->win32, 1));
    go_out();
    if (!nt_success(s)) stop("the driver does not take this process: 0x%x", s);
}

static bool use_driver() {
    static std::atomic<int> here{0};  // 1 yes, 2 there is none
    if (int h = here.load(std::memory_order_acquire)) return h == 1;
    static std::mutex mu;
    std::lock_guard lk(mu);
    if (here) return here == 1;
    if (!state().ready) {
        Guard g;
        if (!state().ready) load();
    }
    if (state().ready == 2) {
        here = 2;
        return false;
    }
    if (!g_image) protect_image(state().image);
    join();
    here.store(1, std::memory_order_release);
    return true;
}

Enter::Enter() {
    // The session ends: the driver does not hear of it any more.
    if (!t_depth && state().torn.load(std::memory_order_acquire)) return;
    if (!t_depth && !use_driver()) return;
    go_in();
    ok = true;
}
Enter::~Enter() {
    if (ok) go_out();
}

// ---- processes that end --------------------------------------------------------------------

static void leave(ProcessRecord* r) {
    Cell* c = r->cell;
    {
        Guard g;
        r->over = true;
        std::erase(state().processes, r);
    }
    Cell* const before = std::exchange(t_attached, c);
    call(image_export("DCompositionProcessCallout"), r->win32, 0);
    close_handles(*r);
    if (global<u64>(kWindowManager) == reinterpret_cast<u64>(c)) {
        global<u64>(kWindowManager) = 0;
        dereference(reinterpret_cast<u64>(c));
    }
    t_attached = before;
    pool_free(gp<void>(std::exchange(r->win32, 0)));
    if (Account* a = std::exchange(r->account, nullptr)) release(a);  // what others free later still comes off it
    dereference(reinterpret_cast<u64>(c));  // and with the last reference the record goes
}

static void give_up(const std::string& why);
void process_exit() {
    ProcessRecord* r = g_image && process().cell ? record_of(process().cell) : nullptr;
    if (!r) return;
    // A program can end inside of the driver, by a fault there. Then what the driver was changing stays half changed, as
    // for a process that is killed (process_buried), and it cannot be asked to clean up: it would wait for its own locks.
    for (const DriverThread& t : state().threads)
        if (t.tid.load() && t.pid == static_cast<u32>(getpid()) && holds_locks(t)) {
            give_up("process " + std::to_string(process().pid) + " ended inside the driver of DirectComposition, with locks of the driver held");
            return;
        }
    leave_whole();
    Enter e;
    if (e.ok) leave(r);
}

// ---- the session ends (DESIGN 3.7a) --------------------------------------------------------
//
// A process that died while it was in the driver may have left what the driver keeps in the session's memory half
// changed, and nobody can tell which part. Windows would stop there and start again (a bug check). So does the
// session: from here on nobody goes into the driver any more, and the app starts Windows anew. The same when the
// window manager ends, in whatever way: LaunchApplicationSvc, which starts dwm.exe, does not start it again (seen: dwm.exe
// killed in a running phone, nothing in the next 40 s), and without it there is no picture.

static void give_up(const std::string& why) {
    u32 none = 0;
    if (!state().torn.compare_exchange_strong(none, 1)) return;
    logf("[dcomp] WINDOWS HAS TO START AGAIN: %s", why.c_str());
    win32k::end_session(true);
}

// The system calls of the driver, from then on: until the process is ended, which happens soon.
static void stay_if_torn() {
    if (!state().torn.load(std::memory_order_acquire)) return;
    Waiting w;
    for (;;) usleep(100000);
}

void leave_whole() {
    DriverThread* t = t_thread;
    if (!t || holds_locks(*t)) return;
    logf("[dcomp] it held no lock of the driver: only this process ends");
    t_depth = 0;
    t_thread = nullptr;
    t->tid.store(0);
}

// What a process that has died had of the driver. Its cells are still there: the driver hears of each handle that it is
// closed before it hears that an object is gone.
static void take_away(i32 host_pid) {
    int held = 0;
    for (DriverThread& t : state().threads) {
        if (!t.tid.load() || t.pid != static_cast<u32>(host_pid)) continue;
        held += holds_locks(t);
        release_locks(t);
        t.tid = 0;
    }
    if (held) logf("[dcomp] process %d ended with locks of the driver held", host_pid * 8);
    ProcessRecord* r = nullptr;
    {
        Guard g;
        for (ProcessRecord* p : state().processes)
            if (p->host_pid == host_pid) r = p;
    }
    if (!r) return;
    Enter e;
    if (e.ok) leave(r);
}

// Before the host takes away what a process had, if it did not end in good order. It was in the driver if one of its
// threads is still written down there. One that only waited had nothing half done, unless it held a lock.
static void process_buried(const Death& d) {
    if (!win32k::session_has(win32k::SLOT_COMPOSITION) || state().ready != 1 || d.clean) return;
    const u32 host_pid = d.pid / 8;
    bool torn = d.locks & LOCK_COMPOSITION, locks = false;
    u32 doing = d.service + 1;  // for the log: the call of a thread that was in the driver, best of one that held a lock
    for (DriverThread& t : state().threads) {
        const u32 tid = t.tid.load();
        if (!tid || t.pid != host_pid) continue;
        const ThreadRecord* r = pn::record_of(tid);
        const bool held = holds_locks(t);
        const bool half = held || !r || !(r->doing.load() & kDoingWait);
        if (r && (held ? !locks : half && !torn)) doing = r->doing.load();
        locks |= held;
        torn |= half;
    }
    if (!torn) {
        if (!d.locks) take_away(static_cast<i32>(host_pid));  // with one the session ends (deaths.cpp), and nobody may wait for it
        return;
    }
    char why[200];
    std::snprintf(why, sizeof why, "process %u died inside the driver of DirectComposition, in %s, %s", d.pid,
                  call_name(doing).c_str(), locks ? "with locks of the driver held" : "without a lock of the driver");
    give_up(why);
}

static void process_died(const Death& d) {
    if (!win32k::session_has(win32k::SLOT_COMPOSITION) || state().ready != 1 || state().torn) return;
    const i32 host_pid = static_cast<i32>(d.pid / 8);
    forget_tokens(host_pid);
    if (constexpr u32 kSessionEnds = 0x40010004; host_pid == state().composer && d.status != kSessionEnds) {
        char why[80];
        std::snprintf(why, sizeof why, "the window manager, process %u, has ended with 0x%x", d.pid, d.status);
        give_up(why);
    }
}

void host_init() {
    on_burial(process_buried);
    on_death(process_died);
}

void set_window_manager(bool on) {
    stay_if_torn();
    Enter e;
    if (!e.ok) return;
    const u64 me = reinterpret_cast<u64>(process().cell);
    u64& now = global<u64>(kWindowManager);
    if (on == (now == me) || (on && now)) return;
    // The first one in a session, and nobody after it: when it ends, so does the session (process_died), and until then no
    // other program takes its place.
    if (i32 none = 0; on && !state().composer.compare_exchange_strong(none, getpid()) && none != getpid()) return;
    if (on) reference(me);
    now = on ? me : 0;
    if (!on) dereference(me);
}
bool someone_composes() { return g_image && global<u64>(kWindowManager) != 0; }
bool window_manager() { return g_image && global<u64>(kWindowManager) == reinterpret_cast<u64>(process().cell); }
bool another_composes() {
    const i32 host_pid = win32k::session_has(win32k::SLOT_COMPOSITION) ? state().composer.load() : 0;
    return host_pid && host_pid != getpid();
}

// ---- the system's visuals ------------------------------------------------------------------

NTSTATUS create_system_visual(u64& visual) {
    static u64 function = 0;
    visual = 0;
    Enter e;
    if (!e.ok) return st::NOT_IMPLEMENTED;
    if (!function) function = image_export("CreateSharedSystemVisualObject");
    return static_cast<NTSTATUS>(call(function, reinterpret_cast<u64>(&visual)));
}

NTSTATUS open_system_visual(u64 visual, u64& handle) {
    static u64 function = 0;
    handle = 0;
    Enter e;
    if (!e.ok) return st::NOT_IMPLEMENTED;
    if (!function) function = image_export("?CreateHandle@CompositionObject@@QEBAJK_NDPEAPEAX@Z");
    constexpr u32 kReadWrite = 3;
    return static_cast<NTSTATUS>(call(function, visual, kReadWrite, 0 /*not inherited*/, 0 /*by the kernel*/, reinterpret_cast<u64>(&handle)));
}

void hold_system_visual(u64 visual) { reference(visual); }
void release_system_visual(u64 visual) {
    Enter e;
    dereference(visual);
}

// ---- faults --------------------------------------------------------------------------------

bool fault(int sig, siginfo_t* si, ucontext_t* uc) {
    auto& m = uc->uc_mcontext;
    if (!t_depth || !g_image) return false;
    u64 address = reinterpret_cast<u64>(si->si_addr);
    u32 code = st::ACCESS_VIOLATION;
    Registers r{};
    r.pc = m.pc;
    const bool raised = sig == SIGTRAP && !in_image(m.pc) && *gp<u32>(m.pc) == (0xD4200000 | 0x4D31 << 5);
    if (raised) {
        code = static_cast<u32>(m.regs[0]);
        r.pc = m.regs[30];
        address = 0;
    } else if (!in_image(m.pc) || (sig != SIGSEGV && sig != SIGBUS) || in_image(address)) {
        return false;
    } else if (sig == SIGBUS && si->si_code == BUS_ADRALN) {
        code = st::DATATYPE_MISALIGNMENT;
    }
    std::memcpy(r.x, m.regs, sizeof r.x);
    r.sp = m.sp;
    auto* fp = reinterpret_cast<fpsimd_context*>(m.__reserved);  // always the first record
    for (int i = 0; i < 8; ++i) std::memcpy(&r.d[i], &fp->vregs[8 + i], 8);
    if (!find_handler(r, code, address, raised)) return false;
    PN_INFO("[dcomp] the driver handles 0x%x at %llx, for the address %llx", code, static_cast<unsigned long long>(m.pc - g_image),
            static_cast<unsigned long long>(address));
    std::memcpy(m.regs, r.x, sizeof(u64) * 18);  // x18 is the host's
    std::memcpy(m.regs + 19, r.x + 19, sizeof(u64) * 12);
    m.sp = r.sp;
    m.pc = r.pc;
    for (int i = 0; i < 8; ++i) std::memcpy(&fp->vregs[8 + i], &r.d[i], 8);
    return true;
}

void describe_fault(ucontext_t* uc) {
    if (!t_depth || !g_image) return;
    logf("[dcomp] in the driver:");
    log_stack(uc->uc_mcontext.pc, 0);
    log_stack(uc->uc_mcontext.regs[29], uc->uc_mcontext.regs[30]);
}

// ---- system calls --------------------------------------------------------------------------

static u64 pass_on(Call& c, const char* name, u64& function) {
    stay_if_torn();
    Enter e;
    if (!e.ok) return st::NOT_IMPLEMENTED;
    if (!function) function = image_export(name);
    arm_death(name);
    const u64 r = call(function, c.arg(0), c.arg(1), c.arg(2), c.arg(3), c.arg(4), c.arg(5), c.arg(6), c.arg(7), c.arg(8), c.arg(9),
                       c.arg(10), c.arg(11));
    die_if_armed("as the driver returns");
    return r;
}

#define PASS_ON(Name)                                  \
    static u64 pass_##Name(Call& c) {                  \
        static u64 function = 0;                       \
        return pass_on(c, #Name, function);            \
    }                                                  \
    static SyscallRegistration reg_##Name(#Name, pass_##Name, SyscallRegistration::OwnLocks);

PASS_ON(NtBindCompositionSurface)
PASS_ON(NtUnBindCompositionSurface)
PASS_ON(NtCreateCompositionSurfaceHandle)
PASS_ON(NtValidateCompositionSurfaceHandle)
PASS_ON(NtNotifyPresentToCompositionSurface)
PASS_ON(NtOpenCompositionSurfaceDirtyRegion)
PASS_ON(NtOpenCompositionSurfaceSectionInfo)
PASS_ON(NtOpenCompositionSurfaceSwapChainHandleInfo)
PASS_ON(NtQueryCompositionSurfaceBinding)
PASS_ON(NtQueryCompositionSurfaceHDRMetaData)
PASS_ON(NtQueryCompositionSurfaceRenderingRealization)
PASS_ON(NtQueryCompositionSurfaceStatistics)
PASS_ON(NtSetCompositionSurfaceAnalogExclusive)
PASS_ON(NtSetCompositionSurfaceBufferUsage)
PASS_ON(NtSetCompositionSurfaceDirectFlipState)
PASS_ON(NtSetCompositionSurfaceHDRMetaData)
PASS_ON(NtSetCompositionSurfaceIndependentFlipInfo)
PASS_ON(NtSetCompositionSurfaceStatistics)
PASS_ON(NtCompositionInputThread)
PASS_ON(NtCompositionSetDropTarget)
PASS_ON(NtCreateCompositionInputSink)
PASS_ON(NtCreateImplicitCompositionInputSink)
PASS_ON(NtDuplicateCompositionInputSink)
PASS_ON(NtQueryCompositionInputIsImplicit)
// The queue behind a sink, with the window it belongs to at +8. The registrar of CoreMessaging sets the top bit in the number
// of every window that more than one process sees (0x80008003), and Microsoft's parts widen such a number in two ways: the
// shell, which makes the sink of an app's view, with its sign (InitInputSink in MobileUIRes), MinUser in the app with zeros.
// CoreUI in the app looks a touch's window up as 64 bits to turn the place for an app in landscape, and finds nothing. So
// the window comes back the way the app itself knows it.
static u64 pass_queue(Call& c) {
    static u64 function = 0;
    const u64 r = pass_on(c, "NtQueryCompositionInputQueueAndTransform", function);
    constexpr u32 kOfWindow = 2;  // kinds 2 to 4 belong to a window, 0 and 1 are nobody's
    u64* info = gp<u64>(c.arg(2));
    if (nt_success(static_cast<NTSTATUS>(r)) && static_cast<u32>(info[0]) >= kOfWindow) info[1] = static_cast<u32>(info[1]);
    return r;
}
static SyscallRegistration reg_queue("NtQueryCompositionInputQueueAndTransform", pass_queue, SyscallRegistration::OwnLocks);
PASS_ON(NtQueryCompositionInputSink)
PASS_ON(NtQueryCompositionInputSinkLuid)
PASS_ON(NtQueryCompositionInputSinkViewId)
PASS_ON(NtUpdateInputSinkTransforms)
PASS_ON(NtDCompositionAddCrossDeviceVisualChild)
PASS_ON(NtDCompositionCommitSynchronizationObject)
PASS_ON(NtDCompositionConfirmFrame)
PASS_ON(NtDCompositionConnectPipe)
PASS_ON(NtDCompositionCreateAndBindSharedSection)
PASS_ON(NtDCompositionCreateChannel)
PASS_ON(NtDCompositionCreateDwmChannel)
PASS_ON(NtDCompositionCreateSharedVisualHandle)
PASS_ON(NtDCompositionCurrentBatchId)
PASS_ON(NtDCompositionDestroyChannel)
PASS_ON(NtDCompositionDestroyConnection)
PASS_ON(NtDCompositionDiscardFrame)
PASS_ON(NtDCompositionDuplicateHandleToProcess)
PASS_ON(NtDCompositionEnableDDASupport)
PASS_ON(NtDCompositionEnableMMCSS)
PASS_ON(NtDCompositionGetChannels)
PASS_ON(NtDCompositionGetConnectionBatch)
PASS_ON(NtDCompositionGetDeletedResources)
PASS_ON(NtDCompositionGetFrameLegacyTokens)
PASS_ON(NtDCompositionGetFrameStatistics)
PASS_ON(NtDCompositionGetFrameSurfaceUpdates)
PASS_ON(NtDCompositionReferenceSharedResourceOnDwmChannel)
PASS_ON(NtDCompositionRegisterThumbnailVisual)
PASS_ON(NtDCompositionReleaseAllResources)
PASS_ON(NtDCompositionRemoveCrossDeviceVisualChild)
PASS_ON(NtDCompositionRetireFrame)
PASS_ON(NtDCompositionSetChannelCallbackId)
PASS_ON(NtDCompositionSetChannelCommitCompletionEvent)
PASS_ON(NtDCompositionSetDebugCounter)
PASS_ON(NtDCompositionSubmitDWMBatch)
PASS_ON(NtDCompositionSynchronize)
PASS_ON(NtDCompositionTelemetryAnimationScenarioBegin)
PASS_ON(NtDCompositionTelemetryAnimationScenarioReference)
PASS_ON(NtDCompositionTelemetryAnimationScenarioUnreference)
PASS_ON(NtDCompositionTelemetrySetApplicationId)
PASS_ON(NtDCompositionTelemetryTouchInteractionBegin)
PASS_ON(NtDCompositionTelemetryTouchInteractionEnd)
PASS_ON(NtDCompositionTelemetryTouchInteractionUpdate)
PASS_ON(NtDCompositionUpdatePointerCapture)
PASS_ON(NtDCompositionWaitForChannel)
PASS_ON(NtTokenManagerConfirmOutstandingAnalogToken)
PASS_ON(NtTokenManagerCreateCompositionTokenHandle)
PASS_ON(NtTokenManagerGetAnalogExclusiveSurfaceUpdates)
PASS_ON(NtTokenManagerGetAnalogExclusiveTokenEvent)
PASS_ON(NtTokenManagerOpenSectionAndEvents)
PASS_ON(NtTokenManagerThread)

// The driver does not look at who asks for the screen's connection: on Windows only the window manager's rights
// to the function's callers keep others away.
static u64 create_connection(Call& c) {
    static u64 function = 0;
    if (!window_manager()) return st::ACCESS_DENIED;
    return pass_on(c, "NtDCompositionCreateConnection", function);
}
static SyscallRegistration reg_connection("NtDCompositionCreateConnection", create_connection, SyscallRegistration::OwnLocks);

// NtDesktopCaptureBits(monitor, x, y, width, height, format, event, section): a picture of the screen. The driver opens
// both handles once more in the window manager's process and puts the request into its next batch; the window manager
// draws into the section, sets the event and closes the two. The driver cannot hold a section of ours, so the handles
// are made here, and only its inner functions run. On the phone the window manager itself asks, for the pictures of the
// task switcher; others are refused.
static u64 capture_desktop(Call& c) {
    constexpr u32 kGetConnection = 0x20a00, kAddRequest = 0x125210, kReleaseConnection = 0x21a40;
    if (!window_manager()) {
        PN_REFUSED("[dcomp] NtDesktopCaptureBits is only done for the window manager");
        return st::ACCESS_DENIED;
    }
    HandleEntry event, section;
    if (!handles().entry(c.arg(6), event) || !handles().entry(c.arg(7), section)) return st::INVALID_HANDLE;
    if (event.obj->type != ObjType::Event || section.obj->type != ObjType::Section) return st::OBJECT_TYPE_MISMATCH;
    stay_if_torn();
    Enter e;
    if (!e.ok) return st::NOT_IMPLEMENTED;
    const u64 connection = call(g_image + kGetConnection);
    if (!connection) return st::UNSUCCESSFUL;
    const u64 mine[2] = {handles().insert(event.obj, 2), handles().insert(section.obj, 3)};  // EVENT_MODIFY_STATE; query and map for writing
    arm_death("NtDesktopCaptureBits");
    const NTSTATUS s = static_cast<NTSTATUS>(call(g_image + kAddRequest, connection, c.arg(0), c.arg32(1), c.arg32(2), c.arg32(3), c.arg32(4), c.arg32(5), mine[0], mine[1]));
    call(g_image + kReleaseConnection, connection);
    if (!nt_success(s))
        for (u64 h : mine) handles().close(h);
    die_if_armed("as the driver returns");
    return s;
}
static SyscallRegistration reg_capture("NtDesktopCaptureBits", capture_desktop, SyscallRegistration::OwnLocks);

constexpr NTSTATUS kQuotaExceeded = 0xC0000044;

// What a program sends stays in the driver's pool until the window manager takes it. One that sends without waiting,
// while the window manager is slow or stopped, waits here, and then gets STATUS_QUOTA_EXCEEDED (state.hpp).
static u64 commit(Call& c) {
    static u64 function = 0;
    if (!wait_for_quota()) return kQuotaExceeded;
    return pass_on(c, "NtDCompositionCommitChannel", function);
}
static u64 process_batch(Call& c) {
    static u64 function = 0;
    if (!wait_for_quota()) return kQuotaExceeded;
    return pass_on(c, "NtDCompositionProcessChannelBatchBuffer", function);
}
static u64 begin_frame(Call& c) {
    static u64 function = 0;
    const u64 r = pass_on(c, "NtDCompositionBeginFrame", function);
    state().frames.fetch_add(1, std::memory_order_release);
    return r;
}
static SyscallRegistration reg_frame("NtDCompositionBeginFrame", begin_frame, SyscallRegistration::OwnLocks);
static SyscallRegistration reg_commit("NtDCompositionCommitChannel", commit, SyscallRegistration::OwnLocks);
static SyscallRegistration reg_batch("NtDCompositionProcessChannelBatchBuffer", process_batch, SyscallRegistration::OwnLocks);

}  // namespace pn::dcomp
