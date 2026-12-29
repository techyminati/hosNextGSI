// What the parts of dcomp/ share.
#pragma once
#include <atomic>

#include "../ke.hpp"
#include "../thread.hpp"
#include "driver.hpp"

namespace pn::dcomp {

using ke::Cell;

// ---- the functions of ntoskrnl -------------------------------------------------------------

struct Import {
    Import(const char* name, const void* what);  // a function, or for data the address of the variable
};
const void* find_import(const char* name);

// NTOS(Name, Result, (parameters)) { ... } makes a function that the driver imports.
#define NTOS(Name, Result, Parameters)                                             \
    static Result Name Parameters;                                                 \
    static const Import import_##Name(#Name, reinterpret_cast<const void*>(Name)); \
    static Result Name Parameters

// ---- the image -----------------------------------------------------------------------------

// Copies the image from its file to `base` and connects it. The protection of its sections comes later.
bool load_image(const std::string& file, u64 base);
bool image_size(const std::string& file, u32& size);
u32 image_stamp(const std::string& file);  // TimeDateStamp
void protect_image(u64 base);  // in this process
// Fills a table of functions in the image, by its places [from, to), with ones that stop. Before protect_image.
void fill_table(u32 from, u32 to, const char* whose);
void fill_graphics_table();  // graphics.cpp
u64 image_export(const char* name);
bool in_image(u64 a);
void log_stack(u64 fp, u64 lr);  // the driver's part of it
// Something that must not be: a mistake of ours, or a state that nobody can go on from.
[[noreturn, gnu::format(printf, 1, 2)]] void stop(const char* fmt, ...);

struct Registers {
    u64 x[31], sp, pc;
    double d[8];  // d8 to d15
};
// Finds the __except block for a fault at r.pc and makes r continue there. called: pc is where a call returns to.
bool find_handler(Registers& r, u32 code, u64 address, bool called);

extern u64 g_image;  // null until this process can use the driver

// ---- shared state --------------------------------------------------------------------------

constexpr int kThreads = 1024, kHeld = 32, kKernelHandles = 4096;

// A thread while it is in the driver.
struct DriverThread {
    std::atomic<u32> tid;  // the host's; 0: free
    u32 pid;               // the host's
    u64 held[kHeld];       // locks (locks.cpp)
};

// The driver's pool that one process's calls took: it comes off when the memory is freed, by whichever process frees
// it. It lives while the process does or memory is charged to it, so a block that outlives its process stays safe.
struct Account {
    std::atomic<u64> bytes{0};
    std::atomic<u32> users{1};  // the process, and each block charged to it
    std::atomic<bool> told{false}, refused{false};  // said that its commits wait, that it gets no more
    u64 frame = 0;  // State::frames when a commit over the limit was let through last
    u64 logged = 0;  // when it was said last how much it has
    u64 passed = 0;  // bytes when a commit over the limit was let through last
    // By the driver's tags, for the log: what the bytes are.
    struct Tag {
        std::atomic<u32> tag{0};
        std::atomic<i64> bytes{0};
        std::atomic<u64> made{0}, freed{0};
    } tags[16];
};
void release(Account* a);

// Limits for each process but the window manager. Over the first one its commits wait for the window manager to take
// what it sent; if that does not happen soon they fail with STATUS_QUOTA_EXCEEDED. Over the second, the driver's
// allocations in its calls fail.
constexpr u64 kCommitLimit = 32ull << 20, kPoolLimit = 64ull << 20;
// Waits in commit calls while the calling process is over kCommitLimit: true when it is no longer, false when the
// window manager has gone before.
bool wait_for_quota();
bool someone_composes();  // whether there is a window manager

struct ProcessRecord {
    Cell* cell;
    i32 host_pid;
    u64 sequence;
    u64 win32 = 0;     // W32PROCESS
    Account* account = nullptr;
    bool over = false;  // it has ended, or is about to
    win32k::svector<u64> unmaps;  // views in it that calls of others want gone: only it can do that
    std::atomic<u32> unmap_count{0};
};

struct KernelHandle {
    u64 object;
    u32 access;
};

struct Body;

// A present on its way to the window manager.
struct PresentToken {
    u32 size;
    alignas(8) u8 bytes[0x438];
};
constexpr u32 kTokens = 128;
// A handle to a surface that the window manager has got for a token before it gets the token: the frame is not drawn yet.
struct EarlyHandle {
    i32 from;  // host process id of the program
    u64 handle;
};

struct State {
    win32k::ShmLock lock{LOCK_COMPOSITION};  // for a few instructions at a time: nothing else is locked under it
    std::atomic<u32> ready{0};               // 1: usable, 2: there is no driver
    u64 image = 0, size = 0;
    std::atomic<u64> sequence{0};
    Body* bodies = nullptr;
    win32k::svector<ProcessRecord*> processes;  // those that run
    win32k::svector<u64> gone;                  // bodies without a user any more; the driver has to hear of it
    std::atomic<u32> gone_count{0};
    win32k::smap<u64, Cell*> session_views;
    DriverThread threads[kThreads] = {};
    KernelHandle kernel_handles[kKernelHandles] = {};
    std::atomic<u64> present_queue{0};  // an event, made when it is wanted (graphics.cpp)
    PresentToken tokens[kTokens] = {};         // a ring: so many of them, from the first on
    u32 first_token = 0, token_count = 0;
    win32k::svector<EarlyHandle> early_handles;
    win32k::svector<u64> stray_handles;  // whose tokens will not come any more: the window manager closes them
    std::atomic<u64> frames{0};         // that the window manager began (NtDCompositionBeginFrame)
    // Somebody died inside the driver: what it keeps may be half changed, and the session ends (driver.cpp).
    std::atomic<u32> torn{0};
    std::atomic<i32> composer{0};  // the host's process id of the window manager, also when it has gone
    std::atomic<u32> died_on_purpose{0};  // POCKETNT_DIE_IN (memory.cpp)
};
State& state();
struct Guard {
    Guard() { state().lock.lock(); }
    ~Guard() { state().lock.unlock(); }
    Guard(const Guard&) = delete;
};

// ---- calls into the driver -----------------------------------------------------------------

// The calling thread goes into the driver, for as long as this exists. Not with one of our locks held.
struct Enter {
    Enter();
    ~Enter();
    Enter(const Enter&) = delete;
    bool ok = false;  // false: there is no driver
};
DriverThread& self();  // inside Enter
// The calling thread will not come back from the driver, because of something the kernel lacks (stop()). The driver
// changes what processes share under locks of its own. So if the thread holds none, that is whole, and this leaves the
// driver: the process ends alone. What the call had made is lost to the session.
void leave_whole();

template <typename... A>
u64 call(u64 function, A... a) {
    static_assert(sizeof...(A) <= 12);
    return reinterpret_cast<u64 (*)(decltype(static_cast<u64>(a))...)>(function)(static_cast<u64>(a)...);
}

extern thread_local Cell* t_attached;  // KeStackAttachProcess
Cell* current_process();
ProcessRecord* record_of(const Cell* process);  // null if it has not used the driver
u64 thread_id();

// ---- objects (objects.cpp) -----------------------------------------------------------------

// In front of the body of an object of the driver's own type.
struct alignas(16) Body {
    static constexpr u32 kMagic = 0x59444F42;
    Body *next = nullptr, *prev = nullptr;
    Cell* cell = nullptr;
    win32k::svector<std::pair<i32, u32>> handles;  // host process id, and how many it has
    u32 total = 0;
    alignas(16) u32 magic = kMagic;
    u64 address() { return reinterpret_cast<u64>(this + 1); }
    static Body* of(u64 address) { return reinterpret_cast<Body*>(address) - 1; }
};

Cell* cell_of(u64 object);  // stops if it is no object
void reference(u64 object);
void dereference(u64 object);
u64 new_event(bool notification);  // with one reference
void set_event(u64 object);
// The types of the graphics kernel's objects, as the driver compares them.
u64 shared_texture_type();
u64 shared_fence_type();
void run_deletes();                  // tells the driver of the objects that are gone
void close_handles(ProcessRecord&);  // all of a process that is over

// ---- memory and locks ----------------------------------------------------------------------

void* pool_alloc(u64 size, u32 tag);
void arm_death(const char* name);     // POCKETNT_DIE_IN (memory.cpp)
void die_if_armed(const char* where);
void pool_free(void* p);
u64 new_section(u64 size, u32 protect, u32 attributes);  // with one reference
void drain_unmaps();                  // of this process
u64 new_resource();                   // an ERESOURCE
bool holds_locks(const DriverThread& t);
void release_locks(DriverThread& t);  // of a thread that is no more

}  // namespace pn::dcomp
