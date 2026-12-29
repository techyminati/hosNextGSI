// The session: what every process on one desktop shares.
//
// win32k's state (windows, classes, menus, message queues, atoms, input, window surfaces)
// lives in one memfd that every kernel process of the session maps at the same address, so
// pointers into it mean the same everywhere and user32 can read its part in place. One
// recursive lock guards all of it, as win32k's own user lock does: it is taken for every
// win32k system service and let go while a service calls out to user mode or waits.
//
// A session starts with the first pocketnt. It forks the session host, a process without
// Windows code that composes the screen, takes input from outside and cleans up after
// processes that died. The host lives as long as any process of the session does.
#pragma once
#include <atomic>
#include <deque>
#include <map>
#include <string>
#include <vector>

#include "../calls.hpp"
#include "../nt.hpp"

namespace pn::win32k {

// Creates the session, or joins the one this process was started into. Call first in main,
// before the zygote starts and while there is one thread. In the session host this does not
// return. socket: serve programs that connect to this abstract socket (see host.cpp).
void session_init(int screen_w, int screen_h, const std::string& socket, const std::vector<std::string>& kernel_args);
// Descriptors of the session that a child kernel keeps (fixed numbers).
constexpr int kSessionFd = 180, kLivenessFd = 181, kFrameFd = 182, kSoundFd = 183, kZygoteFd = 184, kTimeFd = 185,
              kCameraFd = 186, kSessionFdEnd = 187;
// After AddressSpace::init: records the mapping, so Windows code sees it as memory.
void session_register();

// Asks a window of CoreMessaging's to run what is waiting on its thread's completion port.
void post_dispatch(u64 window);

// ---- shared memory ------------------------------------------------------------------------

constexpr u64 kSessionBase = 0x3000000000ull;
constexpr u64 kSessionSize = 768ull << 20;
inline bool in_session(u64 p) { return p >= kSessionBase && p < kSessionBase + kSessionSize; }

u64 shm_alloc(u64 size);  // zeroed, 16-byte aligned; whole pages for large blocks
u64 shm_alloc_large(u64 size);  // the same for a picture; 0: too little would be left for everything else
void shm_free(u64 p);     // ignores what shm_alloc did not return
u64 shm_used();           // bytes in all blocks that are not free

template <typename T>
struct ShmAlloc {
    using value_type = T;
    ShmAlloc() = default;
    template <typename U>
    ShmAlloc(const ShmAlloc<U>&) {}
    T* allocate(size_t n) { return reinterpret_cast<T*>(shm_alloc(n * sizeof(T))); }
    void deallocate(T* p, size_t) { shm_free(reinterpret_cast<u64>(p)); }
    template <typename U>
    bool operator==(const ShmAlloc<U>&) const { return true; }
};
using sstring = std::basic_string<char16_t, std::char_traits<char16_t>, ShmAlloc<char16_t>>;
template <typename T>
using svector = std::vector<T, ShmAlloc<T>>;
template <typename T>
using sdeque = std::deque<T, ShmAlloc<T>>;
template <typename K, typename V, typename C = std::less<K>>
using smap = std::map<K, V, C, ShmAlloc<std::pair<const K, V>>>;

inline std::u16string str(const sstring& s) { return std::u16string(s.data(), s.size()); }
inline sstring sstr(const std::u16string& s) { return sstring(s.data(), s.size()); }

template <typename T, typename... A>
T* shm_new(A&&... a) { return new (reinterpret_cast<void*>(shm_alloc(sizeof(T)))) T(std::forward<A>(a)...); }
template <typename T>
void shm_delete(T* p) {
    if (!p) return;
    p->~T();
    shm_free(reinterpret_cast<u64>(p));
}

// A recursive lock in shared memory that survives the death of the thread that holds it. The one word says
// both that it is held and by whom, so there is no moment at which nobody could tell.
struct ShmLock {
    explicit ShmLock(u32 bit);  // its SessionLock; has to stay where it is made
    std::atomic<u32> word{0};   // 0 free, or the host thread id, with kWaiters if others wait
    u32 depth = 0, bit;
    static constexpr u32 kWaiters = 0x80000000;
    void lock();
    void unlock();
    bool mine() const;
};

// ---- the user lock ------------------------------------------------------------------------

void user_lock();
void user_unlock();
bool user_lock_held();  // by this thread
// For callbacks and waits: gives the lock up entirely, and takes it back as deep as it was.
u32 user_unlock_all();
void user_relock(u32 depth);
// Before a process ends: from here on only the calling thread gets the session's locks. Waits until no other has one.
void last_thread();
// For the session's host, when a process has ended (deaths.cpp).
void release_locks_of(i32 host_pid);
void forget_threads_of(i32 host_pid);
struct UserGuard {
    UserGuard() { user_lock(); }
    ~UserGuard() { user_unlock(); }
    UserGuard(const UserGuard&) = delete;
};
// Stands where a module's own mutex would: all shared state has the one lock.
struct UserMutex {
    void lock() { user_lock(); }
    void unlock() { user_unlock(); }
};

// An event for processes to wait on. Read seq under the lock, then wait without it.
struct ShmEvent {
    std::atomic<u32> seq{0};
    void notify_all();
    // Until notified after `seen` was read, or the timeout.
    void wait(u32 seen, u64 timeout_ms);
};

// ---- the session's root -------------------------------------------------------------------

// Each module keeps its shared state in a slot, made on first use (under the lock).
enum Slot {
    SLOT_SHARED, SLOT_USER_ATOMS, SLOT_GLOBAL_ATOMS, SLOT_CLASSES, SLOT_WINDOWS, SLOT_QUEUES, SLOT_MENUS,
    SLOT_CURSORS, SLOT_INPUT, SLOT_CARET, SLOT_ACCELS, SLOT_SCROLL, SLOT_CLIPBOARD, SLOT_DISPLAY, SLOT_HOOKS, SLOT_MSGMAPS,
    SLOT_KE, SLOT_ALPC, SLOT_REGISTRY, SLOT_USERS_SESSION, SLOT_SESSION_DIBS, SLOT_API_HOOK, SLOT_PROC_HANDLES,
    SLOT_WNF, SLOT_WINDOW_HOOKS, SLOT_IDENTITIES, SLOT_COMPOSITION, SLOT_RAW_INPUT, SLOT_NAVIGATION,
    SLOT_TRACE, SLOT_GRAPHICS, SLOT_POWER, SLOT_PHONE, SLOT_GPU, SLOT_DEVICES, SLOT_CAMERA, SLOT_BUDGET, SLOT_WIFI,
    SLOT_COUNT = 48,
};
u64& session_slot(int i);
ThreadRecord* thread_records();  // calls.hpp
template <typename T>
T& shared_state(Slot i) {
    u64& p = session_slot(i);
    if (!p) {
        UserGuard g;
        if (!p) p = reinterpret_cast<u64>(shm_new<T>());
    }
    return *reinterpret_cast<T*>(p);
}

bool session_has(Slot i);  // whether the slot's state exists yet
bool process_alive(u32 pid);  // a Windows process id of the session
u64 now_ms();
u64 session_id();   // random, the same in all its processes

// Programs share the session's host and Windows' own services (lsass, services.exe and what that
// starts), which the host starts when a program first wants one. False: this process is one of them.
bool want_services();
void want_event_log();  // after want_services
// Waits until the desktop's visual style is loaded, which the host has UXInit.dll do when a program
// first looks for it. Without a theme in the image it does nothing.
void want_theme();
bool theme_loader();  // whether this process is the one doing it

// A thread or a process of the session ended: its windows, classes, menus... go (window.cpp).
void thread_gone(u32 tid);
void process_gone(u32 pid);

}  // namespace pn::win32k
