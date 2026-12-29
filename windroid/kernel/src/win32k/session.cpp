#include "../syscall.hpp"
#include "session.hpp"

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../driver/common/camera.hpp"
#include "../../driver/common/sound.hpp"
#include "../budget.hpp"
#include "../log.hpp"
#include "../spawn.hpp"
#include "../vm.hpp"
#include "host.hpp"

namespace pn::win32k {

namespace {

constexpr u64 kMagic = 0x3130534553544E50ull;
constexpr u64 kBlockMagic = 0x4B4C42;
constexpr int kBins = 176;

struct Root {
    u64 magic;
    u64 locks[kSessionLocks];    // by the number of their bit
    ShmLock user{LOCK_USER}, heap{LOCK_HEAP};
    u64 id;
    u64 bump;
    u64 used;         // in blocks that are not free
    u64 bins[kBins];  // free blocks by size class, linked through their first word
    u64 slots[SLOT_COUNT];
    LogShare log;
    ThreadRecord threads[kThreadRecords];
};

struct Block {  // in front of every allocation
    u32 magic;
    u32 bin;
    u64 size;
};
static_assert(sizeof(Block) == 16);

Root* root() { return reinterpret_cast<Root*>(kSessionBase); }

long futex(std::atomic<u32>* w, int op, u32 val, const timespec* ts = nullptr) {
    return syscall(SYS_futex, reinterpret_cast<u32*>(w), op, val, ts, nullptr, 0);
}

// libc caches it, and corrects it in the child of a fork. A cache of our own did not: the session
// host, forked after the first use of the lock, went by the id of the thread that forked it, and
// the two were in each other's critical sections.
u32 self_tid() { return static_cast<u32>(gettid()); }

// A process that has ended keeps its id until its parent asks for its status: kill() finds it still.
bool thread_dead(u32 tid) {
    if (kill(static_cast<pid_t>(tid), 0) != 0) return errno == ESRCH;
    char path[40], line[256];
    std::snprintf(path, sizeof path, "/proc/%u/stat", tid);
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT;
    ssize_t n = ::read(fd, line, sizeof line - 1);
    ::close(fd);
    if (n <= 0) return n < 0 && errno == ESRCH;
    line[n] = 0;
    const char* state = std::strrchr(line, ')');
    return state && state[1] && (state[2] == 'Z' || state[2] == 'X');
}

// Size classes: 16-byte steps to 1 KB, then four steps per doubling.
int bin_of(u64 size, u64& rounded) {
    if (size <= 1024) {
        rounded = align_up(size ? size : 1, 16);
        return static_cast<int>(rounded / 16 - 1);
    }
    int lg = 63 - __builtin_clzll(size - 1);  // 2^lg < size <= 2^(lg+1)
    u64 step = 1ull << (lg - 2);
    u64 q = (size - 1 - (1ull << lg)) / step;  // 0..3
    rounded = (1ull << lg) + (q + 1) * step;
    return 64 + (lg - 10) * 4 + static_cast<int>(q);
}

}  // namespace

// ---- lock ---------------------------------------------------------------------------------

// The thread that ends this process, once nobody else here may hold a lock of the session: one that is
// held when its thread vanishes leaves what it guards half changed.
//   The last thread   says that it is the last, then looks for the others' marks, and waits until there is none.
//   Any other         marks a lock as being taken, then looks whether there is a last thread, and only then takes it.
// So one of the two sees the other, and no lock is taken that would not be given back. Whoever holds one already has to
// get the next one, too: the last thread waits for it.
static std::atomic<u32> g_last_thread{0};

static bool too_late(u32 me) {
    u32 last = g_last_thread.load();
    return last && last != me;
}

[[noreturn]] static void park() {
    for (;;) ::pause();
}

ThreadRecord* thread_records() { return root()->threads; }

ShmLock::ShmLock(u32 b) : bit(b) { root()->locks[__builtin_ctz(b)] = reinterpret_cast<u64>(this); }

bool ShmLock::mine() const { return (word.load(std::memory_order_relaxed) & ~kWaiters) == self_tid(); }

void ShmLock::lock() {
    const u32 me = self_tid();
    if ((word.load(std::memory_order_relaxed) & ~kWaiters) == me) {
        ++depth;
        return;
    }
    ThreadRecord& r = my_record();
    const u32 taking = bit << kTaking;
    auto mark = [&] {
        r.locks.fetch_or(taking);
        if (!too_late(me) || (r.locks.load() & ~taking)) return;
        r.locks.fetch_and(~taking);
        park();
    };
    mark();
    u32 seen = 0, waited = 0, holder = 0;
    if (!word.compare_exchange_strong(seen, me, std::memory_order_acquire)) {
        r.locks.fetch_and(~taking);
        for (;;) {
            seen = word.load();
            if (!seen) {
                mark();
                if (word.compare_exchange_strong(seen, me | kWaiters, std::memory_order_acquire)) break;  // others may wait too
                r.locks.fetch_and(~taking);
                continue;
            }
            if (!(seen & kWaiters) && !word.compare_exchange_strong(seen, seen | kWaiters)) continue;
            seen |= kWaiters;
            timespec ts{0, 200 * 1000000};
            if (futex(&word, FUTEX_WAIT, seen, &ts) == 0 || errno != ETIMEDOUT) continue;
            // A holder that was killed never lets go. The session's host does it in its place (deaths.cpp); this is
            // for when that is not there yet.
            const u32 o = seen & ~kWaiters;
            if (thread_dead(o)) {
                mark();
                if (word.compare_exchange_strong(seen, me | kWaiters)) {
                    logf("[session] took the lock %x from dead thread %u", bit, o);
                    break;
                }
                r.locks.fetch_and(~taking);
                continue;
            }
            // Only time without any change of hands counts: under load others get the lock first.
            if (o != holder) holder = o, waited = 0;
            if (++waited == 10) {
                ThreadRecord* its = record_of(o);
                logf("[session] thread %u has waited 2 s for the lock %x, which %u holds (depth %u) in %s", me, bit, o, depth,
                     its ? call_name(its->doing).c_str() : "?");
                syscall(SYS_tkill, o, SIGUSR2);  // it logs where it is (trap.cpp)
            }
        }
    }
    r.locks.fetch_xor(taking | bit);
    depth = 1;
}

void ShmLock::unlock() {
    if (--depth) return;
    my_record().locks.fetch_and(~bit);  // first: what it guards is whole again
    if (word.exchange(0, std::memory_order_release) & kWaiters) futex(&word, FUTEX_WAKE, 1);
}

void user_lock() { root()->user.lock(); }
void user_unlock() { root()->user.unlock(); }
bool user_lock_held() { return root()->user.mine(); }

u32 user_unlock_all() {
    ShmLock& l = root()->user;
    if (!l.mine()) return 0;
    u32 d = l.depth;
    l.depth = 1;
    l.unlock();
    return d;
}

void user_relock(u32 depth) {
    if (!depth) return;
    user_lock();
    root()->user.depth = depth;
}

void last_thread() {
    if (!root()) return;
    g_last_thread = self_tid();
    wait_for_locks(2000);
}

void release_locks_of(i32 host_pid) {
    Root* r = root();
    for (u64 p : r->locks) {
        if (!p) continue;
        auto& l = *reinterpret_cast<ShmLock*>(p);
        u32 w = l.word.load();
        const u32 o = w & ~ShmLock::kWaiters;
        const u64 who = static_cast<u64>(host_pid) << 32 | o;
        if (!o || std::none_of(std::begin(r->threads), std::end(r->threads), [&](ThreadRecord& t) { return t.who.load() == who; }))
            continue;
        while ((w & ~ShmLock::kWaiters) == o)
            if (l.word.compare_exchange_strong(w, 0)) {
                futex(&l.word, FUTEX_WAKE, 1);
                break;
            }
    }
}

void forget_threads_of(i32 host_pid) {
    for (auto& t : root()->threads)
        if (static_cast<i32>(t.who.load() >> 32) == host_pid) t.who = 0;
}

u64 session_id() { return root()->id; }

struct HeapGuard {
    HeapGuard() { root()->heap.lock(); }
    ~HeapGuard() { root()->heap.unlock(); }
};

void ShmEvent::notify_all() {
    seq.fetch_add(1, std::memory_order_release);
    futex(&seq, FUTEX_WAKE, 0x7FFFFFFF);
}

void ShmEvent::wait(u32 seen, u64 ms) {
    timespec ts{static_cast<time_t>(ms / 1000), static_cast<long>(ms % 1000) * 1000000};
    Waiting w;
    futex(&seq, FUTEX_WAIT, seen, &ts);
}

// ---- memory -------------------------------------------------------------------------------

static u64 allocate(u64 size, u64 spare) {
    HeapGuard g;
    Root* r = root();
    u64 total;
    int bin = bin_of(size + sizeof(Block), total);
    if (bin >= kBins && spare) return 0;
    if (bin >= kBins) fatal("session: a block of %llu bytes", (unsigned long long)size);
    u64 b = r->bins[bin];
    if (!b && spare && r->bump + total + spare > kSessionBase + kSessionSize) {
        // Memory that was used for something larger and is free again. It stays a block of that size.
        for (int i = bin + 1; i < kBins && !b; ++i)
            if ((b = r->bins[i])) bin = i, total = reinterpret_cast<Block*>(b)->size;
        if (!b) return 0;
    }
    if (b) {
        r->bins[bin] = *reinterpret_cast<u64*>(b + sizeof(Block));
    } else {
        if (r->bump + total > kSessionBase + kSessionSize) return 0;
        b = r->bump;
        r->bump += total;
    }
    r->used += total;
    auto* h = reinterpret_cast<Block*>(b);
    h->magic = kBlockMagic;
    h->bin = static_cast<u32>(bin);
    h->size = total;
    std::memset(reinterpret_cast<void*>(b + sizeof(Block)), 0, size);
    return b + sizeof(Block);
}

u64 shm_alloc(u64 size) {
    const u64 p = allocate(size, 0);
    if (!p) fatal("session: out of shared memory");
    return p;
}

u64 shm_alloc_large(u64 size) { return allocate(size, 64 << 20); }

void shm_free(u64 p) {
    if (!in_session(p) || (p & 15)) return;
    HeapGuard g;
    auto* h = reinterpret_cast<Block*>(p - sizeof(Block));
    if (h->magic != kBlockMagic) return;
    h->magic = 0;
    Root* r = root();
    r->used -= h->size;
    // Large blocks give their pages back; the header page stays.
    if (h->size >= (256 << 10)) {
        u64 a = align_up(p + 8, kPage), e = align_down(p - sizeof(Block) + h->size, kPage);
        if (e > a) madvise(reinterpret_cast<void*>(a), e - a, MADV_REMOVE);
    }
    *reinterpret_cast<u64*>(p) = r->bins[h->bin];
    r->bins[h->bin] = p - sizeof(Block);
}

u64 shm_used() { return root()->used; }

u64& session_slot(int i) { return root()->slots[i]; }

bool session_has(Slot i) { return root()->slots[i] != 0; }

bool process_alive(u32 pid) {
    pid_t p = static_cast<pid_t>(pid / 8);
    if (kill(p, 0) != 0) return errno != ESRCH;
    char path[48], buf[256];
    snprintf(path, sizeof path, "/proc/%d/stat", p);
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return true;
    ssize_t n = ::read(fd, buf, sizeof buf - 1);
    ::close(fd);
    if (n <= 0) return true;
    buf[n] = 0;
    const char* e = strrchr(buf, ')');
    return !e || (e[2] != 'Z' && e[2] != 'X');  // a zombie is gone
}

u64 now_ms() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<u64>(ts.tv_sec) * 1000 + static_cast<u64>(ts.tv_nsec) / 1000000;
}

// ---- start --------------------------------------------------------------------------------

// Splits off the first program. This process only waits, so that it ends with the session: a program
// may end before others that it had started for it, and whoever started us takes our end for theirs.
static void launch(pid_t host, int liveness_write) {
    pid_t me = getpid(), program = fork();
    if (program < 0) fatal("fork: %s", strerror(errno));
    if (program == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != me) _exit(1);
        return;
    }
    ::close(liveness_write);
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    int status = 0, hosts = 0;
    while (waitpid(program, &status, 0) < 0 && errno == EINTR) {}
    while (waitpid(host, &hosts, 0) < 0 && errno == EINTR) {}
    if (hosts) logf("[session] the host has ended with the wait status %x", static_cast<u32>(hosts));
    _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
}

static void map_session() {
    void* p = mmap(reinterpret_cast<void*>(kSessionBase), kSessionSize, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_FIXED_NOREPLACE, kSessionFd, 0);
    if (p != reinterpret_cast<void*>(kSessionBase)) fatal("cannot map the session: %s", strerror(errno));
}

static void keep_as(int fd, int want) {
    if (fd == want) return;
    if (dup2(fd, want) != want) fatal("session descriptor: %s", strerror(errno));  // not close-on-exec
    ::close(fd);
}

void session_init(int w, int h, const std::string& socket, const std::vector<std::string>& kernel_args) {
    const char* joined = getenv("POCKETNT_SESSION");
    if (joined && fcntl(kSessionFd, F_GETFD) >= 0) {
        map_session();
        if (root()->magic == kMagic) return log_share(&root()->log);
        fatal("the session's memory is not ours");
    }
    int fd = static_cast<int>(syscall(SYS_memfd_create, "pocketnt-session", 0));
    if (fd < 0 || ftruncate(fd, static_cast<off_t>(kSessionSize)) != 0) fatal("memfd: %s", strerror(errno));
    keep_as(fd, kSessionFd);
    fd = static_cast<int>(syscall(SYS_memfd_create, "pocketnt-frame", 0));
    if (fd < 0 || ftruncate(fd, static_cast<off_t>(kFrameSize)) != 0) fatal("memfd: %s", strerror(errno));
    keep_as(fd, kFrameFd);
    fd = static_cast<int>(syscall(SYS_memfd_create, "pocketnt-sound", MFD_ALLOW_SEALING));
    if (fd < 0 || ftruncate(fd, static_cast<off_t>(sound::kSize)) != 0) fatal("memfd: %s", strerror(errno));
    keep_as(fd, kSoundFd);
    fd = static_cast<int>(syscall(SYS_memfd_create, "pocketnt-time", 0));
    if (fd < 0 || ftruncate(fd, kPage) != 0) fatal("memfd: %s", strerror(errno));
    keep_as(fd, kTimeFd);
    const u32 head[] = {sound::kMagic, sound::kVersion, sound::kRate, sound::kFrames};
    pwrite(kSoundFd, head, sizeof head, 0);
    fcntl(kSoundFd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);  // the app relies on its size
    fd = static_cast<int>(syscall(SYS_memfd_create, "pocketnt-camera", MFD_ALLOW_SEALING));
    if (fd < 0 || ftruncate(fd, static_cast<off_t>(camera::kSize)) != 0) fatal("memfd: %s", strerror(errno));
    keep_as(fd, kCameraFd);
    const u32 camera_head[] = {camera::kMagic, camera::kVersion, camera::kPlaces, camera::kPlace};
    pwrite(kCameraFd, camera_head, sizeof camera_head, 0);
    fcntl(kCameraFd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);  // the app relies on its size
    map_session();
    Root* r = new (root()) Root();
    r->bump = align_up(kSessionBase + sizeof(Root), kPage);
    getentropy(&r->id, sizeof r->id);
    r->magic = kMagic;
    log_share(&r->log);
    setenv("POCKETNT_SESSION", "1", 1);
    display_init(w, h);
    budget::init();
    zygote_start(!socket.empty());

    // The write end stays open in every process of the session; the host reads end of file
    // when the last is gone.
    int pfd[2];
    if (pipe(pfd) != 0) fatal("pipe: %s", strerror(errno));
    pid_t pid = -1;
    if (socket.empty()) {
        pid = fork();
        if (pid < 0) fatal("fork: %s", strerror(errno));
        if (pid > 0) {
            ::close(pfd[0]);
            launch(pid, pfd[1]);
            keep_as(pfd[1], kLivenessFd);
            return;
        }
        setsid();
        int null = ::open("/dev/null", O_RDWR);
        for (int k = 0; k < 3; ++k) dup2(null, k);
        ::close(pfd[1]);
        host_main(pfd[0], -1, w, h, "", kernel_args);
    }
    // Serving: this process is the host, and programs are started from it.
    host_main(pfd[0], pfd[1], w, h, socket, kernel_args);
}

void session_register() {
    u64 base = kSessionBase;
    log_share(nullptr);
    munmap(reinterpret_cast<void*>(kSessionBase), kSessionSize);
    NTSTATUS s = AddressSpace::get().map_view(base, kSessionSize, MEM_MAPPED, PAGE_READWRITE, kSessionFd, 0, true, nullptr);
    if (!nt_success(s)) fatal("cannot map the session into the address space (0x%x)", s);
    log_share(&root()->log);
}

}  // namespace pn::win32k
