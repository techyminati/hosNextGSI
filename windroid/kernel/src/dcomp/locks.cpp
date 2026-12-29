// The driver's locks. They work between processes, and each thread's record says which it holds, so that they
// can be taken from a thread that is gone: what a lock says is then counted again from the records.
//
// State changes only under Guard, together with the record. Threads wait on a counter in the lock.
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "../log.hpp"
#include "state.hpp"

namespace pn::dcomp {

namespace {

constexpr u32 kResourceMagic = 0x65726573;
constexpr u64 kExclusive = 1, kPush = 2, kFast = 4, kFlags = 7;

// An ERESOURCE: 0x68 bytes that the driver never looks into.
struct Resource {
    u32 magic, shared, depth, owner;
    std::atomic<u32> turns;
    u32 waiting;
};

// An EX_PUSH_LOCK, 8 bytes, 0 when free.
struct PushLock {
    std::atomic<u32> state;  // readers, and kWaited
    u32 owner;
    static constexpr u32 kWaited = 0x80000000;
    u32 readers() const { return state.load() & ~kWaited; }
};

// A FAST_MUTEX. The driver sets it up itself: {Count = 1, Owner, Contention, an event, ..}.
struct FastMutex {
    i32 count;
    u32 pad;
    u64 owner;
    std::atomic<u32> turns;
};

void futex_wait(std::atomic<u32>* w, u32 seen, const void* what) {
    timespec two{2, 0};
    if (syscall(SYS_futex, reinterpret_cast<u32*>(w), FUTEX_WAIT, seen, &two, nullptr, 0) == 0 || errno != ETIMEDOUT) return;
    const u64 at = reinterpret_cast<u64>(what) & ~kFlags;
    logf("[dcomp] thread %d has waited 2 s for the driver's lock at %llx", gettid(), (unsigned long long)at);
    for (const DriverThread& t : state().threads)  // without the lock: only to look at
        for (u64 h : t.held)
            if (h && (h & ~kFlags) == at)
                logf("[dcomp]   thread %u of process %u holds it for %s", t.tid.load(), t.pid, h & kExclusive ? "writing" : "reading");
    log_stack(reinterpret_cast<u64>(__builtin_frame_address(0)), 0);
}
void futex_wake(std::atomic<u32>* w) { syscall(SYS_futex, reinterpret_cast<u32*>(w), FUTEX_WAKE, 0x7FFFFFFF, nullptr, nullptr, 0); }

void note(DriverThread& t, u64 key) {
    for (u64& h : t.held)
        if (!h) {
            h = key;
            return;
        }
    stop("a thread holds more than %d locks", kHeld);
}
void forget(DriverThread& t, u64 key) {
    for (int i = kHeld; i--;)
        if (t.held[i] == key) {
            t.held[i] = 0;
            return;
        }
    stop("the lock %llx is released by a thread that does not hold it", (unsigned long long)key);
}
bool holds(const DriverThread& t, u64 key) {
    for (u64 h : t.held)
        if (h == key) return true;
    return false;
}

bool acquire(Resource* r, bool exclusive, bool wait) {
    DriverThread& me = self();
    const u32 tid = me.tid.load();
    const u64 at = reinterpret_cast<u64>(r);
    for (;;) {
        u32 seen;
        {
            Guard g;
            if (r->magic != kResourceMagic) stop("the resource %llx is not initialised", (unsigned long long)at);
            if (r->depth && r->owner == tid) {
                note(me, at | kExclusive);
                ++r->depth;
                return true;
            }
            if (!r->depth && !(exclusive && r->shared)) {
                note(me, exclusive ? at | kExclusive : at);
                if (exclusive) r->owner = tid, r->depth = 1;
                else ++r->shared;
                return true;
            }
            if (!wait) return false;
            if (exclusive && holds(me, at)) stop("the resource %llx is wanted for writing by a thread that reads", (unsigned long long)at);
            seen = r->turns.load();
            ++r->waiting;
        }
        futex_wait(&r->turns, seen, r);
        Guard g;
        --r->waiting;
    }
}

void release(Resource* r) {
    DriverThread& me = self();
    bool wake;
    {
        Guard g;
        if (r->depth) {
            forget(me, reinterpret_cast<u64>(r) | kExclusive);
            if (!--r->depth) r->owner = 0;
        } else {
            forget(me, reinterpret_cast<u64>(r));
            --r->shared;
        }
        wake = r->waiting && !r->depth;
        if (wake) r->turns.fetch_add(1);
    }
    if (wake) futex_wake(&r->turns);
}

void acquire(PushLock* p, bool exclusive) {
    DriverThread& me = self();
    const u64 key = reinterpret_cast<u64>(p) | kPush | (exclusive ? kExclusive : 0);
    for (;;) {
        u32 seen;
        {
            Guard g;
            if (!p->owner && !(exclusive && p->readers())) {
                note(me, key);
                if (exclusive) p->owner = me.tid.load();
                else p->state.fetch_add(1);
                return;
            }
            if (p->owner == me.tid.load()) stop("the push lock %llx is taken twice by a thread", (unsigned long long)reinterpret_cast<u64>(p));
            seen = p->state.fetch_or(PushLock::kWaited) | PushLock::kWaited;
        }
        futex_wait(&p->state, seen, p);
    }
}

void release(PushLock* p, bool exclusive) {
    DriverThread& me = self();
    bool wake;
    {
        Guard g;
        forget(me, reinterpret_cast<u64>(p) | kPush | (exclusive ? kExclusive : 0));
        u32 s = p->state.load();
        wake = s & PushLock::kWaited;
        if (exclusive) p->owner = 0;
        else --s;
        p->state.store(s & ~PushLock::kWaited);
    }
    if (wake) futex_wake(&p->state);
}

void acquire(FastMutex* m) {
    DriverThread& me = self();
    for (;;) {
        u32 seen;
        {
            Guard g;
            if (!m->owner) {
                note(me, reinterpret_cast<u64>(m) | kFast | kExclusive);
                m->owner = me.tid.load();
                m->count = 0;
                return;
            }
            if (m->owner == me.tid.load()) stop("a fast mutex is taken twice by a thread");
            seen = m->turns.load();
        }
        futex_wait(&m->turns, seen, m);
    }
}

void release(FastMutex* m) {
    DriverThread& me = self();
    {
        Guard g;
        forget(me, reinterpret_cast<u64>(m) | kFast | kExclusive);
        m->owner = 0;
        m->count = 1;
        m->turns.fetch_add(1);
    }
    futex_wake(&m->turns);
}

}  // namespace

bool holds_locks(const DriverThread& t) {
    for (u64 h : t.held)
        if (h) return true;
    return false;
}

void release_locks(DriverThread& t) {
    for (u64& h : t.held) {
        if (!h) continue;
        const u64 at = h & ~kFlags, kind = h & (kPush | kFast);
        std::atomic<u32>* turns;
        {
            Guard g;
            h = 0;
            u32 readers = 0, depth = 0, owner = 0;
            for (DriverThread& o : state().threads) {
                if (&o == &t || !o.tid.load()) continue;
                for (u64 k : o.held) {
                    if ((k & ~kFlags) != at) continue;
                    if (k & kExclusive) owner = o.tid.load(), ++depth;
                    else ++readers;
                }
            }
            if (kind == kPush) {
                auto* p = gp<PushLock>(at);
                p->owner = owner;
                p->state.store(readers);
                turns = &p->state;
            } else if (kind == kFast) {
                auto* m = gp<FastMutex>(at);
                m->owner = owner;
                m->count = owner ? 0 : 1;
                m->turns.fetch_add(1);
                turns = &m->turns;
            } else {
                auto* r = gp<Resource>(at);
                r->shared = readers;
                r->depth = depth;
                r->owner = owner;
                r->turns.fetch_add(1);
                turns = &r->turns;
            }
        }
        futex_wake(turns);
    }
}

// ---- what the driver calls ----------------------------------------------------------------

NTOS(ExInitializeResourceLite, NTSTATUS, (u64 r)) {
    std::memset(gp<void>(r), 0, 0x68);
    gp<Resource>(r)->magic = kResourceMagic;
    return st::SUCCESS;
}
u64 new_resource() {
    const u64 at = reinterpret_cast<u64>(pool_alloc(0x68, 0x73724B50));
    ExInitializeResourceLite(at);
    return at;
}
NTOS(ExDeleteResourceLite, NTSTATUS, (u64 at)) {
    auto* r = gp<Resource>(at);
    if (r->magic != kResourceMagic || r->depth || r->shared) stop("a resource is deleted that is in use, or is none");
    r->magic = 0;
    return st::SUCCESS;
}
NTOS(ExAcquireResourceSharedLite, u8, (u64 r, u8 wait)) { return acquire(gp<Resource>(r), false, wait); }
NTOS(ExAcquireResourceExclusiveLite, u8, (u64 r, u8 wait)) { return acquire(gp<Resource>(r), true, wait); }
NTOS(ExReleaseResourceLite, void, (u64 r)) { release(gp<Resource>(r)); }
NTOS(ExIsResourceAcquiredExclusiveLite, u8, (u64 r)) { return gp<Resource>(r)->depth && gp<Resource>(r)->owner == self().tid.load(); }
NTOS(ExIsResourceAcquiredSharedLite, u32, (u64 r)) {
    u32 n = 0;
    for (u64 h : self().held) n += (h & ~kFlags) == r && !(h & (kPush | kFast));
    return n;
}
// Critical regions keep APCs away, and none is ever delivered to the kernel here.
NTOS(KeEnterCriticalRegion, void, ()) {}
NTOS(KeLeaveCriticalRegion, void, ()) {}
static const Import priority[] = {{"PsEnterPriorityRegion", reinterpret_cast<const void*>(KeEnterCriticalRegion)},
                                  {"PsLeavePriorityRegion", reinterpret_cast<const void*>(KeLeaveCriticalRegion)}};
NTOS(ExEnterCriticalRegionAndAcquireResourceExclusive, u64, (u64 r)) {
    acquire(gp<Resource>(r), true, true);
    return 0;  // the thread's W32THREAD
}
NTOS(ExEnterCriticalRegionAndAcquireResourceShared, u64, (u64 r)) {
    acquire(gp<Resource>(r), false, true);
    return 0;
}
static const Import shared("ExEnterPriorityRegionAndAcquireResourceShared", reinterpret_cast<const void*>(ExEnterCriticalRegionAndAcquireResourceShared));
static const Import exclusive("ExEnterPriorityRegionAndAcquireResourceExclusive", reinterpret_cast<const void*>(ExEnterCriticalRegionAndAcquireResourceExclusive));
NTOS(ExReleaseResourceAndLeaveCriticalRegion, void, (u64 r)) { release(gp<Resource>(r)); }
static const Import leave("ExReleaseResourceAndLeavePriorityRegion", reinterpret_cast<const void*>(ExReleaseResourceAndLeaveCriticalRegion));
NTOS(ExAcquirePushLockSharedEx, void, (u64 p, u32)) { acquire(gp<PushLock>(p), false); }
NTOS(ExAcquirePushLockExclusiveEx, void, (u64 p, u32)) { acquire(gp<PushLock>(p), true); }
NTOS(ExReleasePushLockSharedEx, void, (u64 p, u32)) { release(gp<PushLock>(p), false); }
NTOS(ExReleasePushLockExclusiveEx, void, (u64 p, u32)) { release(gp<PushLock>(p), true); }
NTOS(ExEnterCriticalRegionAndAcquireFastMutexUnsafe, void, (u64 m)) { acquire(gp<FastMutex>(m)); }
NTOS(ExReleaseFastMutexUnsafeAndLeaveCriticalRegion, void, (u64 m)) { release(gp<FastMutex>(m)); }

}  // namespace pn::dcomp
