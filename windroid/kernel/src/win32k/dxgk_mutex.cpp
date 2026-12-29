// Keyed mutexes: whose turn it is with a texture that several devices share (D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX,
// IDXGIKeyedMutex). It is taken with a key and given back with the key for the next one.
//
// d3d11.dll makes one along with the texture and keeps its global handle in the texture's data, so whoever opens the
// texture opens the mutex as well. Its four bytes of data go with the mutex from one holder to the next. The structures are
// those of d3dkmthk.h; the one of CreateKeyedMutex2 has been checked against d3d11.dll of 15254 (0xEFB88).
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <vector>

#include "../calls.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../thread.hpp"
#include "dxgk.hpp"
#include "win32k.hpp"

namespace pn::win32k {
using namespace dxgk;

namespace {

long futex(std::atomic<u32>* w, int op, u32 v, const timespec* t = nullptr) {
    return syscall(SYS_futex, reinterpret_cast<u32*>(w), op, v, t, nullptr, 0);
}

void changed(SharedThing& t) {
    t.turn.changes.fetch_add(1);
    futex(&t.turn.changes, FUTEX_WAKE, 0x7FFFFFFF);
}

// The program's memory is only touched outside the session's lock: a wrong address must end that program and no other.
constexpr u32 kMostData = 4096;  // Direct3D's has four bytes
std::vector<u8> data_of(u64 data, u32 size) {
    if (!data || size > kMostData) return {};
    return std::vector<u8>(gp<u8>(data), gp<u8>(data) + size);
}
void put_data(SharedThing& t, const std::vector<u8>& data) {
    if (!data.empty()) t.runtime.assign(data.begin(), data.end());
}

// The process that has it may have been killed: then nobody gives it back.
bool lost(const SharedThing& t) { return t.turn.lost || (t.turn.holder && !ke::present(t.turn.holder)); }

NTSTATUS create(u64 value, u64 data, u32 size, u32 flags, u32* global, u32* handle) {
    auto* t = shm_new<SharedThing>();
    t->kind = SharedThing::Mutex;
    t->turn.key = value;
    auto s = share(t);
    *global = flags & 1 ? 0 : name_globally(*s);  // 1: it goes behind its texture's NT handle (ShareObjects)
    *handle = open_mutex(s, data, size);
    return st::SUCCESS;
}

NTSTATUS open_global(u32 global, u64 data, u32 size, u32* handle) {
    auto s = by_global(global, SharedThing::Mutex);
    if (!s) return st::INVALID_PARAMETER;
    *handle = open_mutex(s, data, size);
    return st::SUCCESS;
}

NTSTATUS acquire(u32 h, u64 key, u64 timeout, u64* fence, u64 data, u32 size) {
    auto o = find(h, Object::Mutex);
    if (!o) return st::INVALID_PARAMETER;
    SharedThing& t = o->shared->thing();
    std::chrono::steady_clock::time_point end;
    const bool ends = timeout && deadline_of(timeout, end);
    *fence = 0;
    for (;;) {
        const u32 seen = t.turn.changes.load();
        bool mine = false;
        u64 value = 0;
        std::vector<u8> has;
        {
            ke::Guard lk;
            if (lost(t)) return st::ABANDONED;
            if (t.turn.holder == getpid() && t.turn.by == h) return st::INVALID_PARAMETER;  // it has it already
            if (!t.turn.holder && t.turn.key == key) {
                t.turn.holder = getpid(), t.turn.by = h;
                value = t.turn.fence;
                has.assign(t.runtime.begin(), t.runtime.end());
                mine = true;
            }
        }
        if (mine) {
            *fence = value;
            if (data && !has.empty()) std::memcpy(gp<void>(data), has.data(), std::min<size_t>(size, has.size()));
            return st::SUCCESS;
        }
        // In slices, because the end of the holder's process wakes nobody.
        std::chrono::nanoseconds left = std::chrono::milliseconds(100);
        if (ends) left = std::min<std::chrono::nanoseconds>(left, end - std::chrono::steady_clock::now());
        if (left.count() <= 0) return st::TIMEOUT;
        const timespec ts{0, static_cast<long>(left.count())};
        Waiting w;
        futex(&t.turn.changes, FUTEX_WAIT, seen, &ts);
    }
}

NTSTATUS release(u32 h, u64 key, u64 fence, u64 data, u32 size) {
    auto o = find(h, Object::Mutex);
    if (!o) return st::INVALID_PARAMETER;
    SharedThing& t = o->shared->thing();
    const std::vector<u8> gives = data_of(data, size);
    {
        ke::Guard lk;
        if (t.turn.holder != getpid() || t.turn.by != h) return st::INVALID_PARAMETER;
        t.turn.holder = 0, t.turn.by = 0;
        t.turn.key = key, t.turn.fence = fence;
        put_data(t, gives);
    }
    changed(t);
    return st::SUCCESS;
}

}  // namespace

u32 dxgk::open_mutex(const std::shared_ptr<Shared>& of, u64 data, u32 size) {
    const std::vector<u8> first = data_of(data, size);
    {
        ke::Guard lk;
        if (of->thing().runtime.empty()) put_data(of->thing(), first);
    }
    auto o = std::make_shared<Object>();
    o->type = Object::Mutex;
    o->shared = of;
    return add(o);
}

// D3DKMT_CREATEKEYEDMUTEX {value, global handle@8 out, hKeyedMutex@0xC out}, and for 2: {..., data*@0x10, size@0x18, flags@0x1C}
NTSYS(NtGdiDdDDICreateKeyedMutex) {
    const u64 p = c.arg(0);
    return p ? create(*gp<u64>(p), 0, 0, 0, gp<u32>(p + 8), gp<u32>(p + 0xC)) : st::INVALID_PARAMETER;
}
NTSYS(NtGdiDdDDICreateKeyedMutex2) {
    const u64 p = c.arg(0);
    return p ? create(*gp<u64>(p), *gp<u64>(p + 0x10), *gp<u32>(p + 0x18), *gp<u32>(p + 0x1C), gp<u32>(p + 8), gp<u32>(p + 0xC)) : st::INVALID_PARAMETER;
}
// D3DKMT_OPENKEYEDMUTEX {global handle, hKeyedMutex@4 out}, and for 2: {..., data*@8, size@0x10}
NTSYS(NtGdiDdDDIOpenKeyedMutex) {
    const u64 p = c.arg(0);
    return p ? open_global(*gp<u32>(p), 0, 0, gp<u32>(p + 4)) : st::INVALID_PARAMETER;
}
NTSYS(NtGdiDdDDIOpenKeyedMutex2) {
    const u64 p = c.arg(0);
    return p ? open_global(*gp<u32>(p), *gp<u64>(p + 8), *gp<u32>(p + 0x10), gp<u32>(p + 4)) : st::INVALID_PARAMETER;
}
// D3DKMT_ACQUIREKEYEDMUTEX {hKeyedMutex, key@8, timeout*@0x10, fence value@0x18 out}, and for 2: {..., data*@0x20, size@0x28}
NTSYS(NtGdiDdDDIAcquireKeyedMutex) {
    const u64 p = c.arg(0);
    return p ? acquire(*gp<u32>(p), *gp<u64>(p + 8), *gp<u64>(p + 0x10), gp<u64>(p + 0x18), 0, 0) : st::INVALID_PARAMETER;
}
NTSYS(NtGdiDdDDIAcquireKeyedMutex2) {
    const u64 p = c.arg(0);
    return p ? acquire(*gp<u32>(p), *gp<u64>(p + 8), *gp<u64>(p + 0x10), gp<u64>(p + 0x18), *gp<u64>(p + 0x20), *gp<u32>(p + 0x28)) : st::INVALID_PARAMETER;
}
// D3DKMT_RELEASEKEYEDMUTEX {hKeyedMutex, key@8, fence value@0x10}, and for 2: {..., data*@0x18, size@0x20}
NTSYS(NtGdiDdDDIReleaseKeyedMutex) {
    const u64 p = c.arg(0);
    return p ? release(*gp<u32>(p), *gp<u64>(p + 8), *gp<u64>(p + 0x10), 0, 0) : st::INVALID_PARAMETER;
}
NTSYS(NtGdiDdDDIReleaseKeyedMutex2) {
    const u64 p = c.arg(0);
    return p ? release(*gp<u32>(p), *gp<u64>(p + 8), *gp<u64>(p + 0x10), *gp<u64>(p + 0x18), *gp<u32>(p + 0x20)) : st::INVALID_PARAMETER;
}
// D3DKMT_DESTROYKEYEDMUTEX {hKeyedMutex}. Who destroys it while it has it leaves the others with a texture in between.
NTSYS(NtGdiDdDDIDestroyKeyedMutex) {
    const u64 p = c.arg(0);
    auto o = p ? find(*gp<u32>(p), Object::Mutex) : nullptr;
    if (!o) return st::INVALID_PARAMETER;
    SharedThing& t = o->shared->thing();
    bool held;
    {
        ke::Guard lk;
        held = t.turn.holder == getpid() && t.turn.by == *gp<u32>(p);
        if (held) t.turn.lost = true;
    }
    if (held) changed(t);
    drop(*gp<u32>(p));
    return st::SUCCESS;
}

}  // namespace pn::win32k
