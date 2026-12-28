// Textures that several devices of a program use, and the keyed mutexes that say whose turn it is. Qt's web pages
// are drawn by one device and shown by another, for one.
//
// Objects belong to a process: a handle another process was given opens nothing.
#include <chrono>
#include <cstring>

#include "../log.hpp"
#include "../syscall.hpp"
#include "dxgk.hpp"
#include "win32k.hpp"

namespace pn::win32k {
using namespace dxgk;

namespace {

std::shared_ptr<Object> of_type(const std::vector<std::shared_ptr<Object>>& all, Object::Type type) {
    for (auto& o : all)
        if (o->type == type) return o;
    return nullptr;
}

u32 driver_bytes(const Object& r) {
    u32 n = 0;
    for (auto& a : r.whole) n += u32(a->driver.size());
    return n;
}

// Gives as much as there is room for, and how much there is.
void give_back(const std::vector<u8>& data, u64 to, u32& size) {
    if (to && size) std::memcpy(gp<void>(to), data.data(), std::min<size_t>(size, data.size()));
    size = u32(data.size());
}

// Where the fields of the calls lie: those for handles, and the older ones for global numbers.
struct Fields { u32 count, infos, runtime, runtime_size, driver, driver_size, all, all_size, resource; };

// entry: how long one of D3DDDI_OPENALLOCATIONINFO or its successor is; both begin {hAllocation, data*@8, size@0x10}
NTSTATUS open_resource(u64 p, const std::shared_ptr<Object>& r, const Fields& f, u32 entry) {
    u32 n = u32(r->whole.size()), all = driver_bytes(*r);
    if (*gp<u32>(p + f.count) < n || *gp<u32>(p + f.all_size) < all || *gp<u32>(p + f.driver_size) < r->driver.size()) return st::BUFFER_TOO_SMALL;
    auto mine = std::make_shared<Object>();
    mine->type = Object::Resource;
    mine->whole = r->whole;
    mine->runtime = r->runtime;
    mine->driver = r->driver;
    u64 info = *gp<u64>(p + f.infos), to = *gp<u64>(p + f.all);
    for (auto& a : r->whole) {
        std::memset(gp<void>(info), 0, entry);
        mine->parts.push_back(*gp<u32>(info) = add(a));
        std::memcpy(gp<void>(to), a->driver.data(), a->driver.size());
        *gp<u64>(info + 8) = to;
        *gp<u32>(info + 0x10) = u32(a->driver.size());
        to += a->driver.size();
        info += entry;
    }
    give_back(r->runtime, *gp<u64>(p + f.runtime), *gp<u32>(p + f.runtime_size));
    give_back(r->driver, *gp<u64>(p + f.driver), *gp<u32>(p + f.driver_size));
    *gp<u32>(p + f.count) = n;
    *gp<u32>(p + f.all_size) = all;
    *gp<u32>(p + f.resource) = add(mine);
    return st::SUCCESS;
}

}  // namespace

// D3DKMT_QUERYRESOURCEINFOFROMNTHANDLE {hDevice, handle@8, runtime data*@0x10, size@0x18, the allocations' data@0x1C,
// the resource's@0x20, allocations@0x24}
NTSYS(NtGdiDdDDIQueryResourceInfoFromNtHandle) {
    u64 p = c.arg(0);
    if (!p) return st::INVALID_PARAMETER;
    NTSTATUS s = st::INVALID_HANDLE;
    auto r = of_type(shared_objects(*gp<u64>(p + 8), s), Object::Resource);
    if (!r) return nt_success(s) ? st::INVALID_PARAMETER : s;
    give_back(r->runtime, *gp<u64>(p + 0x10), *gp<u32>(p + 0x18));
    *gp<u32>(p + 0x1C) = driver_bytes(*r);
    *gp<u32>(p + 0x20) = u32(r->driver.size());
    *gp<u32>(p + 0x24) = u32(r->whole.size());
    return st::SUCCESS;
}
// D3DKMT_QUERYRESOURCEINFO {hDevice, hGlobalShare, runtime data*@8, size@0x10, the allocations' data@0x14, the resource's@0x18,
// allocations@0x1C}
NTSYS(NtGdiDdDDIQueryResourceInfo) {
    u64 p = c.arg(0);
    auto r = p ? find_global(gp<u32>(p)[1], Object::Resource) : nullptr;
    if (!r) return st::INVALID_PARAMETER;
    give_back(r->runtime, *gp<u64>(p + 8), *gp<u32>(p + 0x10));
    *gp<u32>(p + 0x14) = driver_bytes(*r);
    *gp<u32>(p + 0x18) = u32(r->driver.size());
    *gp<u32>(p + 0x1C) = u32(r->whole.size());
    return st::SUCCESS;
}

// D3DKMT_OPENRESOURCEFROMNTHANDLE: the fields below, then hKeyedMutex@0x54, its runtime data*@0x58, size@0x60, hSyncObject@0x64
NTSYS(NtGdiDdDDIOpenResourceFromNtHandle) {
    u64 p = c.arg(0);
    if (!p) return st::INVALID_PARAMETER;
    NTSTATUS s = st::INVALID_HANDLE;
    auto all = shared_objects(*gp<u64>(p + 8), s);
    auto r = of_type(all, Object::Resource), mutex = of_type(all, Object::KeyedMutex), fence = of_type(all, Object::Fence);
    if (!r) return nt_success(s) ? st::INVALID_PARAMETER : s;
    s = open_resource(p, r, {0x10, 0x18, 0x28, 0x20, 0x38, 0x30, 0x48, 0x40, 0x50}, 0x50);
    if (!nt_success(s)) return s;
    *gp<u32>(p + 0x54) = mutex ? add(mutex) : 0;
    if (mutex) {
        std::lock_guard lk(g_mu);
        give_back(mutex->runtime, *gp<u64>(p + 0x58), *gp<u32>(p + 0x60));
    }
    *gp<u32>(p + 0x64) = fence ? add(fence) : 0;
    return st::SUCCESS;
}
// D3DKMT_OPENRESOURCE {hDevice, hGlobalShare, ...}
static NTSTATUS open_global(u64 p, u32 entry) {
    auto r = p ? find_global(gp<u32>(p)[1], Object::Resource) : nullptr;
    return r ? open_resource(p, r, {8, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x44}, entry) : st::INVALID_PARAMETER;
}
NTSYS(NtGdiDdDDIOpenResource) { return open_global(c.arg(0), 0x18); }
NTSYS(NtGdiDdDDIOpenResource2) { return open_global(c.arg(0), 0x50); }

// ---- keyed mutexes ------------------------------------------------------------------------

namespace {

NTSTATUS create_mutex(u64 p, bool later) {
    if (!p) return st::INVALID_PARAMETER;
    auto o = std::make_shared<Object>();
    o->type = Object::KeyedMutex;
    o->key = *gp<u64>(p);
    bool by_handle = false;
    if (later) {
        if (u64 data = *gp<u64>(p + 0x10)) o->runtime.assign(gp<u8>(data), gp<u8>(data) + *gp<u32>(p + 0x18));
        by_handle = *gp<u32>(p + 0x1C) & 1;  // NtSecuritySharing
    }
    *gp<u32>(p + 8) = by_handle ? 0 : add_global(o);
    *gp<u32>(p + 0xC) = add(o);
    return st::SUCCESS;
}

NTSTATUS open_mutex(const std::shared_ptr<Object>& o, u64 to, u64 data, u32 size) {
    if (!o) return st::INVALID_PARAMETER;
    *gp<u32>(to) = add(o);
    std::lock_guard lk(g_mu);
    if (data) give_back(o->runtime, data, size);
    return st::SUCCESS;
}

// {hKeyedMutex, key@8, timeout*@0x10, fence value@0x18 out, runtime data*@0x20, size@0x28}
NTSTATUS acquire(u64 p, bool later) {
    auto o = p ? find(*gp<u32>(p), Object::KeyedMutex) : nullptr;
    if (!o) return st::INVALID_PARAMETER;
    u64 key = *gp<u64>(p + 8);
    std::unique_lock lk(g_mu);
    auto free = [&] { return !o->held && o->key == key; };
    if (u64 t = *gp<u64>(p + 0x10)) {
        i64 at = *gp<i64>(t);  // in 100 ns, negative from now on
        timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        i64 left = at <= 0 ? -at : at - (i64(now.tv_sec) * 10'000'000 + now.tv_nsec / 100 + 116444736000000000);
        if (!g_work_done.wait_for(lk, std::chrono::microseconds(std::max<i64>(left, 0) / 10), free)) return st::TIMEOUT;
    } else {
        g_work_done.wait(lk, free);
    }
    o->held = true;
    *gp<u64>(p + 0x18) = o->fence;
    if (later && *gp<u64>(p + 0x20)) {
        u32 size = *gp<u32>(p + 0x28);
        give_back(o->runtime, *gp<u64>(p + 0x20), size);
    }
    return st::SUCCESS;
}

// {hKeyedMutex, key@8, fence value@0x10, runtime data*@0x18, size@0x20}
NTSTATUS release(u64 p, bool later) {
    auto o = p ? find(*gp<u32>(p), Object::KeyedMutex) : nullptr;
    if (!o) return st::INVALID_PARAMETER;
    {
        std::lock_guard lk(g_mu);
        if (!o->held) return st::INVALID_PARAMETER;
        o->held = false;
        o->key = *gp<u64>(p + 8);
        o->fence = *gp<u64>(p + 0x10);
        if (u64 data = later ? *gp<u64>(p + 0x18) : 0) o->runtime.assign(gp<u8>(data), gp<u8>(data) + *gp<u32>(p + 0x20));
    }
    g_work_done.notify_all();
    return st::SUCCESS;
}

}  // namespace

// D3DKMT_CREATEKEYEDMUTEX2 {first key, hSharedHandle@8 out, hKeyedMutex@0xC out, runtime data*@0x10, size@0x18, flags@0x1C}
NTSYS(NtGdiDdDDICreateKeyedMutex) { return create_mutex(c.arg(0), false); }
NTSYS(NtGdiDdDDICreateKeyedMutex2) { return create_mutex(c.arg(0), true); }
// {hSharedHandle, hKeyedMutex@4 out, runtime data*@8, size@0x10}
NTSYS(NtGdiDdDDIOpenKeyedMutex) {
    u64 p = c.arg(0);
    return p ? open_mutex(find_global(*gp<u32>(p), Object::KeyedMutex), p + 4, 0, 0) : st::INVALID_PARAMETER;
}
NTSYS(NtGdiDdDDIOpenKeyedMutex2) {
    u64 p = c.arg(0);
    return p ? open_mutex(find_global(*gp<u32>(p), Object::KeyedMutex), p + 4, *gp<u64>(p + 8), *gp<u32>(p + 0x10)) : st::INVALID_PARAMETER;
}
// {handle, hKeyedMutex@8 out, runtime data*@0x10, size@0x18}
NTSYS(NtGdiDdDDIOpenKeyedMutexFromNtHandle) {
    u64 p = c.arg(0);
    if (!p) return st::INVALID_PARAMETER;
    NTSTATUS s = st::INVALID_HANDLE;
    return open_mutex(of_type(shared_objects(*gp<u64>(p), s), Object::KeyedMutex), p + 8, *gp<u64>(p + 0x10), *gp<u32>(p + 0x18));
}
NTSYS(NtGdiDdDDIDestroyKeyedMutex) { return c.arg(0) && drop(*gp<u32>(c.arg(0))) ? st::SUCCESS : st::INVALID_PARAMETER; }
NTSYS(NtGdiDdDDIAcquireKeyedMutex) { return acquire(c.arg(0), false); }
NTSYS(NtGdiDdDDIAcquireKeyedMutex2) { return acquire(c.arg(0), true); }
NTSYS(NtGdiDdDDIReleaseKeyedMutex) { return release(c.arg(0), false); }
NTSYS(NtGdiDdDDIReleaseKeyedMutex2) { return release(c.arg(0), true); }

}  // namespace pn::win32k
