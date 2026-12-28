// The graphics kernel's half of what Direct3D 12 needs (WDDM 2): contexts that do commands, signals and
// waits in order, fences whose value the program reads from memory, and addresses for the GPU.
//
// The commands that d3d10warp.dll submits are a request to be told when it is their turn: its own threads do the
// work and say when it is done. For the "GPU" an address is the program's own. The driver of the phone's GPU has
// contexts of the older model, and the program that has Vulkan does all of its work in the order it came.
#include <chrono>
#include <cstring>
#include <deque>
#include <thread>

#include "../log.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "dxgk.hpp"
#include "gpu.hpp"
#include "win32k.hpp"

namespace pn::win32k {

namespace dxgk {

namespace {

std::vector<std::weak_ptr<Object>> g_contexts;
struct CpuWait {
    std::vector<std::shared_ptr<Object>> fences;
    std::vector<u64> values;
    bool any;
    std::shared_ptr<pn::Event> event;
};
std::vector<CpuWait> g_cpu_waits;

// A fence's value is eight bytes of a page the program can read.
u64 new_value(u64 first) {
    static u64 page = 0, used = 0x10000;
    std::lock_guard lk(g_mu);
    if (used == 0x10000) {
        u64 size = 0x10000;
        page = 0;
        if (!nt_success(AddressSpace::get().allocate(page, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) return 0;
        used = 0;
    }
    u64 at = page + used;
    used += 8;
    *gp<u64>(at) = first;
    return at;
}

u64 value(const Object& f) { return __atomic_load_n(gp<u64>(f.memory), __ATOMIC_ACQUIRE); }
void raise(const Object& f, u64 v) { __atomic_store_n(gp<u64>(f.memory), v, __ATOMIC_RELEASE); }

bool reached(const std::vector<std::shared_ptr<Object>>& fences, const std::vector<u64>& values, bool any) {
    for (size_t i = 0; i < fences.size(); ++i) {
        bool yes = value(*fences[i]) >= values[i];
        if (yes == any) return any;
    }
    return !any;
}

// Goes on with every context as far as it can. Returns the events to set once g_mu is free.
std::vector<std::shared_ptr<pn::Event>> go_on() {
    std::vector<std::shared_ptr<pn::Event>> set;
    std::erase_if(g_contexts, [](auto& w) { return w.expired(); });
    for (bool more = true; more;) {
        more = false;
        for (auto& weak : g_contexts) {
            auto ctx = weak.lock();
            while (ctx && !ctx->work.empty()) {
                Work& w = ctx->work.front();
                if (w.kind == Work::Commands) {
                    if (!w.started && w.start) {
                        __atomic_store_n(gp<u64>(w.start), w.values[0], __ATOMIC_RELEASE);
                        more = true;
                    }
                    w.started = true;
                    break;
                }
                if (w.kind == Work::Wait && !reached(w.fences, w.values, false)) break;
                if (w.kind == Work::Signal)
                    for (size_t i = 0; i < w.fences.size(); ++i) raise(*w.fences[i], w.values[i]);
                if (w.kind == Work::Tell && w.event) set.push_back(w.event);
                more |= w.kind == Work::Signal;
                ctx->work.pop_front();
            }
        }
    }
    std::erase_if(g_cpu_waits, [&](CpuWait& w) {
        if (!reached(w.fences, w.values, w.any)) return false;
        set.push_back(w.event);
        return true;
    });
    g_work_done.notify_all();
    return set;
}

void set_all(const std::vector<std::shared_ptr<pn::Event>>& events) {
    if (events.empty()) return;
    std::lock_guard lk(wait_mutex());
    for (auto& e : events) e->set(true);
}

void change(auto&& f) {
    std::vector<std::shared_ptr<pn::Event>> set;
    {
        std::lock_guard lk(g_mu);
        f();
        set = go_on();
    }
    set_all(set);
}

// Fences and the values that go with them, from two arrays.
// A monitored fence's value is in an array; the older kind's stands in the call itself.
bool read_fences(u32 n, u64 handles, u64 values, Work& w) {
    for (u32 i = 0; i < n; ++i) {
        auto f = find(gp<u32>(handles)[i], Object::Fence);
        if (!f) return false;
        w.fences.push_back(f);
        w.values.push_back(!f->monitored ? values : values ? gp<u64>(values)[i] : 0);
    }
    return true;
}

// What a program tells the phone's GPU to signal, until the GPU has done what was submitted before.
struct Later {
    u32 serial;
    Work work;
};
std::deque<Later> g_later;
std::condition_variable g_more_later;

// With g_mu held.
void do_now(const Work& w, std::vector<std::shared_ptr<pn::Event>>& set) {
    if (w.kind == Work::Signal)
        for (size_t i = 0; i < w.fences.size(); ++i) raise(*w.fences[i], w.values[i]);
    if (w.kind == Work::Tell && w.event) set.push_back(w.event);
}
void do_later() {
    std::unique_lock lk(g_mu);
    for (;;) {
        g_more_later.wait(lk, [] { return !g_later.empty(); });
        const u32 serial = g_later.front().serial;
        lk.unlock();
        gpu_wait(serial);
        lk.lock();
        std::vector<std::shared_ptr<pn::Event>> set;
        do_now(g_later.front().work, set);
        g_later.pop_front();
        auto more = go_on();
        set.insert(set.end(), more.begin(), more.end());
        lk.unlock();
        set_all(set);
        lk.lock();
    }
}

// A context of the older model has no queue. What it was given has to be done first.
void give(const std::shared_ptr<Object>& ctx, Work w) {
    PN_TRACE("    context %p: work of kind %d (value %llu) behind %zu", static_cast<void*>(ctx.get()), w.kind,
             w.values.empty() ? 0ull : static_cast<unsigned long long>(w.values[0]), ctx->work.size());
    if (!ctx->queued) {
        std::unique_lock lk(g_mu);
        g_work_done.wait_for(lk, std::chrono::milliseconds(500), [&] { return ctx->pending == 0; });
    }
    std::vector<std::shared_ptr<pn::Event>> set;
    {
        std::lock_guard lk(g_mu);
        if (ctx->queued) {
            ctx->work.push_back(std::move(w));
        } else {
            const u32 serial = gpu_submitted();
            if (!g_later.empty() || !gpu_done(serial)) {
                static std::once_flag once;
                std::call_once(once, [] { std::thread(do_later).detach(); });
                g_later.push_back({serial, std::move(w)});
                g_more_later.notify_one();
                return;
            }
            do_now(w, set);
        }
        auto more = go_on();
        set.insert(set.end(), more.begin(), more.end());
    }
    set_all(set);
}

}  // namespace

void commands_done(const std::shared_ptr<Object>& ctx) {
    PN_TRACE("    context %p: commands done, %zu waiting", static_cast<void*>(ctx.get()), ctx->work.size());
    if (!ctx->queued) return;
    change([&] {
        if (!ctx->work.empty() && ctx->work.front().kind == Work::Commands) ctx->work.pop_front();
    });
}

void signal(const std::shared_ptr<Object>& fence, u64 v) {
    change([&] { raise(*fence, v); });
}

}  // namespace dxgk
using namespace dxgk;

// D3DKMT_CREATECONTEXTVIRTUAL {hDevice, node, engine, flags, data*@0x10, size, hint, hContext@0x20 out}
NTSYS(NtGdiDdDDICreateContextVirtual) {
    u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p), Object::Device)) return st::INVALID_PARAMETER;
    auto o = std::make_shared<Object>();
    o->type = Object::Context;
    o->queued = true;
    *gp<u32>(p + 0x20) = add(o);
    std::lock_guard lk(g_mu);
    g_contexts.push_back(o);
    return st::SUCCESS;
}

// D3DKMT_CREATEPAGINGQUEUE {hDevice, priority, hPagingQueue@8 out, hSyncObject@0xC out, fence value*@0x10 out, adapter}
NTSYS(NtGdiDdDDICreatePagingQueue) {
    u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p), Object::Device)) return st::INVALID_PARAMETER;
    auto q = std::make_shared<Object>(), f = std::make_shared<Object>();
    q->type = Object::PagingQueue;
    f->type = Object::Fence; f->monitored = true;
    f->memory = new_value(0);  // nothing is ever paged, so nobody waits for it
    if (!f->memory) return st::NO_MEMORY;
    *gp<u32>(p + 0xC) = add(f);
    q->parts.push_back(*gp<u32>(p + 0xC));
    *gp<u32>(p + 8) = add(q);
    *gp<u64>(p + 0x10) = f->memory;
    return st::SUCCESS;
}
// D3DDDI_DESTROYPAGINGQUEUE {hPagingQueue}
NTSYS(NtGdiDdDDIDestroyPagingQueue) {
    auto q = c.arg(0) ? find(*gp<u32>(c.arg(0)), Object::PagingQueue) : nullptr;
    if (!q) return st::INVALID_PARAMETER;
    for (u32 h : q->parts) drop(h);
    drop(*gp<u32>(c.arg(0)));
    return st::SUCCESS;
}
NTSYS(NtGdiDdDDISetQueuedLimit) { return st::SUCCESS; }

// D3DKMT_SUBMITCOMMAND {commands, length@8, flags@0xC, present token@0x10, context count@0x18, contexts@0x1C,
// data*@0x120, size@0x128, ...}
NTSYS(NtGdiDdDDISubmitCommand) {
    u64 p = c.arg(0);
    if (!p) return st::INVALID_PARAMETER;
    u32 n = *gp<u32>(p + 0x18), size = *gp<u32>(p + 0x128);
    u64 data = *gp<u64>(p + 0x120);
    auto ctx = n ? find(*gp<u32>(p + 0x1C), Object::Context) : nullptr;
    if (!ctx) return st::INVALID_PARAMETER;
    if (n > 1) PN_INFO("[dxgk] commands for %u contexts are not known", n);
    // WARP's own part of the data: {"SYNC", size, ..., value@0x18, address@0x20}. It starts on the commands
    // when the value is there.
    Work w{Work::Commands, {}, {}, nullptr};
    for (u32 i = 0; data && i + 0x28 <= size; i += 8)
        if (*gp<u32>(data + i) == 0x434E5953) {
            w.values.push_back(*gp<u64>(data + i + 0x18));
            w.start = *gp<u64>(data + i + 0x20);
            break;
        }
    if (!w.start) PN_INFO("[dxgk] commands without a value to start them");
    give(ctx, std::move(w));
    return st::SUCCESS;
}

// ---- fences -------------------------------------------------------------------------------

// D3DKMT_CREATESYNCHRONIZATIONOBJECT2 {hDevice, info@8 {type, flags, 64 bytes by type, shared handle}, hSyncObject@0x58}.
// Type 5, a monitored fence: {first value@0x10, for the program*@0x18 out, for the GPU*@0x20 out}
NTSYS(NtGdiDdDDICreateSynchronizationObject) {
    u64 p = c.arg(0);
    if (!p) return st::INVALID_PARAMETER;
    u32 type = *gp<u32>(p + 8);
    PN_TRACE("    synchronization object type %u flags %x", type, *gp<u32>(p + 0xC));
    auto o = std::make_shared<Object>();
    o->type = Object::Fence;
    o->monitored = type == 5;
    o->memory = new_value(type == 3 || type == 5 ? *gp<u64>(p + 0x10) : 0);
    if (!o->memory) return st::NO_MEMORY;
    if (type == 5) gp<u64>(p + 0x18)[0] = gp<u64>(p + 0x18)[1] = o->memory;
    *gp<u32>(p + 0x58) = add(o);
    if ((*gp<u32>(p + 0xC) & 3) == 1) *gp<u32>(p + 0x50) = add_global(o);  // Shared, and not NtSecuritySharing
    return st::SUCCESS;
}
// D3DKMT_OPENSYNCHRONIZATIONOBJECT {hSharedHandle, hSyncObject@4 out}
NTSYS(NtGdiDdDDIOpenSynchronizationObject) {
    u64 p = c.arg(0);
    auto o = p ? find_global(*gp<u32>(p), Object::Fence) : nullptr;
    if (!o) return st::INVALID_PARAMETER;
    gp<u32>(p)[1] = add(o);
    return st::SUCCESS;
}
// D3DKMT_OPENSYNCOBJECTFROMNTHANDLE2 {handle, hDevice@8, flags, hSyncObject@0x10 out, of a monitored fence its value for the program*@0x18
// out, for the GPU*@0x20 out}, and the older form {handle, hSyncObject@8 out}
static NTSTATUS open_fence(u64 p, u32 to) {
    NTSTATUS s = st::INVALID_HANDLE;
    std::shared_ptr<Object> f;
    if (p)
        for (auto& o : shared_objects(*gp<u64>(p), s))
            if (o->type == Object::Fence) f = o;
    if (!f) return nt_success(s) ? st::INVALID_PARAMETER : s;
    *gp<u32>(p + to) = add(f);
    if (to == 0x10 && f->monitored) gp<u64>(p + 0x18)[0] = gp<u64>(p + 0x18)[1] = f->memory;
    return st::SUCCESS;
}
NTSYS(NtGdiDdDDIOpenSyncObjectFromNtHandle) { return open_fence(c.arg(0), 8); }
NTSYS(NtGdiDdDDIOpenSyncObjectFromNtHandle2) { return open_fence(c.arg(0), 0x10); }
// D3DKMT_DESTROYSYNCHRONIZATIONOBJECT {hSyncObject}
NTSYS(NtGdiDdDDIDestroySynchronizationObject) {
    return c.arg(0) && drop(*gp<u32>(c.arg(0))) ? st::SUCCESS : st::INVALID_PARAMETER;
}

// D3DKMT_SIGNALSYNCHRONIZATIONOBJECTFROMGPU, D3DKMT_WAITFORSYNCHRONIZATIONOBJECTFROMGPU {hContext, count, objects*@8, values*@0x10}
static NTSTATUS from_gpu(u64 p, Work::Kind kind) {
    auto ctx = p ? find(*gp<u32>(p), Object::Context) : nullptr;
    if (!ctx) return st::INVALID_PARAMETER;
    Work w{kind, {}, {}, nullptr};
    // The GPU does the work of all contexts in the order it came, so that what one waits for is done.
    if (!ctx->queued && kind == Work::Wait) return st::SUCCESS;
    if (!read_fences(gp<u32>(p)[1], *gp<u64>(p + 8), *gp<u64>(p + 0x10), w)) return st::INVALID_PARAMETER;
    give(ctx, std::move(w));
    return st::SUCCESS;
}
NTSYS(NtGdiDdDDIWaitForSynchronizationObjectFromGpu) { return from_gpu(c.arg(0), Work::Wait); }
NTSYS(NtGdiDdDDISignalSynchronizationObjectFromGpu) { return from_gpu(c.arg(0), Work::Signal); }

// D3DKMT_SIGNALSYNCHRONIZATIONOBJECTFROMGPU2 {count, objects*@8, flags@0x10, context count@0x14, contexts*@0x18,
// event or fence values*@0x20}. With flag 2 an event is set when the contexts' work so far is done.
NTSYS(NtGdiDdDDISignalSynchronizationObjectFromGpu2) {
    u64 p = c.arg(0);
    if (!p) return st::INVALID_PARAMETER;
    Work w{Work::Signal, {}, {}, nullptr};
    if (*gp<u32>(p + 0x10) & 2) {
        NTSTATUS s;
        w.kind = Work::Tell;
        w.event = ref_as<pn::Event>(*gp<u64>(p + 0x20), pn::ObjType::Event, s);
        if (!w.event) return s;
    } else if (!read_fences(*gp<u32>(p), *gp<u64>(p + 8), *gp<u64>(p + 0x20), w)) {
        return st::INVALID_PARAMETER;
    }
    u32 n = *gp<u32>(p + 0x14);
    for (u32 i = 0; i < n; ++i) {
        auto ctx = find(gp<u32>(*gp<u64>(p + 0x18))[i], Object::Context);
        if (!ctx) return st::INVALID_PARAMETER;
        if (n > 1) PN_INFO("[dxgk] a signal by %u contexts is not known", n);
        give(ctx, w);
    }
    return st::SUCCESS;
}

// D3DKMT_SIGNALSYNCHRONIZATIONOBJECTFROMCPU {hDevice, count, objects*@8, values*@0x10, flags}
NTSYS(NtGdiDdDDISignalSynchronizationObjectFromCpu) {
    u64 p = c.arg(0);
    Work w{Work::Signal, {}, {}, nullptr};
    if (!p || !read_fences(gp<u32>(p)[1], *gp<u64>(p + 8), *gp<u64>(p + 0x10), w)) return st::INVALID_PARAMETER;
    change([&] {
        for (size_t i = 0; i < w.fences.size(); ++i) raise(*w.fences[i], w.values[i]);
    });
    return st::SUCCESS;
}

// D3DKMT_WAITFORSYNCHRONIZATIONOBJECTFROMCPU {hDevice, count, objects*@8, values*@0x10, event@0x18, flags@0x20 (1: any)}.
// Without an event it returns when they are there.
NTSYS(NtGdiDdDDIWaitForSynchronizationObjectFromCpu) {
    u64 p = c.arg(0);
    Work w{Work::Wait, {}, {}, nullptr};
    if (!p || !read_fences(gp<u32>(p)[1], *gp<u64>(p + 8), *gp<u64>(p + 0x10), w)) return st::INVALID_PARAMETER;
    bool any = *gp<u32>(p + 0x20) & 1;
    if (u64 h = *gp<u64>(p + 0x18)) {
        NTSTATUS s;
        auto e = ref_as<pn::Event>(h, pn::ObjType::Event, s);
        if (!e) return s;
        change([&] { g_cpu_waits.push_back({w.fences, w.values, any, e}); });
        return st::SUCCESS;
    }
    std::unique_lock lk(g_mu);
    g_work_done.wait(lk, [&] { return reached(w.fences, w.values, any); });
    return st::SUCCESS;
}

// ---- memory -------------------------------------------------------------------------------

// D3DDDI_MAKERESIDENT {hPagingQueue, count, list*, priorities*, flags, fence value@0x20 out, bytes to trim@0x28 out}
NTSYS(NtGdiDdDDIMakeResident) {
    u64 p = c.arg(0);
    if (!p) return st::INVALID_PARAMETER;
    gp<u64>(p + 0x20)[0] = gp<u64>(p + 0x20)[1] = 0;
    return st::SUCCESS;
}
// D3DKMT_EVICT {hDevice, count, list*, flags, bytes to trim@0x18 out}
NTSYS(NtGdiDdDDIEvict) {
    if (!c.arg(0)) return st::INVALID_PARAMETER;
    *gp<u64>(c.arg(0) + 0x18) = 0;
    return st::SUCCESS;
}

// D3DDDI_MAPGPUVIRTUALADDRESS {hPagingQueue, base@8, minimum, maximum, hAllocation@0x20, offset in pages@0x28,
// pages@0x30, protection@0x38, ..., address@0x58 out, fence value@0x60 out}
NTSYS(NtGdiDdDDIMapGpuVirtualAddress) {
    u64 p = c.arg(0);
    if (!p) return st::INVALID_PARAMETER;
    u64 base = *gp<u64>(p + 8), offset = *gp<u64>(p + 0x28) * 0x1000;
    auto o = find(*gp<u32>(p + 0x20), Object::Allocation);
    if (!o) return st::INVALID_PARAMETER;
    if (base && base != o->memory + offset) {
        PN_INFO("[dxgk] an allocation at an address of the program's choice is not supported");
        return st::NOT_SUPPORTED;
    }
    *gp<u64>(p + 0x58) = o->memory + offset;
    *gp<u64>(p + 0x60) = 0;
    return st::SUCCESS;
}
NTSYS(NtGdiDdDDIFreeGpuVirtualAddress) { return st::SUCCESS; }

}  // namespace pn::win32k
