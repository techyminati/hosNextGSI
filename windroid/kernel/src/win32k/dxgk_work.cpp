// The graphics kernel's half of contexts that do commands, signals and waits in order, and of what Direct3D 12
// needs (WDDM 2): fences whose value the program reads from memory, and addresses for the GPU.
//
// Only d3d10warp.dll uses it. The commands it submits are a request to be told when it is their turn:
// its own threads do the work and say when it is done. For the "GPU" an address is the program's own.
#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstring>
#include <thread>

#include "../calls.hpp"
#include "../dcomp/driver.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"
#include "dxgk.hpp"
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
        if (!nt_success(AddressSpace::get().allocate(page, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, {wow::zero_bits()}))) return 0;
        used = 0;
    }
    u64 at = page + used;
    used += 8;
    *gp<u64>(at) = first;
    return at;
}

u64 value(const Object& f) { return __atomic_load_n(gp<u64>(f.memory), __ATOMIC_ACQUIRE); }
std::vector<std::shared_ptr<Shared>> g_raised;  // that other processes may wait for
void raise(const Object& f, u64 v) {
    __atomic_store_n(gp<u64>(f.memory), v, __ATOMIC_RELEASE);
    if (f.shared) g_raised.push_back(f.shared);
}

bool reached(const std::vector<std::shared_ptr<Object>>& fences, const std::vector<u64>& values, bool any) {
    for (size_t i = 0; i < fences.size(); ++i) {
        bool yes = value(*fences[i]) >= values[i];
        if (yes == any) return any;
    }
    return !any;
}

// The events that WARP sets when it has done a context's commands. One thread waits for all of them, as the worker
// thread of BasicRender.sys does. Under wait_mutex().
struct Finish {
    std::weak_ptr<Object> context;
    std::shared_ptr<pn::Object> event;
    u32 releases;  // Work::releases
};
std::vector<Finish> g_finishes;
std::vector<std::shared_ptr<pn::Object>> g_finish_events;  // the same events, as a waiter wants them
Waiter* g_finisher = nullptr;

// What is left to do once g_mu is free.
struct After {
    std::vector<std::shared_ptr<pn::Event>> set;
    std::vector<Finish> wait_for;
    std::vector<std::shared_ptr<Shared>> raised;
    std::vector<std::vector<u8>> tokens;
    bool nothing() const { return set.empty() && wait_for.empty() && raised.empty() && tokens.empty(); }
};

// Goes on with every context as far as it can.
After go_on() {
    After after;
    auto& set = after.set;
    std::erase_if(g_contexts, [](auto& w) { return w.expired(); });
    for (bool more = true; more;) {
        more = false;
        for (auto& weak : g_contexts) {
            auto ctx = weak.lock();
            while (ctx && !ctx->work.empty()) {
                Work& w = ctx->work.front();
                if (w.kind == Work::Commands) {
                    if (w.started) break;
                    w.started = true;
                    if (w.event) set.push_back(w.event);
                    if (w.start) {
                        __atomic_store_n(gp<u64>(w.start), w.values[0], __ATOMIC_RELEASE);
                        more = true;
                    }
                    if (w.done) {
                        after.wait_for.push_back({ctx, w.done, w.releases});
                        break;
                    }
                    if (w.start) break;
                }
                if (w.kind == Work::Wait && !reached(w.fences, w.values, false)) break;
                if (w.kind == Work::Signal)
                    for (size_t i = 0; i < w.fences.size(); ++i) raise(*w.fences[i], w.values[i]);
                if (w.kind == Work::Tell && w.event) set.push_back(w.event);
                if (w.kind == Work::Present) after.tokens.push_back(std::move(w.token));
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
    after.raised.swap(g_raised);
    return after;
}

void finish_loop();

void settle(After after) {
    if (after.nothing()) return;
    for (auto& t : after.tokens) dcomp::queue_token(t.data(), static_cast<u32>(t.size()));
    std::lock_guard lk(wait_mutex());
    if (!after.raised.empty()) {
        ke::Guard g;
        for (auto& f : after.raised) ke::changed(f->cell);
    }
    for (auto& e : after.set) e->set(true);
    if (after.wait_for.empty()) return;
    for (auto& f : after.wait_for) g_finishes.push_back(std::move(f));
    [[maybe_unused]] static const bool once = (std::thread(finish_loop).detach(), true);
    if (g_finisher) g_finisher->cv.notify_one();
}

void change(auto&& f) {
    After after;
    {
        std::lock_guard lk(g_mu);
        f();
        after = go_on();
    }
    settle(std::move(after));
}

void commands_done(const std::shared_ptr<Object>& ctx) {
    PN_TRACE("    context %p: commands done, %zu waiting", static_cast<void*>(ctx.get()), ctx->work.size());
    change([&] {
        if (!ctx->work.empty() && ctx->work.front().kind == Work::Commands) ctx->work.pop_front();
    });
}

void finish_loop() {
    block_signals();
    std::unique_lock lk(wait_mutex());
    Waiter w;
    w.objects = &g_finish_events;
    g_finisher = &w;
    for (;;) {
        std::erase_if(g_finishes, [](Finish& f) { return f.context.expired(); });
        auto it = std::find_if(g_finishes.begin(), g_finishes.end(), [](Finish& f) { return f.event->signaled(nullptr) || f.event->releases() != f.releases; });
        if (it != g_finishes.end()) {
            auto ctx = it->context.lock();
            g_finishes.erase(it);
            lk.unlock();
            if (ctx) commands_done(ctx);
            ctx = nullptr;
            lk.lock();
            continue;
        }
        g_finish_events.clear();
        for (auto& f : g_finishes) g_finish_events.push_back(f.event);
        w.wait(lk);
    }
}

// Fences and the values that go with them, from two arrays.
bool read_fences(u32 n, u64 handles, u64 values, Work& w) {
    for (u32 i = 0; i < n; ++i) {
        auto f = find(gp<u32>(handles)[i], Object::Fence);
        if (!f) return false;
        w.fences.push_back(f);
        w.values.push_back(values ? gp<u64>(values)[i] : 0);
    }
    return true;
}
// The same where the field for the values is a union: a pointer to those of monitored fences, or the value of all others.
bool read_fences_union(u32 n, u64 handles, u64 field, Work& w) {
    auto first = n ? find(*gp<u32>(handles), Object::Fence) : nullptr;
    if (!first) return false;
    if (first->monitored) return read_fences(n, handles, field, w);
    if (!read_fences(n, handles, 0, w)) return false;
    std::fill(w.values.begin(), w.values.end(), field);
    return true;
}

}  // namespace

void give(const std::shared_ptr<Object>& ctx, Work w) {
    PN_TRACE("    context %p: work of kind %d (value %llu) behind %zu", static_cast<void*>(ctx.get()), w.kind,
             w.values.empty() ? 0ull : static_cast<unsigned long long>(w.values[0]), ctx->work.size());
    change([&] {
        if (std::none_of(g_contexts.begin(), g_contexts.end(), [&](auto& c) { return c.lock() == ctx; })) g_contexts.push_back(ctx);
        ctx->work.push_back(std::move(w));
    });
}

void wait_until_finished(const std::shared_ptr<Object>& ctx) {
    std::unique_lock lk(g_mu);
    if (ctx->work.empty()) return;
    // A process that ends stops the threads that draw. Then this one does not come back either (Waiting::Park).
    Waiting w(&lk);
    for (int s = 0; !w.ending(); ++s) {
        if (s && s % 5 == 0) logf("[dxgk] a frame has not been drawn for %d s; its present waits", s);
        if (g_work_done.wait_for(lk, std::chrono::seconds(1), [&] { return ctx->work.empty() || w.ending(); })) return;
    }
}

void signal(const std::shared_ptr<Object>& fence, u64 v) {
    change([&] { raise(*fence, v); });
}

void look_again() {
    change([] {});
}

// ---- for win32kbase.sys: the fences that a composition surface has are named by their address -----------------------

void signal_shared(ke::Cell* fence, u64 v, u32 context) {
    auto f = std::make_shared<Object>();
    f->type = Object::Fence;
    f->shared = std::static_pointer_cast<Shared>(ke::proxy(fence));
    f->memory = reinterpret_cast<u64>(&f->shared->thing().value);
    auto ctx = context ? find(context, Object::Context) : nullptr;
    if (ctx) give(ctx, Work{Work::Signal, {f}, {v}, nullptr, nullptr});  // when it has done what it has to do now
    else signal(f, v);
}

}  // namespace dxgk
using namespace dxgk;

// D3DKMT_CREATECONTEXTVIRTUAL {hDevice, node, engine, flags, data*@0x10, size, hint, hContext@0x20 out}
NTSYS(NtGdiDdDDICreateContextVirtual) {
    u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p), Object::Device)) return st::INVALID_PARAMETER;
    auto o = std::make_shared<Object>();
    o->type = Object::Context;
    *gp<u32>(p + 0x20) = add(o);
    return st::SUCCESS;
}

// {hContext, priority}: which context's work comes first. WARP's threads are not told, so it is only kept.
static NTSTATUS priority(u64 p, i32 Object::*which, bool set) {
    auto ctx = p ? find(*gp<u32>(p), Object::Context) : nullptr;
    if (!ctx) return st::INVALID_PARAMETER;
    if (set) (*ctx).*which = *gp<i32>(p + 4);
    else *gp<i32>(p + 4) = (*ctx).*which;
    return st::SUCCESS;
}
NTSYS(NtGdiDdDDISetContextInProcessSchedulingPriority) { return priority(c.arg(0), &Object::priority_inside, true); }
NTSYS(NtGdiDdDDIGetContextInProcessSchedulingPriority) { return priority(c.arg(0), &Object::priority_inside, false); }
NTSYS(NtGdiDdDDISetContextSchedulingPriority) { return priority(c.arg(0), &Object::priority, true); }
NTSYS(NtGdiDdDDIGetContextSchedulingPriority) { return priority(c.arg(0), &Object::priority, false); }

// D3DKMT_CREATEPAGINGQUEUE {hDevice, priority, hPagingQueue@8 out, hSyncObject@0xC out, fence value*@0x10 out, adapter}
NTSYS(NtGdiDdDDICreatePagingQueue) {
    u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p), Object::Device)) return st::INVALID_PARAMETER;
    auto q = std::make_shared<Object>(), f = std::make_shared<Object>();
    q->type = Object::PagingQueue;
    f->type = Object::Fence;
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
    Work w{Work::Commands, {}, {}, nullptr, nullptr};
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
    const u64 first = type == 3 || type == 5 ? *gp<u64>(p + 0x10) : 0;
    if (*gp<u32>(p + 0xC) & 1) {  // Shared
        auto* t = shm_new<SharedThing>();
        t->kind = SharedThing::Fence;
        t->monitored = o->monitored;
        t->value = first;
        o->shared = share(t);
        o->memory = reinterpret_cast<u64>(&t->value);
        if (!(*gp<u32>(p + 0xC) & 2)) *gp<u32>(p + 0x50) = name_globally(*o->shared);
    } else {
        o->memory = new_value(first);
    }
    const u64 at = o->memory ? o->monitored ? o->seen() : o->memory : 0;
    if (!at) return st::NO_MEMORY;
    if (o->monitored) gp<u64>(p + 0x18)[0] = gp<u64>(p + 0x18)[1] = at;
    *gp<u32>(p + 0x58) = add(o);
    return st::SUCCESS;
}
// D3DKMT_DESTROYSYNCHRONIZATIONOBJECT {hSyncObject}
NTSYS(NtGdiDdDDIDestroySynchronizationObject) {
    return c.arg(0) && drop(*gp<u32>(c.arg(0))) ? st::SUCCESS : st::INVALID_PARAMETER;
}

// D3DKMT_SIGNALSYNCHRONIZATIONOBJECTFROMGPU, D3DKMT_WAITFORSYNCHRONIZATIONOBJECTFROMGPU {hContext, count, objects*@8, values
// @0x10}. The window manager waits so for a program's frame, whose fence is not a monitored one.
NTSTATUS from_gpu(u64 p, Work::Kind kind) {
    auto ctx = p ? find(*gp<u32>(p), Object::Context) : nullptr;
    if (!ctx) return st::INVALID_PARAMETER;
    Work w{kind, {}, {}, nullptr, nullptr};
    if (!read_fences_union(gp<u32>(p)[1], *gp<u64>(p + 8), *gp<u64>(p + 0x10), w)) return st::INVALID_PARAMETER;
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
    Work w{Work::Signal, {}, {}, nullptr, nullptr};
    if (*gp<u32>(p + 0x10) & 2) {
        NTSTATUS s;
        w.kind = Work::Tell;
        w.event = ref_as<pn::Event>(*gp<u64>(p + 0x20), pn::ObjType::Event, s);
        if (!w.event) return s;
    } else {
        if (!read_fences_union(*gp<u32>(p), *gp<u64>(p + 8), *gp<u64>(p + 0x20), w)) return st::INVALID_PARAMETER;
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
    Work w{Work::Signal, {}, {}, nullptr, nullptr};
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
    Work w{Work::Wait, {}, {}, nullptr, nullptr};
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
    const u64 at = o->seen();
    if (!at) return st::NO_MEMORY;
    if (base && base != at + offset) {
        PN_INFO("[dxgk] an allocation at an address of the program's choice is not supported");
        return st::NOT_SUPPORTED;
    }
    *gp<u64>(p + 0x58) = at + offset;
    *gp<u64>(p + 0x60) = 0;
    return st::SUCCESS;
}
NTSYS(NtGdiDdDDIFreeGpuVirtualAddress) { return st::SUCCESS; }

}  // namespace pn::win32k
