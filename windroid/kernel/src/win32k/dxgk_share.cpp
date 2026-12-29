// What processes share of the graphics kernel: textures and fences with an NT handle, and frames on their way to the
// window manager.
//
// A swap chain without a window works like this on Windows 10. The program's DXGI makes its textures and a fence with
// NtSecuritySharing, takes NT handles to them (ShareObjects) and gives those to a composition surface
// (NtBindCompositionSurface, win32kbase.sys). Each present carries a token that names the surface and the number of the
// texture. dxgkrnl.sys lets win32kbase.sys look at it, puts it behind what the context still has to draw, and then
// in a queue of the session, from which win32kbase.sys takes it on a thread of the window manager's (dcomp/graphics.cpp).
// dwm.exe gets handles to the textures from the surface and opens them with Direct3D like any other shared resource.
//
// d3d10warp.dll draws with the CPU, so a texture is plain memory: here the session's, at the same address everywhere.
//
// The older way, which mshtml.dll takes for its pages, has no NT handles: CreateAllocation gives a global handle, a number
// that means the same in every process, and OpenResource takes it. It holds no reference: the texture lives as long as
// a process has it open. Sizes, order and refusals here are those of dxgkrnl.sys of 15254 (0xCD910, 0xAFAA8, 0xB00F8, 0xAE198).
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>

#include "../dcomp/driver.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "dxgk.hpp"
#include "win32k.hpp"

namespace pn::win32k {

namespace dxgk {

std::shared_ptr<pn::Object> make_shared_proxy() { return std::make_shared<Shared>(); }

std::shared_ptr<Shared> share(SharedThing* t) {
    ke::Cell* c = ke::new_graphics_cell(reinterpret_cast<u64>(t));  // with one reference
    auto o = std::static_pointer_cast<Shared>(ke::proxy(c));
    ke::put(c);
    return o;
}

namespace {
// Guarded by the ke lock. Everything in it is alive: who goes takes itself out.
struct GlobalHandles {
    smap<u32, ke::Cell*> cells;
    u32 last = 0;
};
// Call before taking the ke lock.
GlobalHandles& global_handles() { return shared_state<GlobalHandles>(SLOT_GRAPHICS); }
}  // namespace

u32 name_globally(const Shared& s) {
    GlobalHandles& g = global_handles();
    ke::Guard lk;
    u32 h;
    do {  // {2:6, index:24, generation:2}, and the generation is never 0
        const u32 n = ++g.last;
        h = (1 + (n >> 24) % 3) << 30 | (n & 0xFFFFFF) << 6 | 2;
    } while (g.cells.count(h));
    g.cells[h] = s.cell;
    return s.thing().global = h;
}

std::shared_ptr<Shared> by_global(u32 h, SharedThing::Kind kind) {
    GlobalHandles& g = global_handles();
    ke::Guard lk;
    auto it = g.cells.find(h);
    if (it == g.cells.end() || gp<SharedThing>(it->second->graphics)->kind != kind) return nullptr;
    return std::static_pointer_cast<Shared>(ke::proxy(it->second));
}

void restrict_to_maker(SharedThing& t, u32 device) {
    ke::Guard lk;
    t.restricted = true;
    t.maker = process().cell;
    t.maker_device = device;
    t.maker->in_flight += 2;  // one for the list
    t.allowed.push_back({t.maker});
}

// POCKETNT_TEXTURESTATS=1: a line for each shared texture that comes or goes. Who leaves some behind fills the session.
static bool counted() {
    static const bool on = std::getenv("POCKETNT_TEXTURESTATS") != nullptr;
    return on;
}

void shared_gone(u64 thing) {
    auto* t = gp<SharedThing>(thing);
    if (t->global) global_handles().cells.erase(t->global);
    for (auto& a : t->allowed)
        if (a.process) ke::put(a.process);
    if (t->maker) ke::put(t->maker);
    if (t->mutex) ke::put(t->mutex);
    if (t->fence) ke::put(t->fence);
    for (auto& p : t->parts) {
        if (counted()) logf("[texture] - %llu", static_cast<unsigned long long>(p.size));
        shm_free(p.block);
    }
    shm_delete(t);
}

bool is_fence(const ke::Cell* c) { return gp<SharedThing>(c->graphics)->kind == SharedThing::Fence; }

static void copy(svector<u8>& to, u64 from, u32 size) {
    if (from && size) to.assign(gp<u8>(from), gp<u8>(from) + size);
}

SharedThing* new_texture(u64 runtime, u32 runtime_size, u64 driver, u32 driver_size) {
    auto* t = shm_new<SharedThing>();
    copy(t->runtime, runtime, runtime_size);
    copy(t->driver, driver, driver_size);
    return t;
}

u64 add_part(SharedThing& t, u64 size, u64 data, u32 data_size) {
    constexpr u64 kAlign = 0x10000;
    const u64 block = shm_alloc_large(align_up(size, kPage) + kAlign);
    if (!block) {
        PN_INFO("[dxgk] the session has no memory left for a shared texture of %llu bytes", static_cast<unsigned long long>(size));
        return 0;
    }
    auto& p = t.parts.emplace_back();
    p.size = size;
    p.block = block;
    if (counted()) logf("[texture] + %llu", static_cast<unsigned long long>(size));
    p.memory = align_up(p.block, kAlign);
    copy(p.data, data, data_size);
    return p.memory;
}

}  // namespace dxgk
using namespace dxgk;

namespace {

std::shared_ptr<Shared> by_handle(u64 handle, SharedThing::Kind kind, NTSTATUS& s) {
    auto o = ref_as<Shared>(handle, pn::ObjType::Graphics, s);
    if (o && o->thing().kind != kind) s = st::OBJECT_TYPE_MISMATCH, o = nullptr;
    return o;
}

bool may_open(const SharedThing& t) {
    ke::Guard lk;
    if (!t.restricted) return true;
    for (auto& a : t.allowed)
        if (a.process ? a.process == process().cell : dcomp::window_manager()) return true;
    return false;
}

u32 size_of(const svector<u8>& v) { return static_cast<u32>(v.size()); }

// The driver's data of all allocations, one right behind the other.
u32 size_of_parts(const SharedThing& t) {
    u32 all = 0;
    for (auto& part : t.parts) all += size_of(part.data);
    return all;
}

// The ends of D3DKMT_QUERYRESOURCEINFO and its kind for NT handles: {size of the runtime's data, all driver data, driver
// data of the resource, allocations}. The buffer for the runtime's data is not filled here, only when it is opened.
void put_sizes(u64 at, const SharedThing& t) {
    gp<u32>(at)[0] = size_of(t.runtime);
    gp<u32>(at)[1] = size_of_parts(t);
    gp<u32>(at)[2] = size_of(t.driver);
    gp<u32>(at)[3] = static_cast<u32>(t.parts.size());
}

// What both kinds of D3DKMT_OPENRESOURCE have, each in places of its own.
struct Opening {
    u64 infos, runtime, driver, data;
    u32 count, runtime_size, driver_size;
    u32 *data_size, *resource;
    u32 device;
};

// An info: {hAllocation, driver data*@8, size@0x10, address@0x18}, of 0x50 bytes
NTSTATUS open_texture(const std::shared_ptr<Shared>& shared, const Opening& o) {
    const SharedThing& t = shared->thing();
    if (o.count != t.parts.size() || o.runtime_size != size_of(t.runtime) || o.driver_size != size_of(t.driver)) return st::INVALID_PARAMETER;
    if (*o.data_size < size_of_parts(t)) return st::NO_MEMORY;  // as Windows says it
    if (!may_open(t)) {
        PN_INFO("[dxgk] this process may not open the texture %x: who made it has not allowed it", t.global);
        return st::INVALID_PARAMETER;
    }
    if (!t.runtime.empty()) std::memcpy(gp<void>(o.runtime), t.runtime.data(), t.runtime.size());
    if (!t.driver.empty()) std::memcpy(gp<void>(o.driver), t.driver.data(), t.driver.size());
    auto resource = std::make_shared<Object>();
    resource->type = Object::Resource;
    resource->shared = shared;
    resource->device = o.device;
    u64 data = o.data, info = o.infos;
    for (const auto& part : t.parts) {
        auto a = std::make_shared<Object>();
        a->type = Object::Allocation;
        a->shared = shared;
        a->device = o.device;
        a->memory = part.memory;
        a->size = part.size;
        if (part.data.size() >= sizeof a->what) std::memcpy(&a->what, part.data.data(), sizeof a->what);
        if (!part.data.empty()) std::memcpy(gp<void>(data), part.data.data(), part.data.size());
        PN_TRACE("    a shared texture %ux%u, format %u, is opened", a->what.width, a->what.height, a->what.format);
        resource->parts.push_back(*gp<u32>(info) = add(a));
        *gp<u64>(info + 8) = data;
        *gp<u32>(info + 0x10) = size_of(part.data);
        data += part.data.size();
        info += 0x50;
    }
    *o.data_size = size_of_parts(t);
    *o.resource = add(resource);
    return st::SUCCESS;
}

u32 open_fence(const std::shared_ptr<Shared>& of) {
    auto o = std::make_shared<Object>();
    o->type = Object::Fence;
    o->shared = of;
    o->memory = reinterpret_cast<u64>(&of->thing().value);
    o->monitored = of->thing().monitored;
    return add(o);
}

}  // namespace

// NtGdiDdDDIShareObjects(count, D3DKMT_HANDLE*, OBJECT_ATTRIBUTES*, access, handle* out): of a resource that was made to
// be shared, or a fence. Or of a resource, its keyed mutex and its fence, in this order, behind one handle.
NTSYS(NtGdiDdDDIShareObjects) {
    const u32 n = c.arg32(0);
    if (!n || !c.arg(1) || !c.arg(4)) return st::INVALID_PARAMETER;
    std::shared_ptr<Object> o;
    for (auto type : {Object::Resource, Object::Fence})
        if (!o) o = find(*gp<u32>(c.arg(1)), type);
    if (!o || !o->shared) return st::INVALID_PARAMETER;
    if (n > 1) {
        const u32* all = gp<u32>(c.arg(1));
        auto m = find(all[1], Object::Mutex), f = n > 2 ? find(all[2], Object::Fence) : nullptr;
        if (o->type != Object::Resource || n > 3 || !m || (n > 2 && !(f && f->shared))) {
            PN_INFO("[dxgk] these %u objects behind one handle are not supported", n);
            return st::NOT_SUPPORTED;
        }
        ke::Guard lk;
        SharedThing& t = o->shared->thing();
        if (!t.mutex) t.mutex = m->shared->cell, ++t.mutex->in_flight;
        if (f && !t.fence) t.fence = f->shared->cell, ++t.fence->in_flight;
    }
    *gp<u64>(c.arg(4)) = handles().insert(o->shared, c.arg32(3));
    PN_TRACE("    %s %x is shared", o->type == Object::Fence ? "fence" : "resource", *gp<u32>(c.arg(1)));
    return st::SUCCESS;
}

// D3DKMT_QUERYRESOURCEINFOFROMNTHANDLE {hDevice, handle@8, runtime data*@0x10, then the four sizes@0x18}
NTSYS(NtGdiDdDDIQueryResourceInfoFromNtHandle) {
    const u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p), Object::Device)) return st::INVALID_PARAMETER;
    NTSTATUS s;
    auto o = by_handle(*gp<u64>(p + 8), SharedThing::Texture, s);
    if (!o) return s;
    put_sizes(p + 0x18, o->thing());
    return st::SUCCESS;
}

// D3DKMT_OPENRESOURCEFROMNTHANDLE {hDevice, handle@8, allocations@0x10, infos*@0x18, runtime data size@0x20, data*@0x28,
// size of the resource's driver data@0x30, data*@0x38, of the allocations' driver data@0x40, data*@0x48, hResource@0x50 out,
// keyed mutex@0x54 out, its data*@0x58, size@0x60, fence@0x64 out}
NTSYS(NtGdiDdDDIOpenResourceFromNtHandle) {
    const u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p), Object::Device)) return st::INVALID_PARAMETER;
    NTSTATUS s;
    auto shared = by_handle(*gp<u64>(p + 8), SharedThing::Texture, s);
    if (!shared) return s;
    s = open_texture(shared, {*gp<u64>(p + 0x18), *gp<u64>(p + 0x28), *gp<u64>(p + 0x38), *gp<u64>(p + 0x48), *gp<u32>(p + 0x10),
                              *gp<u32>(p + 0x20), *gp<u32>(p + 0x30), gp<u32>(p + 0x40), gp<u32>(p + 0x50), *gp<u32>(p)});
    if (!nt_success(s)) return s;
    std::shared_ptr<Shared> mutex, fence;
    {
        ke::Guard lk;
        if (ke::Cell* m = shared->thing().mutex) mutex = std::static_pointer_cast<Shared>(ke::proxy(m));
        if (ke::Cell* f = shared->thing().fence) fence = std::static_pointer_cast<Shared>(ke::proxy(f));
    }
    *gp<u32>(p + 0x54) = mutex ? open_mutex(mutex, *gp<u64>(p + 0x58), *gp<u32>(p + 0x60)) : 0;
    *gp<u32>(p + 0x64) = fence ? open_fence(fence) : 0;
    return s;
}

// D3DKMT_QUERYRESOURCEINFO {hDevice, global handle, runtime data*@8, then the four sizes@0x10}
NTSYS(NtGdiDdDDIQueryResourceInfo) {
    const u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p), Object::Device)) return st::INVALID_PARAMETER;
    auto o = by_global(*gp<u32>(p + 4), SharedThing::Texture);
    if (!o) return st::INVALID_PARAMETER;
    put_sizes(p + 0x10, o->thing());
    return st::SUCCESS;
}

// D3DKMT_OPENRESOURCE {hDevice, global handle, allocations@8, infos*@0x10, runtime data*@0x18, size@0x20, the resource's
// driver data*@0x28, size@0x30, of the allocations' driver data*@0x38, size@0x40, hResource@0x44 out}
NTSYS(NtGdiDdDDIOpenResource) {
    const u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p), Object::Device)) return st::INVALID_PARAMETER;
    auto shared = by_global(*gp<u32>(p + 4), SharedThing::Texture);
    if (!shared) return st::INVALID_PARAMETER;
    return open_texture(shared, {*gp<u64>(p + 0x10), *gp<u64>(p + 0x18), *gp<u64>(p + 0x28), *gp<u64>(p + 0x38), *gp<u32>(p + 8),
                                 *gp<u32>(p + 0x20), *gp<u32>(p + 0x30), gp<u32>(p + 0x40), gp<u32>(p + 0x44), *gp<u32>(p)});
}

// D3DKMT_CONFIGURESHAREDRESOURCE {hDevice, hResource, for the window manager@8, hProcess@0x10, allow@0x18}: who may open a
// restricted resource. Only the device that made it can say so.
NTSYS(NtGdiDdDDIConfigureSharedResource) {
    const u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p), Object::Device)) return st::INVALID_PARAMETER;
    auto o = find(*gp<u32>(p + 4), Object::Resource);
    if (!o || !o->shared) return st::INVALID_PARAMETER;
    SharedThing& t = o->shared->thing();
    std::shared_ptr<Process> other;  // stays until the list has its own reference
    ke::Cell* who = nullptr;
    if (!*gp<u8>(p + 8)) {
        const u64 h = *gp<u64>(p + 0x10);
        NTSTATUS s = st::SUCCESS;
        if (h != ~0ull) other = ref_as<Process>(h, pn::ObjType::Process, s);
        if (!nt_success(s)) return s;
        who = other ? other->cell : process().cell;
        if (!who) return st::INVALID_PARAMETER;
    }
    ke::Guard lk;
    if (!t.restricted || t.maker != process().cell || t.maker_device != *gp<u32>(p)) return st::INVALID_PARAMETER;
    auto it = std::find_if(t.allowed.begin(), t.allowed.end(), [&](auto& a) { return a.process == who; });
    if (*gp<u8>(p + 0x18)) {
        if (it != t.allowed.end()) return st::SUCCESS;
        if (who) ++who->in_flight;
        t.allowed.push_back({who});
    } else if (it != t.allowed.end()) {
        t.allowed.erase(it);
        if (who) ke::put(who);
    }
    return st::SUCCESS;
}

// D3DKMT_OPENSYNCHRONIZATIONOBJECT {global handle, hSyncObject out}
NTSYS(NtGdiDdDDIOpenSynchronizationObject) {
    const u64 p = c.arg(0);
    auto o = p ? by_global(*gp<u32>(p), SharedThing::Fence) : nullptr;
    if (!o) return st::INVALID_PARAMETER;
    *gp<u32>(p + 4) = open_fence(o);
    return st::SUCCESS;
}

// D3DKMT_OPENSYNCOBJECTFROMNTHANDLE {handle, hSyncObject@8 out}
NTSYS(NtGdiDdDDIOpenSyncObjectFromNtHandle) {
    const u64 p = c.arg(0);
    if (!p) return st::INVALID_PARAMETER;
    NTSTATUS s;
    auto o = by_handle(*gp<u64>(p), SharedThing::Fence, s);
    if (o) *gp<u32>(p + 8) = open_fence(o);
    return s;
}
// D3DKMT_OPENSYNCOBJECTFROMNTHANDLE2 {handle, hDevice@8, flags@0xC, hSyncObject@0x10 out, for a monitored fence where its
// value is, to the program@0x18 out and to the GPU@0x20 out}
NTSYS(NtGdiDdDDIOpenSyncObjectFromNtHandle2) {
    const u64 p = c.arg(0);
    if (!p || !find(*gp<u32>(p + 8), Object::Device)) return st::INVALID_PARAMETER;
    NTSTATUS s;
    auto o = by_handle(*gp<u64>(p), SharedThing::Fence, s);
    if (!o) return s;
    const u32 h = open_fence(o);
    if (o->thing().monitored) {
        const u64 at = find(h, Object::Fence)->seen();
        if (!at) return drop(h), st::NO_MEMORY;
        gp<u64>(p + 0x18)[0] = gp<u64>(p + 0x18)[1] = at;
    }
    *gp<u32>(p + 0x10) = h;
    return st::SUCCESS;
}

// ---- frames for the window manager ---------------------------------------------------------

// The number of bytes of a D3DKMT_PRESENTHISTORYTOKEN {model, size, id of the surface's binding@8, by model@0x10}: up to
// the last of its rectangles, as dxgkrnl.sys of 15254 has it (at 0x9FA14). 0: not one that is known.
static u32 token_size(u64 token) {
    auto with_rects = [&](u32 count_at) {
        const u32 n = *gp<u32>(token + count_at);
        return n > 16 ? 0 : count_at + 4 + n * 16;
    };
    switch (*gp<u32>(token)) {
        case 1: return with_rects(0x38);
        case 2: return with_rects(0x334);  // a frame of a swap chain
        case 3: return with_rects(0x28);
        case 7: return 0x18;  // surfaces in a texture have been drawn on
    }
    return 0;
}

NTSTATUS present_token(u64 p, const std::shared_ptr<Object>& ctx) {
    // The swap chain's limit for frames that wait. Without the flag DoNotWait for two seconds, and then on without it.
    if (u64 h = *gp<u64>(p + 0x160)) {
        NTSTATUS s;
        auto limit = ref_as<Semaphore>(h, pn::ObjType::Semaphore, s);
        if (!limit) return s;
        const bool at_once = *gp<u32>(p + 0x58) & 0x10;
        const i64 timeout = at_once ? 0 : -20'000'000;
        s = dcomp::wait_for_any({limit}, true, &timeout);
        constexpr NTSTATUS kStillDrawing = 0xC01E0102;  // STATUS_GRAPHICS_ALLOCATION_BUSY
        if (at_once && s == st::TIMEOUT) return kStillDrawing;
    }
    Work w{Work::Present, {}, {}, nullptr, nullptr};
    w.token.resize(kTokenBytes);
    std::memcpy(w.token.data(), gp<void>(p + 0x168), kTokenBytes);
    const u64 token = reinterpret_cast<u64>(w.token.data());
    const u32 size = token_size(token);
    if (!size) {
        PN_INFO("[dxgk] a present with a token of the model %u is not supported", *gp<u32>(token));
        return st::INVALID_PARAMETER;
    }
    if (NTSTATUS s = dcomp::prepare_token(token); !nt_success(s)) {
        PN_TRACE("    a token of the model %u is refused: 0x%x", *gp<u32>(token), s);
        return s;
    }
    w.token.resize(align_up(size, 8));
    *gp<u32>(token + 4) = static_cast<u32>(w.token.size());
    give(ctx, std::move(w));
    return st::SUCCESS;
}

}  // namespace pn::win32k
