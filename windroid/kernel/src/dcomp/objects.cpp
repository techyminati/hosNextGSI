// Objects, handles, events and identity for the driver.
#include <linux/futex.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <vector>

#include "../boot.hpp"
#include "../calls.hpp"
#include "../log.hpp"
#include "../nt/token.hpp"
#include "../syscall.hpp"
#include "../win32k/dxgk.hpp"
#include "state.hpp"

namespace pn::dcomp {

namespace {

// The numbers of W32CalloutDispatch for objects, and what goes with them.
enum : u32 { kOpen = 18, kMayClose = 19, kClose = 20, kDelete = 21 };
struct OpenCall {
    u32 reason;
    u64 process, object;
    u32 access, handles;
};
struct MayCloseCall {
    u64 process, object, handle;
    u8 mode;
};
struct CloseCall {
    u64 process, object;
    u32 of_process, of_system;  // handles, with this one
};
struct DeleteCall {
    u64 object;
};

template <typename T>
NTSTATUS callout(u32 number, T data) {
    static std::atomic<u64> dispatch{0};
    if (!dispatch) dispatch = image_export("W32CalloutDispatch");
    return static_cast<NTSTATUS>(call(dispatch, 0, number, reinterpret_cast<u64>(&data)));
}

// Tells the driver that a process has one handle to a body less.
void handle_gone(Body* b, Cell* of, i32 host_pid) {
    CloseCall q{reinterpret_cast<u64>(of), b->address(), 0, 0};
    {
        Guard g;
        auto it = std::find_if(b->handles.begin(), b->handles.end(), [&](auto& h) { return h.first == host_pid; });
        if (it == b->handles.end()) return;
        q.of_process = it->second;
        q.of_system = b->total--;
        if (!--it->second) b->handles.erase(it);
    }
    callout(kMayClose, MayCloseCall{q.process, q.object, 0, 0});
    callout(kClose, q);
}

struct Composition : Object {
    Composition() : Object(ObjType::Composition) {}
    ~Composition() override {
        Enter e;  // letting go of the cell may be the end of the body, and then the driver is to hear of it now
        if (cell) ke::release(cell);
        cell = nullptr;
    }
    void handle_opened(u32 access) override {
        Enter e;
        if (!e.ok) return;
        Body* b = Body::of(cell->dcomp);
        OpenCall q{1, reinterpret_cast<u64>(process().cell), b->address(), access, 0};
        {
            Guard g;
            auto it = std::find_if(b->handles.begin(), b->handles.end(), [](auto& h) { return h.first == getpid(); });
            if (it == b->handles.end()) b->handles.emplace_back(getpid(), 1);
            else ++it->second;
            q.handles = ++b->total;
        }
        if (NTSTATUS s = callout(kOpen, q); !nt_success(s)) logf("[dcomp] the driver refuses a handle to one of its objects: 0x%x", s);
    }
    void handle_closed() override {
        Enter e;
        if (e.ok) handle_gone(Body::of(cell->dcomp), process().cell, getpid());
    }
};

}  // namespace

std::shared_ptr<Object> make_proxy() { return std::make_shared<Composition>(); }

void close_handles(ProcessRecord& r) {
    for (;;) {
        Body* found = nullptr;
        {
            Guard g;
            for (Body* b = state().bodies; b && !found; b = b->next)
                for (auto& h : b->handles)
                    if (h.first == r.host_pid) found = b;
            if (found) found->cell->in_flight++;
        }
        if (!found) return;
        handle_gone(found, r.cell, r.host_pid);
        dereference(found->address());
    }
}

// ---- references ----------------------------------------------------------------------------

Cell* cell_of(u64 object) {
    if (win32k::in_session(object) && !(object & 7)) {
        if (!(object & 15) && Body::of(object)->magic == Body::kMagic) return Body::of(object)->cell;
        auto* c = gp<Cell>(object);
        if (c->magic == Cell{}.magic) return c;
    }
    stop("%llx is not an object", static_cast<unsigned long long>(object));
}

static u64 address_of(Cell* c) { return c->type == ObjType::Composition ? c->dcomp : reinterpret_cast<u64>(c); }

void reference(u64 object) { cell_of(object)->in_flight++; }

void dereference(u64 object) {
    ke::put(cell_of(object));
    run_deletes();
}

void cell_gone(Cell* c) {
    if (c->type == ObjType::Process) {
        win32k::shm_delete(gp<ProcessRecord>(c->dcomp));  // the W32PROCESS went when it ended
        return;
    }
    Body* b = Body::of(c->dcomp);
    b->cell = nullptr;
    Guard g;
    state().gone.push_back(c->dcomp);
    state().gone_count.fetch_add(1);
}

void run_deletes() {
    State& s = state();
    while (s.gone_count.load(std::memory_order_acquire) && !ke::locked()) {
        u64 at;
        {
            Guard g;
            if (s.gone.empty()) return;
            at = s.gone.back();
            s.gone.pop_back();
            s.gone_count.fetch_sub(1);
        }
        Body* b = Body::of(at);
        if (!s.torn.load(std::memory_order_acquire)) callout(kDelete, DeleteCall{at});
        {
            Guard g;
            (b->prev ? b->prev->next : s.bodies) = b->next;
            if (b->next) b->next->prev = b->prev;
        }
        b->magic = 0;
        win32k::shm_delete(b);
    }
}

// ---- types ---------------------------------------------------------------------------------

// The driver compares types by address. These stand for them.
namespace {

u8 g_types[static_cast<int>(ObjType::Composition) + 1];
u64 type_address(ObjType t) { return reinterpret_cast<u64>(&g_types[static_cast<int>(t)]); }
u8 g_fence_type;
bool has_type(u64 object, u64 type) {
    const Cell* c = cell_of(object);
    const bool fence = c->type == ObjType::Graphics && win32k::dxgk::is_fence(c);
    return !type || type == (fence ? reinterpret_cast<u64>(&g_fence_type) : type_address(c->type));
}

}  // namespace
u64 shared_fence_type() { return reinterpret_cast<u64>(&g_fence_type); }
u64 shared_texture_type() { return type_address(ObjType::Graphics); }
namespace {

const u64 event_type = type_address(ObjType::Event), section_type = type_address(ObjType::Section),
          process_type = type_address(ObjType::Process), port_type = type_address(ObjType::Port),
          semaphore_type = type_address(ObjType::Semaphore), composition_type = type_address(ObjType::Composition);
u64 initial_process = 0;
const Import types[] = {{"ExEventObjectType", &event_type},     {"MmSectionObjectType", &section_type},
                        {"PsProcessType", &process_type},       {"LpcPortObjectType", &port_type},
                        {"ExSemaphoreObjectType", &semaphore_type}, {"ExCompositionObjectType", &composition_type},
                        {"PsInitialSystemProcess", &initial_process}};

// ---- handles -------------------------------------------------------------------------------

struct ObjectAttributes {
    u32 size;
    u64 root, name;
    u32 attributes;
    u64 descriptor, quality;
};
constexpr u32 kKernelHandle = 0x200;  // OBJ_KERNEL_HANDLE

// Kernel handles are the session's: those with the highest bit set.
KernelHandle* kernel_handle(u64 h) {
    u32 v = static_cast<u32>(h);
    if (!(v & 0x80000000)) return nullptr;
    u32 i = (v & 0x7FFFFFFF) / 4 - 1;
    static KernelHandle none{};
    return i < kKernelHandles ? &state().kernel_handles[i] : &none;
}

NTSTATUS make_handle(Cell* owner, u64 object, u32 access, u32 attributes, u64* out) {
    if (attributes & kKernelHandle) {
        reference(object);
        Guard g;
        for (u32 i = 0; i < kKernelHandles; ++i) {
            KernelHandle& h = state().kernel_handles[i];
            if (h.object) continue;
            h = {object, access};
            *out = static_cast<u64>(static_cast<i64>(static_cast<i32>((i + 1) * 4 | 0x80000000)));
            return st::SUCCESS;
        }
        stop("no kernel handles are left");
    }
    auto o = ke::proxy(cell_of(object));
    if (owner == process().cell) {
        *out = handles().insert(o, access, attributes);
        return st::SUCCESS;
    }
    ke::Message q, a;
    q.op = RpcOp::GiveHandle;
    SpecHandle h;
    h.access = access;
    h.attributes = attributes;
    if (!ke::encode_object(o, h, q.fds)) return st::NOT_SUPPORTED;
    q.objects.push_back(std::move(h));
    if (!ke::call(owner->host_pid, q, a)) return 0xC000010A;  // STATUS_PROCESS_IS_TERMINATING
    *out = a.a[0];
    return a.status;
}

NTSTATUS close_handle(u64 handle) {
    if (KernelHandle* k = kernel_handle(handle)) {
        u64 object = 0;
        {
            Guard g;
            std::swap(object, k->object);
        }
        if (!object) return st::INVALID_HANDLE;
        dereference(object);
        return st::SUCCESS;
    }
    if (current_process() == process().cell) return handles().close(handle);
    ke::Message q, a;
    q.op = RpcOp::CloseHandle;
    q.a[0] = handle;
    return ke::call(current_process()->host_pid, q, a) ? a.status : st::SUCCESS;
}

// A reference to what a handle means in the current process.
NTSTATUS look_up(u64 handle, u64 type, u64& object, u32& access) {
    object = 0;
    access = 0x1FFFFF;
    if (handle == kCurrentProcess) {
        object = reinterpret_cast<u64>(current_process());
        reference(object);
    } else if (KernelHandle* k = kernel_handle(handle)) {
        Guard g;
        if (!k->object) return st::INVALID_HANDLE;
        object = k->object;
        access = k->access;
        reference(object);
    } else {
        std::shared_ptr<Object> o;
        if (current_process() == process().cell) {
            HandleEntry e;
            if (!handles().entry(handle, e)) return st::INVALID_HANDLE;
            o = e.obj;
            access = e.access;
        } else {
            ke::Message q, a;
            q.op = RpcOp::TakeHandle;
            q.a[0] = handle;
            if (!ke::call(current_process()->host_pid, q, a) || !nt_success(a.status) || a.objects.empty()) return st::INVALID_HANDLE;
            access = a.objects[0].access;
            o = ke::decode_object(a.objects[0], a.fds);
        }
        if (!o) return st::INVALID_HANDLE;
        if (!o->cell) {
            std::lock_guard lk(wait_mutex());
            if (!ke::share(o)) {
                logf("[dcomp] the driver is given a handle to a %s that it cannot use", type_name(o->type));
                return st::OBJECT_TYPE_MISMATCH;
            }
        }
        object = address_of(o->cell);
        reference(object);
    }
    if (has_type(object, type)) return st::SUCCESS;
    dereference(object);
    object = 0;
    return st::OBJECT_TYPE_MISMATCH;
}

}  // namespace

NTOS(ObReferenceObjectByHandle, NTSTATUS, (u64 handle, u32, const u64 type, u8, u64* out, u32* information)) {
    u32 access = 0;
    NTSTATUS s = look_up(handle, type, *out, access);
    if (nt_success(s) && information) information[0] = 0, information[1] = access;  // OBJECT_HANDLE_INFORMATION
    return s;
}
NTOS(ObReferenceObjectByHandleWithTag, NTSTATUS, (u64 h, u32 access, u64 type, u8 mode, u32, u64* out, u32* information)) {
    return ObReferenceObjectByHandle(h, access, type, mode, out, information);
}
NTOS(ObReferenceObjectByPointer, NTSTATUS, (u64 object, u32, u64 type, u8)) {
    if (!has_type(object, type)) return st::OBJECT_TYPE_MISMATCH;
    reference(object);
    return st::SUCCESS;
}
NTOS(ObfReferenceObject, u64, (u64 object)) {
    reference(object);
    return 2;
}
NTOS(ObfDereferenceObject, u64, (u64 object)) {
    dereference(object);
    return 1;
}
static const Import with_tag("ObfDereferenceObjectWithTag", reinterpret_cast<const void*>(ObfDereferenceObject));

NTOS(ObOpenObjectByPointer, NTSTATUS, (u64 object, u32 attributes, u64, u32 access, u64 type, u8, u64* out)) {
    *out = 0;
    if (!has_type(object, type)) return st::OBJECT_TYPE_MISMATCH;
    return make_handle(current_process(), object, access, attributes, out);
}
NTOS(ObCreateObject, NTSTATUS, (u8, u64 type, const ObjectAttributes* attributes, u8, u64, u32 size, u32, u32, u64* out)) {
    if (type != composition_type) stop("an object of another type is created");
    if (attributes && attributes->name) stop("a composition object with a name is created");
    auto* b = new (gp<void>(win32k::shm_alloc(sizeof(Body) + size))) Body;
    b->cell = ke::new_composition_cell(b->address());  // with one reference
    Guard g;
    b->next = state().bodies;
    if (b->next) b->next->prev = b;
    state().bodies = b;
    *out = b->address();
    return st::SUCCESS;
}
NTOS(ObInsertObject, NTSTATUS, (u64 object, u64, u32 access, u32, u64*, u64* handle)) {
    NTSTATUS s = handle ? make_handle(current_process(), object, access, 0, handle) : st::SUCCESS;
    dereference(object);
    return s;
}
NTOS(ObCloseHandle, NTSTATUS, (u64 handle, u8)) { return close_handle(handle); }
NTOS(ZwClose, NTSTATUS, (u64 handle)) { return close_handle(handle); }
static const Import nt_close("NtClose", reinterpret_cast<const void*>(ZwClose));

NTOS(ObSetHandleAttributes, NTSTATUS, (u64 handle, const u8* flags, u8)) {  // {inherit, protect from close}
    return handles().set_attributes(handle, (flags[0] ? 2 : 0) | (flags[1] ? 1 : 0)) ? st::SUCCESS : st::INVALID_HANDLE;
}

static NTSTATUS duplicate(Cell* from, u64 handle, Cell* to, u64* out, u32 access, u32 attributes, u32 options) {
    constexpr u32 kCloseSource = 1, kSameAccess = 2;
    Cell* const before = std::exchange(t_attached, from);
    u64 object = 0;
    u32 had = 0;
    NTSTATUS s = look_up(handle, 0, object, had);
    if (nt_success(s)) {
        u64 made = 0;
        if (to) s = make_handle(to, object, options & kSameAccess ? had : access, attributes, &made);
        if (out) *out = made;
        if (options & kCloseSource) close_handle(handle);
        dereference(object);
    }
    t_attached = before;
    return s;
}
NTOS(ObDuplicateObject, NTSTATUS, (u64 from, u64 handle, u64 to, u64* out, u32 access, u32 attributes, u32 options, u8)) {
    return duplicate(cell_of(from), handle, to ? cell_of(to) : nullptr, out, access, attributes, options);
}
NTOS(ZwDuplicateObject, NTSTATUS, (u64 from, u64 handle, u64 to, u64* out, u32 access, u32 attributes, u32 options)) {
    u64 source = 0, target = 0;
    u32 ignored;
    NTSTATUS s = look_up(from, process_type, source, ignored);
    if (!nt_success(s)) return s;
    if (to) s = look_up(to, process_type, target, ignored);
    if (nt_success(s)) s = duplicate(cell_of(source), handle, target ? cell_of(target) : nullptr, out, access, attributes, options);
    dereference(source);
    if (target) dereference(target);
    return s;
}

// ---- events --------------------------------------------------------------------------------

namespace {

// A KEVENT in the driver's own memory.
struct KernelEvent {
    u8 type, pad, size, pad2;  // type 0: notification (manual reset), 1: synchronization
    std::atomic<u32> on;
    u64 list;                 // where NT keeps who waits. Nobody but these functions looks at it.
    std::atomic<u32> times;   // how often it was set: a set and a reset at once still release who waited. Waits are on this
    u32 pad3;
};
static_assert(sizeof(KernelEvent) == 0x18);

bool is_object(u64 at) { return gp<Cell>(at)->magic == Cell{}.magic; }
void futex_wake(std::atomic<u32>* w, int n) { syscall(SYS_futex, reinterpret_cast<u32*>(w), FUTEX_WAKE, n, nullptr, nullptr, 0); }

// The waits of this process's threads for such events: they are woken when it ends.
std::mutex g_waits_mu;
std::vector<std::atomic<u32>*> g_waits;
void end_waits() {
    {
        std::lock_guard lk(g_waits_mu);
        for (auto* w : g_waits) futex_wake(w, 0x7FFFFFFF);
    }
    std::lock_guard lk(wait_mutex());
    wake_waiters();
}

i32 set_event(u64 at, bool on) {
    std::lock_guard lk(wait_mutex());
    Cell* c = gp<Cell>(at);
    i32 before = c->state;
    std::static_pointer_cast<Event>(ke::proxy(c))->set(on);
    return before;
}

}  // namespace

NTOS(KeInitializeEvent, void, (KernelEvent* e, u32 type, u8 on)) {
    e->type = static_cast<u8>(type);
    e->pad = e->pad2 = 0;
    e->size = 6;
    e->on.store(on);
    e->list = 0;
    e->times.store(0);
}
NTOS(KeSetEvent, i32, (u64 at, i32, u8)) {
    if (is_object(at)) return set_event(at, true);
    auto* e = gp<KernelEvent>(at);
    i32 before = static_cast<i32>(e->on.exchange(1));
    e->times.fetch_add(1);
    futex_wake(&e->times, e->type ? 1 : 0x7FFFFFFF);
    return before;
}
NTOS(KeResetEvent, i32, (u64 at)) { return is_object(at) ? set_event(at, false) : static_cast<i32>(gp<KernelEvent>(at)->on.exchange(0)); }
NTOS(KeClearEvent, void, (u64 at)) { KeResetEvent(at); }

NTSTATUS wait_for_any(const std::vector<std::shared_ptr<Object>>& objects, bool gives_up, const i64* timeout) {
    std::chrono::steady_clock::time_point end;
    const bool limited = deadline_of(reinterpret_cast<u64>(timeout), end);
    std::unique_lock lk(wait_mutex());
    Waiter w;
    w.objects = &objects;
    w.returns = true;
    std::vector<u32> releases;  // of each when the wait began: a set and a reset at once release this wait too
    for (;;) {
        {
            ke::Guard one_step;  // looking and taking, for every process
            for (size_t i = 0; i < objects.size(); ++i) {
                if (!objects[i]->signaled(t_self) && (releases.empty() || objects[i]->releases() == releases[i])) continue;
                objects[i]->consume(t_self);
                return static_cast<NTSTATUS>(i);
            }
            if (releases.empty())
                for (auto& o : objects) releases.push_back(o->releases());
        }
        if (limited && std::chrono::steady_clock::now() >= end) return st::TIMEOUT;
        if (gives_up && process_ending()) return st::USER_APC;
        w.wait(lk, limited ? &end : nullptr);
    }
}

// The only caller waits for any of them, alertable. No APC is delivered here: the thread that does this, the window
// manager's for tokens, gets none.
NTOS(ZwWaitForMultipleObjects, NTSTATUS, (u32 count, const u64* which, u32 any, u8, const i64* timeout)) {
    if (!any) stop("a wait for all of %u objects", count);
    std::vector<std::shared_ptr<Object>> objects;
    for (u32 i = 0; i < count; ++i) {
        u64 object;
        u32 access;
        if (NTSTATUS s = look_up(which[i], 0, object, access); !nt_success(s)) return s;
        objects.push_back(ke::proxy(gp<Cell>(object)));
        dereference(object);
    }
    return wait_for_any(objects, true, timeout);
}

NTOS(KeWaitForSingleObject, NTSTATUS, (u64 at, u32, u8 mode, u8, const i64* timeout)) {
    [[maybe_unused]] static const bool once = (on_ending(end_waits), true);
    using Clock = std::chrono::steady_clock;
    Clock::time_point end;
    const bool limited = deadline_of(reinterpret_cast<u64>(timeout), end);
    // The driver gives up such a wait when the process ends if it is one in the program's name (UserMode), as on NT.
    if (is_object(at)) {
        return wait_for_any({ke::proxy(gp<Cell>(at))}, mode != 0, timeout);
    }
    auto* e = gp<KernelEvent>(at);
    if (e->type > 1) stop("a wait for something of the type %u", e->type);
    struct Listed {
        explicit Listed(std::atomic<u32>* w) : w(w) {
            std::lock_guard lk(g_waits_mu);
            g_waits.push_back(w);
        }
        ~Listed() {
            std::lock_guard lk(g_waits_mu);
            g_waits.erase(std::find(g_waits.begin(), g_waits.end(), w));
        }
        std::atomic<u32>* w;
    } listed(&e->times);
    const u32 began = e->times.load();
    for (;;) {
        u32 on = 1;
        const u32 times = e->times.load();
        if (e->type ? e->on.compare_exchange_strong(on, 0) : e->on.load() != 0 || times != began) return st::SUCCESS;
        i64 ns = 1000000000;  // and looks again, for the wake-up that comes just before the wait
        if (limited) ns = std::min<i64>(ns, std::chrono::nanoseconds(end - Clock::now()).count());
        if (ns <= 0) return st::TIMEOUT;
        Waiting unwinds(nullptr, Waiting::Return);
        if (mode && unwinds.ending()) return st::USER_APC;
        timespec left{static_cast<time_t>(ns / 1000000000), static_cast<long>(ns % 1000000000)};
        syscall(SYS_futex, reinterpret_cast<u32*>(&e->times), FUTEX_WAIT, times, &left, nullptr, 0);
    }
}

u64 new_event(bool notification) {
    auto e = std::make_shared<Event>(notification, false);
    std::lock_guard lk(wait_mutex());
    ke::share(e);
    u64 object = reinterpret_cast<u64>(e->cell);
    reference(object);
    return object;
}
NTOS(ZwCreateEvent, NTSTATUS, (u64* handle, u32 access, const ObjectAttributes* attributes, u32 type, u8 on)) {
    if (attributes && attributes->name) stop("an event with a name is created");
    u64 e = new_event(type == 0);
    if (on) set_event(e, true);
    NTSTATUS s = make_handle(current_process(), e, access, attributes ? attributes->attributes : 0, handle);
    dereference(e);
    return s;
}
// win32kmin.sys's: a handle of the kernel's to an event without a name (0x2E40 there).
NTOS(hUserCreateKernelEvent, u64, (u32 type, u8 on)) {
    ObjectAttributes attributes{};
    attributes.attributes = kKernelHandle;
    u64 handle = 0;
    ZwCreateEvent(&handle, 0x1F0003, &attributes, type, on);
    return handle;
}
void set_event(u64 object) { set_event(object, true); }
static NTSTATUS event_by_handle(u64 handle, bool on, i32* before) {
    u64 object;
    u32 access;
    if (NTSTATUS s = look_up(handle, event_type, object, access); !nt_success(s)) return s;
    i32 was = set_event(object, on);
    if (before) *before = was;
    dereference(object);
    return st::SUCCESS;
}
NTOS(ZwClearEvent, NTSTATUS, (u64 handle)) { return event_by_handle(handle, false, nullptr); }
NTOS(ZwResetEvent, NTSTATUS, (u64 handle, i32* before)) { return event_by_handle(handle, false, before); }
NTOS(ZwSetEvent, NTSTATUS, (u64 handle, i32* before)) { return event_by_handle(handle, true, before); }

// The only caller gives a swap chain back what its limit took for a frame.
NTOS(KeReleaseSemaphore, i32, (u64 at, i32, i32 more, u8)) {
    auto o = std::static_pointer_cast<Semaphore>(ke::proxy(cell_of(at)));
    std::lock_guard lk(wait_mutex());
    i32 before = 0;
    if (!o->add(more, &before)) logf("[dcomp] a semaphore is released more often than it can be: %d + %d", before, more);
    return before;
}

NTOS(ZwCreateSection, NTSTATUS, (u64* handle, u32 access, const ObjectAttributes* attributes, const u64* most, u32 protect, u32 kind, u64 file)) {
    if (file) stop("a section of a file is wanted");
    u64 object = new_section(*most, protect, kind);
    NTSTATUS s = make_handle(current_process(), object, access, attributes ? attributes->attributes : 0, handle);
    dereference(object);
    return s;
}

// ---- who, and when -------------------------------------------------------------------------

// The driver keeps a KTHREAD to compare it. It is the address of nothing, so that nobody can look into it.
NTOS(KeGetCurrentThread, u64, ()) { return 0x7E00000000000000ull | thread_id(); }
NTOS(PsGetCurrentThreadId, u64, ()) { return thread_id(); }
NTOS(PsGetThreadWin32Thread, u64, (u64)) { return 0; }
NTOS(PsGetCurrentThreadWin32Thread, u64, ()) { return 0; }
NTOS(PsGetCurrentProcess, u64, ()) { return reinterpret_cast<u64>(current_process()); }
NTOS(PsGetProcessWin32Process, u64, (u64 p)) {
    ProcessRecord* r = record_of(cell_of(p));
    return r ? r->win32 : 0;
}
NTOS(PsGetCurrentProcessWin32Process, u64, ()) { return PsGetProcessWin32Process(PsGetCurrentProcess()); }
NTOS(PsGetProcessId, u64, (u64 p)) { return cell_of(p)->pid; }
NTOS(PsGetCurrentProcessId, u64, ()) { return current_process()->pid; }
NTOS(PsGetProcessSequenceNumber, u64, (u64 p)) {
    ProcessRecord* r = record_of(cell_of(p));
    return r ? r->sequence : 0;
}
NTOS(PsGetCurrentProcessSessionId, u32, ()) { return process().session; }
NTOS(PsGetProcessSessionIdEx, u32, (u64)) { return process().session; }
NTOS(PsGetProcessSessionId, u32, (u64)) { return process().session; }
NTOS(PsIsSystemProcess, u8, (u64)) { return 0; }
NTOS(PsGetProcessExitProcessCalled, u8, (u64 p)) {
    ProcessRecord* r = record_of(cell_of(p));
    return r && r->over;
}
NTOS(PsLookupProcessByProcessId, NTSTATUS, (u64 pid, u64* out)) {
    ke::Guard g;
    for (Cell* c : ke::processes()) {
        if (c->pid != pid) continue;
        c->in_flight++;
        *out = reinterpret_cast<u64>(c);
        return st::SUCCESS;
    }
    return st::INVALID_CID;
}
NTOS(ZwOpenProcess, NTSTATUS, (u64* handle, u32 access, const ObjectAttributes* attributes, const u64* client)) {
    u64 object;
    if (NTSTATUS s = PsLookupProcessByProcessId(client[0], &object); !nt_success(s)) return s;
    NTSTATUS s = make_handle(current_process(), object, access, attributes ? attributes->attributes : 0, handle);
    dereference(object);
    return s;
}
// Its only use is the name of the program, for a record of how often a surface was drawn.
NTOS(ZwQueryInformationProcess, NTSTATUS, (u64 handle, u32 what, u64 out, u32 size, u32* need)) {
    if (what != 43 /* ProcessImageFileNameWin32 */) stop("the driver asks for the information %u of a process", what);
    u64 object;
    u32 ignored;
    if (NTSTATUS s = look_up(handle, process_type, object, ignored); !nt_success(s)) return s;
    std::u16string name = win32k::str(cell_of(object)->nt_path);
    dereference(object);
    if (name.starts_with(u"\\??\\")) name.erase(0, 4);
    const u32 bytes = static_cast<u32>(name.size() * 2), all = 16 + bytes + 2;
    if (need) *need = all;
    if (size < all) return st::INFO_LENGTH_MISMATCH;
    gp<u16>(out)[0] = static_cast<u16>(bytes);  // UNICODE_STRING
    gp<u16>(out)[1] = static_cast<u16>(bytes + 2);
    *gp<u64>(out + 8) = out + 16;
    std::memcpy(gp<void>(out + 16), name.c_str(), bytes + 2);
    return st::SUCCESS;
}
NTOS(KeStackAttachProcess, void, (u64 p, Cell** saved)) { *saved = std::exchange(t_attached, cell_of(p)); }
NTOS(KeUnstackDetachProcess, void, (Cell* const* saved)) { t_attached = *saved; }

NTOS(KeGetCurrentIrql, u8, ()) { return 0; }
NTOS(KeQueryPerformanceCounter, u64, (u64* frequency)) {
    if (frequency) *frequency = 10000000;
    return interrupt_time_100ns();
}
NTOS(KeDelayExecutionThread, NTSTATUS, (u8, u8, const i64* interval)) {
    std::chrono::steady_clock::time_point end;
    if (!deadline_of(reinterpret_cast<u64>(interval), end)) stop("a thread is to sleep for ever");
    i64 ns = std::max<i64>(0, std::chrono::nanoseconds(end - std::chrono::steady_clock::now()).count());
    timespec t{static_cast<time_t>(ns / 1000000000), static_cast<long>(ns % 1000000000)};
    nanosleep(&t, nullptr);
    return st::SUCCESS;
}
NTOS(KeBugCheckEx, void, (u32 code, u64 a, u64 b, u64 c, u64 d)) {
    stop("bug check 0x%x (%llx, %llx, %llx, %llx)", code, static_cast<unsigned long long>(a), static_cast<unsigned long long>(b),
         static_cast<unsigned long long>(c), static_cast<unsigned long long>(d));
}
NTOS(ZwAllocateLocallyUniqueId, NTSTATUS, (u64* out)) {
    *out = 0x10000 + ++state().sequence;
    return st::SUCCESS;
}

// The driver lets the caller's account, or their app container, open what they share. A token never leaves the
// call that asks for it, so its handle can be one of the process.
NTOS(ZwOpenProcessTokenEx, NTSTATUS, (u64 process_handle, u32 access, u32, u64* out)) {
    u64 object;
    u32 ignored;
    if (NTSTATUS s = look_up(process_handle, process_type, object, ignored); !nt_success(s)) return s;
    Cell* c = cell_of(object);
    std::shared_ptr<Object> token = c == process().cell ? process_token() : make_token(c->token);
    dereference(object);
    *out = handles().insert(token, access);
    return st::SUCCESS;
}
NTOS(ZwQueryInformationToken, NTSTATUS, (u64 handle, u32 what, u64 out, u32 size, u32* need)) {
    HandleEntry e;
    if (!handles().entry(handle, e) || e.obj->type != ObjType::Token) return st::INVALID_HANDLE;
    auto who = identity_of(*static_cast<Token*>(e.obj.get()));
    auto with_sid = [&](const Sid& s, u32 head) -> NTSTATUS {
        *need = head + s.size();
        if (size < *need) return st::BUFFER_TOO_SMALL;
        std::memset(gp<void>(out), 0, head);
        *gp<u64>(out) = out + head;
        s.write(out + head);
        return st::SUCCESS;
    };
    switch (what) {
        case 1: return with_sid(who->user, 16);  // TokenUser
        case 29:                                 // TokenIsAppContainer
            *need = 4;
            if (size < 4) return st::BUFFER_TOO_SMALL;
            *gp<u32>(out) = who->package ? 1 : 0;
            return st::SUCCESS;
        case 31:  // TokenAppContainerSid
            if (who->package) return with_sid(who->package, 8);
            *need = 8;
            if (size < 8) return st::BUFFER_TOO_SMALL;
            *gp<u64>(out) = 0;
            return st::SUCCESS;
    }
    stop("the driver asks for the information %u of a token", what);
}
// Has the token of an app container this capability? The phone's dwm.exe is in one too, and has ID_CAP_SCREENCAPTURE.
NTOS(RtlCapabilityCheck, NTSTATUS, (u64 handle, const UnicodeString* name, u8* has)) {
    HandleEntry e;
    *has = 0;
    if (!handles().entry(handle, e) || e.obj->type != ObjType::Token) return st::INVALID_HANDLE;
    auto who = identity_of(*static_cast<Token*>(e.obj.get()));
    std::u16string text(gp<char16_t>(name->Buffer), name->Length / 2u);
    const Sid sid = capability_sid(text);
    for (auto& c : who->capabilities)
        if (c.sid == sid && (c.attributes & kGroupEnabled)) *has = 1;
    if (!*has) PN_REFUSED("[dcomp] an app without the capability %s is refused", std::string(text.begin(), text.end()).c_str());
    return st::SUCCESS;
}

}  // namespace pn::dcomp
