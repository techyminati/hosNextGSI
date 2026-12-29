// I/O completion ports, wait completion packets, timers and worker factories:
// what the ntdll thread pool is built on.
//
// Anything that has to happen "later" (a waited-on object becoming signaled
// for a wait packet, a timer expiring, a worker factory needing another
// thread) is done by one host thread, the async thread. It sleeps on the
// global wait condition variable, so every signal state change wakes it.
#include <pthread.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <thread>
#include <vector>

#include "../boot.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../ke.hpp"
#include "../thread.hpp"
#include "../win32k/session.hpp"
#include "alpc.hpp"

namespace pn {

namespace {

using Clock = std::chrono::steady_clock;

struct Packet {
    u64 key = 0, apc = 0;
    u64 status = 0, information = 0;
    u64 tag = 0;  // nonzero: queued by a wait completion packet, so a cancel can take it back
};

struct WorkerFactory;

struct IoCompletion : Object {
    IoCompletion() : Object(ObjType::IoCompletion) {}
    std::deque<Packet> queue;
    std::weak_ptr<WorkerFactory> factory;
    u32 waiters = 0;  // threads blocked in a remove
    u64 window = 0;   // of a thread's message queue: hears of packets by a message
    bool told = false;  // it has, and has not looked yet
    bool waitable() const override { return true; }
    bool signaled(Thread*) const override { return !queue.empty(); }
};

struct WaitPacket : Object {
    WaitPacket() : Object(ObjType::WaitCompletionPacket) {}
    // Set while associated: when target becomes signaled, packet goes to port.
    std::shared_ptr<IoCompletion> port;
    std::shared_ptr<Object> target;
    u32 releases = 0;  // of the target, then
    Packet packet;
    std::weak_ptr<IoCompletion> queued_on;  // where the signaled packet went
    u64 tag = 0;
};

u64 next_tag() {  // wait_mutex() held
    static u64 n = 0;
    return ++n;
}

struct Timer : Object {
    explicit Timer(bool sync) : Object(ObjType::Timer), sync(sync) {}
    bool sync;  // synchronization timers reset when a wait is satisfied
    bool state = false;
    u32 times_due = 0;
    bool armed = false;
    bool listed = false;  // in async().timers
    Clock::time_point due;
    int64_t period_100ns = 0;
    u64 apc_routine = 0, apc_context = 0;
    std::weak_ptr<Thread> apc_thread;
    bool waitable() const override { return true; }
    bool signaled(Thread*) const override { return state; }
    void consume(Thread*) override {
        if (sync) state = false;
    }
    u32 releases() const override { return sync ? 0 : times_due; }
};

struct WorkerFactory : Object {
    WorkerFactory() : Object(ObjType::WorkerFactory) {}
    std::shared_ptr<IoCompletion> port;
    u64 start = 0, param = 0;
    u64 stack_reserve = 0, stack_commit = 0;
    u32 minimum = 0, maximum = 512;
    u32 total = 0;    // threads created
    u32 waiting = 0;  // threads blocked in NtWaitForWorkViaWorkerFactory
    u32 starting = 0; // created but not yet waiting
    u32 releases = 0; // NtReleaseWorkerFactoryWorker calls no worker has answered yet
    bool shutdown = false;
    NTSTATUS last_create = 0;
};

struct AsyncState {
    std::vector<std::weak_ptr<WaitPacket>> packets;
    std::vector<std::weak_ptr<Timer>> timers;
    std::vector<std::weak_ptr<WorkerFactory>> factories;
    std::vector<std::weak_ptr<IoCompletion>> queues;  // ports with a window
    bool started = false;
};

AsyncState& async() {  // guarded by wait_mutex()
    static AsyncState s;
    return s;
}

// How many threads a factory should get right now. Called with wait_mutex() held.
u32 workers_wanted(const WorkerFactory& f) {
    if (f.shutdown || !f.start) return 0;
    u32 have = f.total;
    if (have >= f.maximum) return 0;
    u32 want = 0;
    if (have < f.minimum) want = f.minimum - have;
    // Work is queued and nobody is free to take it.
    if ((!f.port->queue.empty() || f.releases) && f.waiting == 0 && f.starting == 0) want = std::max<u32>(want, 1);
    return std::min(want, f.maximum - have);
}

// One pass over everything pending. Called with wait_mutex() held. Returns the earliest timer due.
bool poll(Clock::time_point& next, std::vector<std::pair<std::shared_ptr<WorkerFactory>, u32>>& spawn,
          std::vector<u64>& tell) {
    auto& as = async();
    bool changed = false;
    bool has_next = false;
    auto now = Clock::now();
    // Timers first: an expiring timer may satisfy a wait packet below.
    for (size_t i = 0; i < as.timers.size();) {
        auto t = as.timers[i].lock();
        if (!t || !t->armed) {
            if (t) t->listed = false;
            as.timers[i] = as.timers.back();
            as.timers.pop_back();
            continue;
        }
        if (t->armed) {
            if (t->due <= now) {
                t->state = true;
                ++t->times_due;
                changed = true;
                wake_object(*t);
                if (t->apc_routine) {
                    if (auto th = t->apc_thread.lock()) {
                        // PTIMER_APC_ROUTINE(Context, LowTime, HighTime)
                        u64 ft = system_time_100ns();
                        th->apcs.push_back({t->apc_routine, t->apc_context, ft & 0xFFFFFFFF, ft >> 32});
                        wake_waiters();
                    }
                }
                if (t->period_100ns > 0) {
                    t->due += std::chrono::nanoseconds(t->period_100ns * 100);
                    if (t->due < now) t->due = now + std::chrono::nanoseconds(t->period_100ns * 100);
                } else {
                    t->armed = false;
                }
            }
            if (t->armed && (!has_next || t->due < next)) {
                next = t->due;
                has_next = true;
            }
        }
        ++i;
    }
    for (size_t i = 0; i < as.packets.size();) {
        auto p = as.packets[i].lock();
        if (!p || !p->port) {
            as.packets[i] = as.packets.back();
            as.packets.pop_back();
            continue;
        }
        ke::Guard g(p->target->cell != nullptr);
        if (p->target->signaled(nullptr) || p->target->releases() != p->releases) {
            p->target->consume(nullptr);
            p->tag = p->packet.tag = next_tag();
            p->queued_on = p->port;
            p->port->queue.push_back(p->packet);
            wake_port(*p->port);
            p->port.reset();
            p->target.reset();
            changed = true;
            as.packets[i] = as.packets.back();
            as.packets.pop_back();
            continue;
        }
        ++i;
    }
    for (size_t i = 0; i < as.factories.size();) {
        auto f = as.factories[i].lock();
        if (!f) {
            as.factories[i] = as.factories.back();
            as.factories.pop_back();
            continue;
        }
        if (u32 n = workers_wanted(*f)) {
            f->total += n;
            f->starting += n;
            spawn.emplace_back(f, n);
        }
        ++i;
    }
    std::erase_if(as.queues, [](auto& q) { return q.expired(); });
    for (auto& weak : as.queues) {
        auto q = weak.lock();
        if (!q || q->told || q->queue.empty()) continue;
        q->told = true;
        tell.push_back(q->window);
    }
    return changed;
}

void* async_main(void*) {
    std::unique_lock lk(wait_mutex());
    for (;;) {
        Clock::time_point next;
        std::vector<std::pair<std::shared_ptr<WorkerFactory>, u32>> spawn;
        std::vector<u64> tell;
        bool changed = poll(next, spawn, tell);
        if (!tell.empty()) {
            lk.unlock();
            for (u64 window : tell) win32k::post_dispatch(window);
            lk.lock();
            changed = true;
        }
        if (!spawn.empty()) {
            lk.unlock();
            for (auto& [f, n] : spawn) {
                for (u32 k = 0; k < n; ++k) {
                    std::shared_ptr<Thread> th;
                    NTSTATUS s = create_thread(f->start, f->param, false, f->stack_reserve, f->stack_commit, th);
                    if (!nt_success(s)) {
                        std::lock_guard g(wait_mutex());
                        f->total--;
                        f->starting--;
                        f->last_create = s;
                    }
                }
            }
            lk.lock();
            continue;
        }
        // Wait for any signal change, or for the next timer. Not "changed" ourselves: re-poll at once.
        if (changed) continue;
        Clock::time_point earliest = Clock::now() + std::chrono::seconds(1);
        if (Clock::time_point n = next; n.time_since_epoch().count() && n < earliest) earliest = n;
        async_cv().wait_until(lk, earliest);
    }
}

// Called with wait_mutex() held whenever something new needs watching.
void kick() {
    auto& as = async();
    if (!as.started) {
        as.started = true;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_t t;
        if (pthread_create(&t, &attr, async_main, nullptr) != 0) fatal("cannot start the async thread");
        pthread_attr_destroy(&attr);
    }
    async_cv().notify_all();
}

std::shared_ptr<IoCompletion> port_of(u64 h, NTSTATUS& s) { return ref_as<IoCompletion>(h, ObjType::IoCompletion, s); }

template <typename T>
NTSTATUS publish(Call& c, u64 handle_out, u32 access, u64 attrs, std::shared_ptr<T> obj) {
    std::u16string path;
    NTSTATUS s = new_object_path(attrs, path);
    if (!nt_success(s)) return s;
    std::shared_ptr<Object> o = obj;
    NTSTATUS result = st::SUCCESS;
    if (!path.empty()) {
        std::shared_ptr<Object> existing;
        if (!Namespace::get().insert(path, obj, existing)) {
            if (!(gp<ObjectAttributes>(attrs)->Attributes & OBJ_OPENIF)) return st::OBJECT_NAME_COLLISION;
            if (existing->type != obj->type) return st::OBJECT_TYPE_MISMATCH;
            o = existing;
            result = st::OBJECT_NAME_EXISTS;
        }
    }
    *gp<u64>(handle_out) = handles().insert(o, access);
    (void)c;
    return result;
}

// Takes up to `max` packets from a port, blocking as the timeout says. Writes FILE_IO_COMPLETION_INFORMATION
// {KeyContext, ApcContext, IoStatusBlock{Status, Information}} entries.
NTSTATUS remove_packets(Call& c, IoCompletion& port, u64 out, u32 max, u32* got, u64 timeout_ptr, bool alertable,
                        WorkerFactory* factory) {
    Clock::time_point deadline;
    bool timed = deadline_of(timeout_ptr, deadline);
    std::unique_lock lk(wait_mutex());
    if (factory) {
        factory->waiting++;
    }
    port.waiters++;
    Waiter waiter;
    waiter.port = &port;
    NTSTATUS result = st::SUCCESS;
    for (;;) {
        if (!port.queue.empty()) {
            u32 n = 0;
            while (n < max && !port.queue.empty()) {
                Packet p = port.queue.front();
                port.queue.pop_front();
                u64 e = out + 0x20ull * n;
                *gp<u64>(e) = p.key;
                *gp<u64>(e + 8) = p.apc;
                *gp<u64>(e + 16) = p.status;
                *gp<u64>(e + 24) = p.information;
                PN_TRACE("    packet key %llx apc %llx status %llx information %llx", (unsigned long long)p.key, (unsigned long long)p.apc,
                         (unsigned long long)p.status, (unsigned long long)p.information);
                ++n;
            }
            *got = n;
            break;
        }
        if (factory && factory->releases) {
            // The pool takes a packet with no key as "look in your own queue".
            factory->releases--;
            std::memset(gp<void>(out), 0, 0x20);
            *got = 1;
            break;
        }
        if (c.th && c.th->ending) {
            result = st::THREAD_IS_TERMINATING;
            break;
        }
        if (factory && factory->shutdown) {
            result = 0x80;  // STATUS_ABANDONED: the worker ends
            break;
        }
        if (alertable && c.th && !c.th->apcs.empty()) {
            port.waiters--;
            if (factory) factory->waiting--;
            waiter.leave();
            lk.unlock();
            if (deliver_apc(c.uc, st::USER_APC)) c.replaced = true;
            return st::USER_APC;
        }
        if (timed) {
            if (Clock::now() >= deadline) {
                result = st::TIMEOUT;
                break;
            }
            waiter.wait(lk, &deadline);
        } else {
            waiter.wait(lk);
        }
    }
    port.waiters--;
    if (factory && !--factory->waiting && (factory->releases || !port.queue.empty())) kick();  // more work, and nobody left for it
    return result;
}

void post(IoCompletion& port, const Packet& p) {  // wait_mutex() held
    port.queue.push_back(p);
    wake_port(port);
    if (auto f = port.factory.lock(); f && !f->waiting) kick();
}

}  // namespace

bool async_shared() {
    for (auto& weak : async().packets)
        if (auto p = weak.lock(); p && p->port && p->target && p->target->shared()) return true;
    return false;
}

void iocp_post(Object* port, u64 key, u64 apc, u64 status, u64 information) {
    post(*static_cast<IoCompletion*>(port), {key, apc, status, information});
}

void iocp_forget(Object* port, u64 key) {
    std::erase_if(static_cast<IoCompletion*>(port)->queue, [&](const Packet& p) { return p.key == key && !p.tag; });
}

// ---- I/O completion ports ------------------------------------------------------------------

NTSYS(NtCreateIoCompletion) {
    // (IoCompletionHandle, DesiredAccess, ObjectAttributes, NumberOfConcurrentThreads)
    return publish(c, c.arg(0), c.arg32(1), c.arg(2), std::make_shared<IoCompletion>());
}

// CoreMessaging runs its work on a thread that also has windows. The thread's message queue gets a
// completion port; when packets arrive there, a window of CoreMessaging's gets a message to look.
//
// NtUserInitThreadCoreMessagingIocp2(window, key*) -> the port
NTSYS(NtUserInitThreadCoreMessagingIocp2) {
    auto port = std::make_shared<IoCompletion>();
    port->window = c.arg(0);
    if (c.arg(1)) *gp<u32>(c.arg(1)) = 0;
    u64 h = handles().insert(port, 0x1F0003);
    std::lock_guard lk(wait_mutex());
    async().queues.push_back(port);
    kick();
    return h;
}

// NtUserDrainThreadCoreMessagingCompletions2(window): it has heard. The packets carry nothing.
NTSYS(NtUserDrainThreadCoreMessagingCompletions2) {
    std::lock_guard lk(wait_mutex());
    for (auto& weak : async().queues)
        if (auto q = weak.lock(); q && q->window == c.arg(0)) {
            q->queue.clear();
            q->told = false;
        }
    return 1;
}

// NtUserScheduleDispatchNotification(window): its owner has work for when no input is left. 2: it
// should set itself a timer, whose messages come last.
NTSYS(NtUserScheduleDispatchNotification) { return 2; }

NTSYS(NtOpenIoCompletion) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    auto o = Namespace::get().lookup(path);
    if (!o) return 0xC0000034;
    if (o->type != ObjType::IoCompletion) return st::OBJECT_TYPE_MISMATCH;
    *gp<u64>(c.arg(0)) = handles().insert(o, c.arg32(1));
    return st::SUCCESS;
}

NTSYS(NtSetIoCompletion) {
    // (IoCompletionHandle, KeyContext, ApcContext, IoStatus, IoStatusInformation)
    NTSTATUS s;
    auto port = port_of(c.arg(0), s);
    if (!port) return s;
    std::lock_guard lk(wait_mutex());
    post(*port, {c.arg(1), c.arg(2), c.arg32(3), c.arg(4)});
    return st::SUCCESS;
}

NTSYS(NtSetIoCompletionEx) {
    // (IoCompletionHandle, IoCompletionPacketHandle, KeyContext, ApcContext, IoStatus, IoStatusInformation)
    NTSTATUS s;
    auto port = port_of(c.arg(0), s);
    if (!port) return s;
    std::lock_guard lk(wait_mutex());
    post(*port, {c.arg(2), c.arg(3), c.arg32(4), c.arg(5)});
    return st::SUCCESS;
}

NTSYS(NtRemoveIoCompletion) {
    // (IoCompletionHandle, *KeyContext, *ApcContext, IoStatusBlock, Timeout)
    NTSTATUS s;
    auto port = port_of(c.arg(0), s);
    if (!port) return s;
    u8 entry[0x20];
    u32 got = 0;
    // Remove into a host buffer, then copy the pieces out.
    s = remove_packets(c, *port, reinterpret_cast<u64>(entry), 1, &got, c.arg(4), false, nullptr);
    if (s != st::SUCCESS) return s;
    *gp<u64>(c.arg(1)) = *reinterpret_cast<u64*>(entry);
    *gp<u64>(c.arg(2)) = *reinterpret_cast<u64*>(entry + 8);
    *gp<u64>(c.arg(3)) = *reinterpret_cast<u64*>(entry + 16);
    *gp<u64>(c.arg(3) + 8) = *reinterpret_cast<u64*>(entry + 24);
    return st::SUCCESS;
}

NTSYS(NtRemoveIoCompletionEx) {
    // (IoCompletionHandle, IoCompletionInformation, Count, NumEntriesRemoved, Timeout, Alertable)
    NTSTATUS s;
    auto port = port_of(c.arg(0), s);
    if (!port) return s;
    u32 got = 0;
    s = remove_packets(c, *port, c.arg(1), std::max<u32>(1, c.arg32(2)), &got, c.arg(4), c.flag(5), nullptr);
    if (s == st::SUCCESS && c.arg(3)) *gp<u32>(c.arg(3)) = got;
    return s;
}

NTSYS(NtQueryIoCompletion) {
    // (IoCompletionHandle, Class, Information, Length, ResultLength): class 0 is the queue depth.
    NTSTATUS s;
    auto port = port_of(c.arg(0), s);
    if (!port) return s;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 4) return st::INFO_LENGTH_MISMATCH;
    std::lock_guard lk(wait_mutex());
    *gp<u32>(c.arg(2)) = static_cast<u32>(port->queue.size());
    if (c.arg(4)) *gp<u32>(c.arg(4)) = 4;
    return st::SUCCESS;
}

NTSYS(NtAllocateReserveObject) {
    // (MemoryReserveHandle, ObjectAttributes, Type): a placeholder object is enough.
    *gp<u64>(c.arg(0)) = handles().insert(std::make_shared<Generic>(ObjType::Other), 0xF0003);
    return st::SUCCESS;
}

// ---- wait completion packets ---------------------------------------------------------------

NTSYS(NtCreateWaitCompletionPacket) {
    // (WaitCompletionPacketHandle, DesiredAccess, ObjectAttributes)
    return publish(c, c.arg(0), c.arg32(1), c.arg(2), std::make_shared<WaitPacket>());
}

NTSYS(NtAssociateWaitCompletionPacket) {
    // (WaitCompletionPacketHandle, IoCompletionHandle, TargetObjectHandle, KeyContext, ApcContext, IoStatus,
    //  IoStatusInformation, AlreadySignaled)
    NTSTATUS s;
    auto o = handles().get(c.arg(0));
    if (!o || o->type != ObjType::WaitCompletionPacket) return st::INVALID_HANDLE;
    auto wp = std::static_pointer_cast<WaitPacket>(o);
    auto port = port_of(c.arg(1), s);
    if (!port) return s;
    std::shared_ptr<Object> target;
    if (c.arg(2) == kCurrentProcess) target = process_ref();
    else target = handles().get(c.arg(2));
    if (!target) return st::INVALID_HANDLE;
    if (!target->waitable()) return st::OBJECT_TYPE_MISMATCH;
    u64 already = c.arg(7);
    std::lock_guard lk(wait_mutex());
    if (wp->port) return 0xC0000043;  // STATUS_SHARING_VIOLATION-like: already associated
    wp->packet = {c.arg(3), c.arg(4), c.arg32(5), c.arg(6)};
    ke::Guard g(target->cell != nullptr);
    if (target->signaled(nullptr)) {
        target->consume(nullptr);
        // The packet is queued either way; AlreadySignaled only tells.
        if (already) *gp<u8>(already) = 1;
        wp->tag = wp->packet.tag = next_tag();
        wp->queued_on = port;
        post(*port, wp->packet);
        return st::SUCCESS;
    }
    if (already) *gp<u8>(already) = 0;
    wp->port = port;
    wp->target = target;
    wp->releases = target->releases();
    target->watched = true;
    async().packets.push_back(wp);
    kick();
    return st::SUCCESS;
}

NTSYS(NtCancelWaitCompletionPacket) {
    // (WaitCompletionPacketHandle, RemoveSignaledPacket)
    auto o = handles().get(c.arg(0));
    if (!o || o->type != ObjType::WaitCompletionPacket) return st::INVALID_HANDLE;
    auto* wp = static_cast<WaitPacket*>(o.get());
    bool remove_signaled = c.flag(1);
    std::lock_guard lk(wait_mutex());
    if (wp->port) {  // still waiting: cancelled before the signal
        wp->port.reset();
        wp->target.reset();
        return st::SUCCESS;
    }
    if (auto q = wp->queued_on.lock(); q && wp->tag) {
        auto it = std::find_if(q->queue.begin(), q->queue.end(), [&](const Packet& p) { return p.tag == wp->tag; });
        if (it != q->queue.end()) {
            if (!remove_signaled) return st::PENDING;  // signaled, packet still queued
            q->queue.erase(it);
            wp->queued_on.reset();
            return st::SUCCESS;
        }
    }
    return 0xC0000120;  // STATUS_CANCELLED: already delivered
}

// ---- timers --------------------------------------------------------------------------------

static NTSTATUS arm(Call& c, Timer& t, u64 due_ptr, int64_t period_100ns, u64 apc, u64 apc_ctx, u64 prev_state) {
    std::lock_guard lk(wait_mutex());
    if (prev_state) *gp<u8>(prev_state) = t.state;
    t.state = false;
    t.armed = true;
    Clock::time_point due;
    deadline_of(due_ptr, due);
    t.due = due;
    t.period_100ns = period_100ns;
    t.apc_routine = apc;
    t.apc_context = apc_ctx;
    if (apc && c.th) t.apc_thread = find_thread(c.th->tid);
    if (!t.listed) {
        t.listed = true;
        async().timers.push_back(std::static_pointer_cast<Timer>(t.shared_from_this()));
    }
    kick();
    return st::SUCCESS;
}

NTSYS(NtCreateTimer) {
    // (TimerHandle, DesiredAccess, ObjectAttributes, TimerType: 0 notification, 1 synchronization)
    return publish(c, c.arg(0), c.arg32(1), c.arg(2), std::make_shared<Timer>(c.arg32(3) == 1));
}

NTSYS(NtOpenTimer) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    auto o = Namespace::get().lookup(path);
    if (!o) return 0xC0000034;
    if (o->type != ObjType::Timer) return st::OBJECT_TYPE_MISMATCH;
    *gp<u64>(c.arg(0)) = handles().insert(o, c.arg32(1));
    return st::SUCCESS;
}

NTSYS(NtSetTimer) {
    // (TimerHandle, DueTime, TimerApcRoutine, TimerContext, ResumeTimer, Period (ms), PreviousState)
    NTSTATUS s;
    auto t = ref_as<Timer>(c.arg(0), ObjType::Timer, s);
    if (!t) return s;
    return arm(c, *t, c.arg(1), static_cast<int64_t>(c.arg32(5)) * 10000, c.arg(2), c.arg(3), c.arg(6));
}

NTSYS(NtSetTimerEx) {
    // (TimerHandle, Class 0, TIMER_SET_COALESCABLE_TIMER_INFO {DueTime, ApcRoutine, ApcContext,
    //  WakeContext, Period (ms), TolerableDelay, PreviousState}, Length)
    NTSTATUS s;
    auto t = ref_as<Timer>(c.arg(0), ObjType::Timer, s);
    if (!t) return s;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 0x30) return st::INFO_LENGTH_MISMATCH;
    u64 p = c.arg(2);
    return arm(c, *t, p, static_cast<int64_t>(*gp<u32>(p + 0x20)) * 10000, *gp<u64>(p + 8), *gp<u64>(p + 0x10), *gp<u64>(p + 0x28));
}

NTSYS(NtCancelTimer) {
    NTSTATUS s;
    auto t = ref_as<Timer>(c.arg(0), ObjType::Timer, s);
    if (!t) return s;
    std::lock_guard lk(wait_mutex());
    if (c.arg(1)) *gp<u8>(c.arg(1)) = t->state;
    t->armed = false;
    return st::SUCCESS;
}

NTSYS(NtCreateTimer2) {
    // (TimerHandle, Reserved, ObjectAttributes, Attributes, DesiredAccess)
    // Attributes: TIMER2 flags; bit 31 asks for a notification timer in the observed callers.
    u32 attrs = c.arg32(3);
    PN_TRACE("    timer2 attributes %x", attrs);
    return publish(c, c.arg(0), c.arg32(4), c.arg(2), std::make_shared<Timer>(!(attrs & 0x80000000u)));
}

NTSYS(NtSetTimer2) {
    // (TimerHandle, DueTime, Period (100 ns, optional), Parameters)
    NTSTATUS s;
    auto t = ref_as<Timer>(c.arg(0), ObjType::Timer, s);
    if (!t) return s;
    int64_t period = c.arg(2) ? *gp<int64_t>(c.arg(2)) : 0;
    PN_TRACE("    timer2 due %lld period %lld (system time %llu)", (long long)(c.arg(1) ? *gp<int64_t>(c.arg(1)) : 0),
             (long long)period, (unsigned long long)system_time_100ns());
    return arm(c, *t, c.arg(1), period, 0, 0, 0);
}

NTSYS(NtCancelTimer2) {
    NTSTATUS s;
    auto t = ref_as<Timer>(c.arg(0), ObjType::Timer, s);
    if (!t) return s;
    std::lock_guard lk(wait_mutex());
    t->armed = false;
    return st::SUCCESS;
}

// Timers that may wake a phone in standby, for the brokers and the power service. Here they are like any other.
NTSYS(NtCreateIRTimer) {
    // (TimerHandle, u32* Id: who it is for, 1 to 19, and which of theirs in the high word, DesiredAccess)
    if (!c.arg(0) || !c.arg(1)) return st::INVALID_PARAMETER;
    const u32 whose = *gp<u32>(c.arg(1)) & 0xFFFF;
    if (!whose || whose > 19) return st::INVALID_PARAMETER;
    return publish(c, c.arg(0), c.arg32(2), 0, std::make_shared<Timer>(true));
}

NTSYS(NtSetIRTimer) {
    // (TimerHandle, DueTime; none: not any more)
    NTSTATUS s;
    auto t = ref_as<Timer>(c.arg(0), ObjType::Timer, s);
    if (!t) return s;
    if (c.arg(1)) return arm(c, *t, c.arg(1), 0, 0, 0, 0);
    std::lock_guard lk(wait_mutex());
    t->armed = false;
    return st::SUCCESS;
}

NTSYS(NtQueryTimer) {
    // (TimerHandle, Class 0, TIMER_BASIC_INFORMATION {RemainingTime, TimerState}, Length, ReturnLength)
    NTSTATUS s;
    auto t = ref_as<Timer>(c.arg(0), ObjType::Timer, s);
    if (!t) return s;
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) < 0x10) return st::INFO_LENGTH_MISMATCH;
    std::lock_guard lk(wait_mutex());
    int64_t left = 0;
    if (t->armed) left = std::chrono::duration_cast<std::chrono::nanoseconds>(t->due - Clock::now()).count() / 100;
    *gp<int64_t>(c.arg(2)) = std::max<int64_t>(0, left);
    *gp<u8>(c.arg(2) + 8) = t->state;
    if (c.arg(4)) *gp<u32>(c.arg(4)) = 0x10;
    return st::SUCCESS;
}

// ---- worker factories ----------------------------------------------------------------------

NTSYS(NtCreateWorkerFactory) {
    // (WorkerFactoryHandle, DesiredAccess, ObjectAttributes, CompletionPortHandle, WorkerProcessHandle,
    //  StartRoutine, StartParameter, MaxThreadCount, StackReserve, StackCommit)
    NTSTATUS s;
    auto port = port_of(c.arg(3), s);
    if (!port) return s;
    auto f = std::make_shared<WorkerFactory>();
    f->port = port;
    f->start = c.arg(5);
    f->param = c.arg(6);
    if (u32 m = c.arg32(7)) f->maximum = m;
    f->stack_reserve = c.arg(8);
    f->stack_commit = c.arg(9);
    {
        std::lock_guard lk(wait_mutex());
        port->factory = f;
        async().factories.push_back(f);
    }
    *gp<u64>(c.arg(0)) = handles().insert(f, c.arg32(1));
    return st::SUCCESS;
}

static std::shared_ptr<WorkerFactory> factory_of(u64 h, NTSTATUS& s) {
    return ref_as<WorkerFactory>(h, ObjType::WorkerFactory, s);
}

NTSYS(NtSetInformationWorkerFactory) {
    // (WorkerFactoryHandle, Class, Information, Length)
    NTSTATUS s;
    auto f = factory_of(c.arg(0), s);
    if (!f) return s;
    u32 cls = c.arg32(1);
    u32 v = c.arg32(3) >= 4 ? *gp<u32>(c.arg(2)) : 0;
    std::lock_guard lk(wait_mutex());
    switch (cls) {
        case 4:  // WorkerFactoryThreadMinimum
            f->minimum = v;
            if (f->maximum < v) f->maximum = v;
            kick();
            break;
        case 5:  // WorkerFactoryThreadMaximum
            f->maximum = std::max<u32>(v, 1);
            break;
        case 10:  // WorkerFactoryStackInformation {reserve, commit}
            if (c.arg32(3) != 16) return st::INFO_LENGTH_MISMATCH;
            f->stack_reserve = gp<u64>(c.arg(2))[0];
            f->stack_commit = gp<u64>(c.arg(2))[1];
            break;
        // The rest is for how many threads there are, and when they go: here there is one more as soon as work waits
        // and none is free, up to the maximum, whatever the others do.
        case 2:   // WorkerFactoryIdleTimeout
        case 3:   // WorkerFactoryBindingCount: files and the like whose completions come here
        case 9:   // WorkerFactoryCallbackType: that the one that runs may take long
        case 11:  // WorkerFactoryThreadBasePriority
        case 13:  // WorkerFactoryFlags
        case 14:  // WorkerFactoryThreadSoftMaximum
            PN_TRACE("    worker factory class %u = %x", cls, v);
            break;
        default: return refuse_class("NtSetInformationWorkerFactory", cls, c.arg32(3));
    }
    return st::SUCCESS;
}

NTSYS(NtQueryInformationWorkerFactory) {
    // (WorkerFactoryHandle, Class, Information, Length, ReturnLength): class 7 is the basic information.
    NTSTATUS s;
    auto f = factory_of(c.arg(0), s);
    if (!f) return s;
    if (c.arg32(1) != 7) {
        PN_REFUSED("[worker] NtQueryInformationWorkerFactory class %u not supported", c.arg32(1));
        return st::INVALID_INFO_CLASS;
    }
    constexpr u32 n = 0x78;
    if (c.arg32(3) < n) return st::INFO_LENGTH_MISMATCH;
    u64 b = c.arg(2);
    std::memset(gp<void>(b), 0, n);
    std::lock_guard lk(wait_mutex());
    *gp<u8>(b + 0x1B) = 1;  // MayCreate
    *gp<u8>(b + 0x1E) = f->shutdown;
    *gp<u32>(b + 0x24) = f->minimum;
    *gp<u32>(b + 0x28) = f->maximum;
    *gp<u32>(b + 0x2C) = f->starting;
    *gp<u32>(b + 0x30) = f->waiting;
    *gp<u32>(b + 0x34) = f->total;
    *gp<u64>(b + 0x48) = f->start;
    *gp<u64>(b + 0x50) = f->param;
    *gp<u64>(b + 0x58) = process().pid;
    *gp<u64>(b + 0x60) = f->stack_reserve;
    *gp<u64>(b + 0x68) = f->stack_commit;
    *gp<u32>(b + 0x70) = f->last_create;
    if (c.arg(4)) *gp<u32>(c.arg(4)) = n;
    return st::SUCCESS;
}

NTSYS(NtWaitForWorkViaWorkerFactory) {
    // (WorkerFactoryHandle, MiniPackets, Count, PacketsReturned, DeferredWork)
    NTSTATUS s;
    auto f = factory_of(c.arg(0), s);
    if (!f) return s;
    alpc_deferred(c.arg(4));
    u32 got = 0;
    s = remove_packets(c, *f->port, c.arg(1), std::max<u32>(1, c.arg32(2)), &got, 0, false, f.get());
    if (c.arg(3)) *gp<u32>(c.arg(3)) = got;
    return s;
}

// A new worker reports; after a shutdown it is told to end.
NTSYS(NtWorkerFactoryWorkerReady) {
    NTSTATUS s;
    auto f = factory_of(c.arg(0), s);
    if (!f) return s;
    std::lock_guard lk(wait_mutex());
    if (f->shutdown) return 0xC0000184;  // STATUS_INVALID_DEVICE_STATE
    if (f->starting) f->starting--;
    return st::SUCCESS;
}

NTSYS(NtReleaseWorkerFactoryWorker) {
    // The pool put work in its own queue, in user mode: one worker has to come out of its
    // wait to look, or be created.
    NTSTATUS s;
    auto f = factory_of(c.arg(0), s);
    if (!f) return s;
    std::lock_guard lk(wait_mutex());
    f->releases++;
    if (f->waiting) wake_port(*f->port);
    else kick();
    return st::SUCCESS;
}

NTSYS(NtShutdownWorkerFactory) {
    NTSTATUS s;
    auto f = factory_of(c.arg(0), s);
    if (!f) return s;
    std::lock_guard lk(wait_mutex());
    if (f->shutdown) return st::SUCCESS;
    f->shutdown = true;
    // The count is that of the pool's references: workers that run have added themselves.
    if (c.arg(1)) __atomic_fetch_add(gp<int32_t>(c.arg(1)), static_cast<int32_t>(f->starting), __ATOMIC_ACQ_REL);
    wake_waiters();
    return st::SUCCESS;
}

// NtOpenSession(SessionHandle, DesiredAccess, ObjectAttributes): \KernelObjects\Session<n>
NTSYS(NtOpenSession) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    if (path != u"\\KernelObjects\\Session0" && path != u"\\KernelObjects\\Session1") return st::OBJECT_NAME_NOT_FOUND;
    *gp<u64>(c.arg(0)) = handles().insert(std::make_shared<Generic>(ObjType::Other), 0xF0003);
    return st::SUCCESS;
}

// Tells drivers and power management who is at the console. There is nobody to tell.
NTSYS(NtNotifyChangeSession) {
    HandleEntry e;
    return handles().entry(c.arg(0), e) ? st::SUCCESS : st::INVALID_HANDLE;
}

}  // namespace pn
