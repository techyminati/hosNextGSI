// Handles, synchronization objects and waits.
#include <sched.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <optional>

#include "../boot.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "alpc.hpp"
#include "protection.hpp"
#include "security.hpp"
#include "token.hpp"
#include "../win32k/session.hpp"
#include "../owner.hpp"
#include "accounts.hpp"

namespace pn {

// ---- object names ---------------------------------------------------------------------------

// All programs are in one session, so its BaseNamedObjects and the global one are the same
// directory, and Global\\, Local\\ and Session\\n\\ in front of a name change nothing.
// An app container has a directory of its own, where Global\\ and Session\\n\\ lead out to the common one.
static void simplify(std::u16string& p) {
    static const std::u16string own = u"\\SESSIONS\\1\\BASENAMEDOBJECTS", base = u"\\BASENAMEDOBJECTS",
                                apps = u"\\APPCONTAINERNAMEDOBJECTS\\",
                                bno_ac = u"\\BASENAMEDOBJECTS\\APPCONTAINERNAMEDOBJECTS";
    std::u16string up = upcase(p);
    // On Windows, \Sessions\<n>\BaseNamedObjects\AppContainerNamedObjects is a symlink to \Sessions\<n>\AppContainerNamedObjects.
    if (up.compare(0, own.size(), own) == 0) {
        p.erase(0, 11);  // "\\Sessions\\1"
        up.erase(0, 11);
    }
    if (up.compare(0, base.size() + 1, base + u"\\") == 0) {
        for (;;) {
            size_t at = base.size() + 1, n = 0;
            if (up.compare(at, 7, u"GLOBAL\\") == 0) n = 7;
            else if (up.compare(at, 6, u"LOCAL\\") == 0) n = 6;
            else if (up.compare(at, 8, u"SESSION\\") == 0) {
                size_t e = up.find(u'\\', at + 8);
                if (e != std::u16string::npos) n = e + 1 - at;
            }
            if (!n) break;
            p.erase(at, n);
            up.erase(at, n);
        }
        if (up.compare(0, bno_ac.size(), bno_ac) == 0 && (up.size() == bno_ac.size() || up[bno_ac.size()] == u'\\')) {
            std::u16string sess = u"\\Sessions\\" + widen(std::to_string(owner().session));
            p.replace(0, base.size(), sess);
            up = upcase(p);
        }
    }
    if (size_t at = up.find(apps); at != std::u16string::npos && up.compare(0, 10, u"\\SESSIONS\\") == 0) {
        at = up.find(u'\\', at + apps.size());
        if (at++ == std::u16string::npos) return;
        while (up.compare(at, 6, u"LOCAL\\") == 0) p.erase(at, 6), up.erase(at, 6);
        if (up.compare(at, 7, u"GLOBAL\\") != 0 && up.compare(at, 8, u"SESSION\\") != 0) return;
        p = u"\\BaseNamedObjects\\" + p.substr(at);
        up = upcase(p);
        for (;;) {
            size_t b = base.size() + 1, n = 0;
            if (up.compare(b, 7, u"GLOBAL\\") == 0) n = 7;
            else if (up.compare(b, 6, u"LOCAL\\") == 0) n = 6;
            else if (up.compare(b, 8, u"SESSION\\") == 0) {
                size_t e = up.find(u'\\', b + 8);
                if (e != std::u16string::npos) n = e + 1 - b;
            }
            if (!n) return;
            p.erase(b, n);
            up.erase(b, n);
        }
    }
}

static NTSTATUS object_path_raw(u64 attrs, std::u16string& out);
NTSTATUS object_path(u64 attrs, std::u16string& out) {
    NTSTATUS s = object_path_raw(attrs, out);
    if (nt_success(s)) simplify(out);
    return s;
}

NTSTATUS new_object_path(u64 attrs, std::u16string& out) {
    // As ntoskrnl does it (15254: ObCreateObjectEx and what it calls). CreateEvent(L"") comes with \BaseNamedObjects as its
    // directory and makes an unnamed object; who opens such a name means the directory itself.
    auto& as = AddressSpace::get();
    out.clear();
    if (!attrs || !as.readable(attrs, sizeof(ObjectAttributes))) return object_path(attrs, out);
    auto* oa = gp<ObjectAttributes>(attrs);
    if (oa->ObjectName && as.readable(oa->ObjectName, sizeof(UnicodeString)) && !gp<UnicodeString>(oa->ObjectName)->Length) return st::SUCCESS;
    return object_path(attrs, out);
}

static NTSTATUS object_path_raw(u64 attrs, std::u16string& out) {
    out.clear();
    if (!attrs) return st::SUCCESS;
    auto& as = AddressSpace::get();
    if (!as.readable(attrs, sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
    auto* oa = gp<ObjectAttributes>(attrs);
    if (oa->ObjectName) {
        if (!as.readable(oa->ObjectName, sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
        auto* us = gp<UnicodeString>(oa->ObjectName);
        if (us->Length && !as.readable(us->Buffer, us->Length)) {
            PN_INFO("[object] name buffer %llx (%u bytes) is not readable", (unsigned long long)us->Buffer, us->Length);
            return st::ACCESS_VIOLATION;
        }
    }
    std::u16string name = read_ustr(oa->ObjectName);
    if (oa->RootDirectory) {
        auto root = handles().get(oa->RootDirectory);
        if (!root) return st::INVALID_HANDLE;
        std::u16string base = root->name;
        if (root->type == ObjType::File) {
            extern std::u16string file_nt_path(Object*);
            base = file_nt_path(root.get());
        } else if (root->type == ObjType::Key) {  // it may have been renamed since it was opened, or a key above it
            RegistryLock lk;
            base = key_path(root.get());
        }
        if (name.empty()) {
            out = base;
            return st::SUCCESS;
        }
        if (base.empty() || base.back() != u'\\') base += u'\\';
        out = base + name;
        return st::SUCCESS;
    }
    out = name;
    return st::SUCCESS;
}

std::u16string find_behind(const std::u16string& path) {
    std::u16string at = path;
    for (int hops = 0; hops < 8; ++hops) {
        {
            ke::Guard g;
            if (at.empty() || Namespace::get().lookup(at) || ke::find_name(at) || ke::has_directory(at)) return at;
        }
        // The last directory on the way that there is counts.
        size_t end = at.rfind(u'\\');
        while (end != std::u16string::npos && end && !ke::has_directory(at.substr(0, end))) end = at.rfind(u'\\', end - 1);
        std::u16string behind = end == std::u16string::npos || !end ? std::u16string() : ke::shadow(at.substr(0, end));
        if (behind.empty()) break;
        at = behind + at.substr(end);
    }
    return path;
}

// Creates or opens a named object of type T. `make` builds a new object.
// Programs that want Windows' services first look at the events these signal when they are up.
static void event_of_services(const std::u16string& path) {
    if (g_config.phone_boot) return;
    std::u16string upper = upcase(path);
    // Whoever asks for lsass' event does not wait for it but goes on without lsass; and the service
    // manager answers before it has started everything, which in Windows happens before anyone logs on.
    const char16_t* wait_for = upper == u"\\BASENAMEDOBJECTS\\SVCCTRLSTARTEVENT_A3752DX" ? u"\\BaseNamedObjects\\SC_AutoStartComplete"
                               : upper == u"\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED" ? u"\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED"
                               // Whoever asks about sessions waits for this one, for as long as it takes.
                               : upper == u"\\BASENAMEDOBJECTS\\TERMSRVREADYEVENT" ? u"\\BaseNamedObjects\\TermSrvReadyEvent"
                                                                                      : nullptr;
    if (!wait_for || !win32k::want_services()) return;
    for (int i = 0; i < 500; ++i) {
        {
            std::lock_guard lk(wait_mutex());
            ke::Guard g;
            ke::Cell* cell = ke::find_name(wait_for);
            if (cell && cell->state) return;
        }
        ::usleep(15000);
    }
    PN_INFO("[object] %s: Windows' services did not come up", narrow(path).c_str());
}

template <typename T, typename Make>
static NTSTATUS create_named(Call& c, u64 handle_out, u32 access, u64 attrs, ObjType type, Make make,
                             bool open_only = false) {
    std::u16string path;
    NTSTATUS s = open_only ? object_path(attrs, path) : new_object_path(attrs, path);
    if (!nt_success(s)) return s;
    if (open_only) path = find_behind(path);
    if (!path.empty()) PN_TRACE("    object %s", narrow(path).c_str());
    if (type == ObjType::Event && !path.empty()) event_of_services(path);
    u32 oattr = attrs ? gp<ObjectAttributes>(attrs)->Attributes : 0;
    const u64 sd = attrs ? gp<ObjectAttributes>(attrs)->SecurityDescriptor : 0;
    std::shared_ptr<Object> obj;
    NTSTATUS result = st::SUCCESS;
    bool there = false;
    if (path.empty()) {
        if (open_only) return st::OBJECT_PATH_SYNTAX_BAD;
        if (s = may_own(sd); !nt_success(s)) return s;
        obj = make();
        secure(*obj, sd, false);
    } else {
        std::lock_guard lk(wait_mutex());
        ke::Guard g;
        obj = Namespace::get().lookup(path);  // the kernel's own
        if (!obj)
            if (ke::Cell* cell = ke::find_name(path)) {
                if (cell->type != type) return st::OBJECT_TYPE_MISMATCH;
                obj = ke::proxy(cell);
            }
        if (obj) {
            if (obj->type != type) return st::OBJECT_TYPE_MISMATCH;
            if (!open_only && !(oattr & OBJ_OPENIF)) return st::OBJECT_NAME_COLLISION;
            result = open_only ? st::SUCCESS : st::OBJECT_NAME_EXISTS;
            there = true;
        } else {
            if (open_only) return st::OBJECT_NAME_NOT_FOUND;
            if (s = may_add(path); !nt_success(s)) return s;
            if (s = may_own(sd, path); !nt_success(s)) return s;
            obj = make();
            secure(*obj, sd, true, *effective_token(), path);
            if (ke::share(obj)) {
                ke::set_name(obj->cell, path);
            } else {  // a type that stays in this process
                std::shared_ptr<Object> ex;
                Namespace::get().insert(path, obj, ex);
            }
        }
    }
    if (!there) access = rights_of_maker(type, access);
    else if (s = may_open(*obj, access); !nt_success(s)) return s;
    *gp<u64>(handle_out) = handles().insert(obj, access, oattr);
    (void)c;
    return result;
}

NTSYS(NtClose) {
    u64 h = c.arg(0);
    if (h == kCurrentProcess || h == kCurrentThread) return st::SUCCESS;
    HandleEntry e;
    if (handles().entry(h, e) && e.attributes & OBJ_PROTECT_CLOSE) return st::HANDLE_NOT_CLOSABLE;
    NTSTATUS s = handles().close(h);
    if (e.obj && e.obj->type == ObjType::Port) alpc_closed(e.obj);
    if (e.obj && e.obj->type == ObjType::File) oplock_closed(std::move(e.obj));
    return s;
}

// ---- jobs (the rest is in job.cpp) -----------------------------------------------------------

NTSYS(NtCreateJobObject) {
    return create_named<Generic>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::Job, [] {
        auto job = std::make_shared<Generic>(ObjType::Job);
        ke::share(job);
        return job;
    });
}

NTSYS(NtOpenJobObject) {
    return create_named<Generic>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::Job, [] { return std::shared_ptr<Generic>(); }, true);
}

// ---- events, mutants, semaphores -----------------------------------------------------------

NTSYS(NtCreateEvent) {
    bool manual = c.arg32(3) == 0;  // NotificationEvent
    bool state = c.flag(4);
    // The visual style loads without Windows' services, which take seconds to start.
    if (c.arg(2) && win32k::theme_loader()) state = true;
    return create_named<Event>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::Event,
                               [&] { return std::make_shared<Event>(manual, state); });
}

NTSYS(NtOpenEvent) {
    return create_named<Event>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::Event,
                               [] { return std::shared_ptr<Event>(); }, true);
}

static NTSTATUS event_op(Call& c, int op) {  // 0 set, 1 reset, 2 pulse
    NTSTATUS s;
    auto ev = ref_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    std::lock_guard lk(wait_mutex());
    if (c.arg(1)) *gp<u32>(c.arg(1)) = ev->get();
    ev->set(op != 1);
    if (op == 0 && making_accounts()) accounts_event(ev->name);
    if (op == 2) ev->set(false);
    return st::SUCCESS;
}

NTSYS(NtSetEvent) { return event_op(c, 0); }
NTSYS(NtResetEvent) { return event_op(c, 1); }
NTSYS(NtPulseEvent) { return event_op(c, 2); }
NTSYS(NtClearEvent) {
    NTSTATUS s;
    auto ev = ref_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    std::lock_guard lk(wait_mutex());
    ev->set(false);
    return st::SUCCESS;
}
NTSYS(NtSetEventBoostPriority) { return event_op(c, 0); }

NTSYS(NtQueryEvent) {
    NTSTATUS s;
    auto ev = ref_as<Event>(c.arg(0), ObjType::Event, s);
    if (!ev) return s;
    if (c.arg32(1) != 0 || c.arg32(3) < 8) return st::INVALID_INFO_CLASS;
    std::lock_guard lk(wait_mutex());
    *gp<u32>(c.arg(2)) = ev->manual ? 0 : 1;
    *gp<u32>(c.arg(2) + 4) = ev->get();
    if (c.arg(4)) *gp<u32>(c.arg(4)) = 8;
    return st::SUCCESS;
}

NTSYS(NtCreateMutant) {
    bool owned = c.flag(3);
    u64 me = c.th->tid;
    return create_named<Mutant>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::Mutant, [&] {
        auto m = std::make_shared<Mutant>();
        if (owned) {
            m->owner = me;
            m->recursion = 1;
        }
        return m;
    });
}

NTSYS(NtOpenMutant) {
    return create_named<Mutant>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::Mutant,
                                [] { return std::shared_ptr<Mutant>(); }, true);
}

NTSYS(NtReleaseMutant) {
    NTSTATUS s;
    auto m = ref_as<Mutant>(c.arg(0), ObjType::Mutant, s);
    if (!m) return s;
    std::lock_guard lk(wait_mutex());
    return m->drop(c.th->tid, out_ptr<i32>(c.arg(1))) ? st::SUCCESS : st::MUTANT_NOT_OWNED;
}

NTSYS(NtCreateSemaphore) {
    int32_t init = static_cast<int32_t>(c.arg32(3)), max = static_cast<int32_t>(c.arg32(4));
    if (max <= 0 || init < 0 || init > max) return st::INVALID_PARAMETER;
    return create_named<Semaphore>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::Semaphore,
                                   [&] { return std::make_shared<Semaphore>(init, max); });
}

NTSYS(NtOpenSemaphore) {
    return create_named<Semaphore>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::Semaphore,
                                   [] { return std::shared_ptr<Semaphore>(); }, true);
}

NTSYS(NtReleaseSemaphore) {
    NTSTATUS s;
    auto sem = ref_as<Semaphore>(c.arg(0), ObjType::Semaphore, s);
    if (!sem) return s;
    int32_t n = static_cast<int32_t>(c.arg32(1));
    std::lock_guard lk(wait_mutex());
    return sem->add(n, out_ptr<i32>(c.arg(2))) ? st::SUCCESS : st::SEMAPHORE_LIMIT_EXCEEDED;
}

// ---- waiting ------------------------------------------------------------------------------

using Clock = std::chrono::steady_clock;

bool deadline_of(u64 timeout_ptr, Clock::time_point& out) {
    if (!timeout_ptr) return false;
    // A century at most: some timers are set for the year 8400, which is too far for nanoseconds.
    constexpr int64_t kFar = 100 * 365 * 864000000000ll;
    int64_t t = *gp<int64_t>(timeout_ptr), rel;
    if (t < 0) rel = t < -kFar ? kFar : -t;
    else rel = std::clamp<int64_t>(t - static_cast<int64_t>(system_time_100ns()), 0, kFar);
    out = Clock::now() + std::chrono::nanoseconds(rel * 100);
    return true;
}

static std::shared_ptr<Object> wait_object(u64 h, NTSTATUS& s) {
    s = st::SUCCESS;
    if (h == kCurrentProcess) return process_ref();
    if (h == kCurrentThread) return t_self ? find_thread(t_self->tid) : nullptr;
    auto o = handles().get(h);
    if (!o) {
        s = st::INVALID_HANDLE;
        return nullptr;
    }
    if (!o->waitable()) {
        // File handles and others: Windows waits on their internal event, which is
        // signaled whenever no I/O is pending. All our I/O completes synchronously.
        if (o->type == ObjType::File) return o;
        s = st::OBJECT_TYPE_MISMATCH;
        return nullptr;
    }
    return o;
}

static NTSTATUS wait_objects(Call& c, std::vector<std::shared_ptr<Object>>& objs, bool all, bool alertable,
                             u64 timeout_ptr, bool poll = false) {
    Clock::time_point deadline;
    bool timed = deadline_of(timeout_ptr, deadline);
    if (poll) {
        timed = true;
        deadline = Clock::now();
    }
    if (objs.size() > 64) return st::INVALID_PARAMETER;
    Thread* me = c.th;
    std::unique_lock lk(wait_mutex());
    Waiter waiter;
    waiter.objects = &objs;
    u32 releases[64];  // of each when the wait began
    bool began = false;
    for (;;) {
        if (me && me->ending) return st::THREAD_IS_TERMINATING;
        if (alertable && me && !me->apcs.empty()) {
            waiter.leave();
            lk.unlock();
            if (deliver_apc(c.uc, st::USER_APC)) c.replaced = true;
            return st::USER_APC;
        }
        if (alertable && me && me->alerted) {
            me->alerted = false;
            return st::ALERTED;
        }
        bool shared = false;
        for (auto& o : objs) shared |= o->cell != nullptr;
        std::optional<ke::Guard> g;
        if (shared) g.emplace();  // looking and taking are one step for every process
        auto ready = [&](Object* o) { return !o->waitable() || o->signaled(me); };
        if (all) {
            bool ok = true;
            for (auto& o : objs) ok = ok && ready(o.get());
            if (ok) {
                for (auto& o : objs) o->consume(me);
                return st::SUCCESS;
            }
        } else {
            for (size_t i = 0; i < objs.size(); ++i) {
                if (ready(objs[i].get()) || (began && objs[i]->releases() != releases[i])) {
                    objs[i]->consume(me);
                    return static_cast<NTSTATUS>(i);
                }
            }
            for (size_t i = 0; !began && i < objs.size(); ++i) releases[i] = objs[i]->releases();
            began = true;
        }
        g.reset();
        if (timed) {
            if (Clock::now() >= deadline) return st::TIMEOUT;
            waiter.wait(lk, &deadline);
        } else {
            waiter.wait(lk);
        }
    }
}

NTSTATUS poll_objects(Call& c, const u64* hs, u32 n, bool all, bool alertable) {
    std::vector<std::shared_ptr<Object>> v;
    for (u32 i = 0; i < n; ++i) {
        NTSTATUS s;
        auto o = wait_object(hs[i], s);
        if (!o) return 0xFFFFFFFF;  // WAIT_FAILED
        v.push_back(o);
    }
    return wait_objects(c, v, all, alertable, 0, true);
}

NTSYS(NtWaitForSingleObject) {
    NTSTATUS s;
    auto o = wait_object(c.arg(0), s);
    if (!o) return s;
    std::vector<std::shared_ptr<Object>> v{o};
    return wait_objects(c, v, false, c.flag(1), c.arg(2));
}

template <class Handle>
static NTSTATUS wait_for_multiple(Call& c) {
    u32 n = c.arg32(0);
    if (!n || n > 64) return st::INVALID_PARAMETER;
    std::vector<std::shared_ptr<Object>> v;
    for (u32 i = 0; i < n; ++i) {
        NTSTATUS s;
        auto o = wait_object(gp<Handle>(c.arg(1))[i], s);
        if (!o) return s;
        v.push_back(o);
    }
    return wait_objects(c, v, c.arg32(2) == 0, c.flag(3), c.arg(4));
}

NTSYS(NtWaitForMultipleObjects) { return wait_for_multiple<u64>(c); }
// wow64.dll hands on the handles of 32-bit code as they are; they are signed (the pseudo handles).
NTSYS(NtWaitForMultipleObjects32) { return wait_for_multiple<i32>(c); }

NTSYS(NtSignalAndWaitForSingleObject) {
    auto sig = handles().get(c.arg(0));
    if (!sig) return st::INVALID_HANDLE;
    {
        std::lock_guard lk(wait_mutex());
        if (sig->type == ObjType::Event) static_cast<Event*>(sig.get())->set(true);
        else if (sig->type == ObjType::Semaphore) static_cast<Semaphore*>(sig.get())->add(1, nullptr);
        else if (sig->type == ObjType::Mutant) static_cast<Mutant*>(sig.get())->drop(c.th->tid, nullptr);
    }
    NTSTATUS s;
    auto o = wait_object(c.arg(1), s);
    if (!o) return s;
    std::vector<std::shared_ptr<Object>> v{o};
    return wait_objects(c, v, false, c.flag(2), c.arg(3));
}

NTSYS(NtDelayExecution) {
    std::vector<std::shared_ptr<Object>> none;
    Clock::time_point deadline;
    if (!deadline_of(c.arg(1), deadline)) {
        // An infinite sleep still wakes for APCs when alertable.
    } else if (*gp<int64_t>(c.arg(1)) == 0) {
        sched_yield();
        return st::SUCCESS;
    }
    NTSTATUS s = wait_objects(c, none, false, c.flag(0), c.arg(1));
    return s == st::TIMEOUT ? st::SUCCESS : s;
}

NTSYS(NtYieldExecution) {
    sched_yield();
    return st::SUCCESS;
}

// Keyed-event-free wake-ups used by critical sections, SRW locks and condition variables.
NTSYS(NtWaitForAlertByThreadId) {
    Clock::time_point deadline;
    bool timed = deadline_of(c.arg(1), deadline);
    Thread* me = c.th;
    std::unique_lock lk(wait_mutex());
    Waiter waiter;
    waiter.alert = me;
    for (;;) {
        if (me->ending) return st::THREAD_IS_TERMINATING;
        if (me->id_alert) {
            me->id_alert = false;
            return st::ALERTED;
        }
        if (timed) {
            if (Clock::now() >= deadline) return st::TIMEOUT;
            waiter.wait(lk, &deadline);
        } else {
            waiter.wait(lk);
        }
    }
}

NTSYS(NtAlertThreadByThreadId) {
    auto th = find_thread(c.arg(0));
    if (!th) return st::INVALID_CID;
    std::lock_guard lk(wait_mutex());
    th->id_alert = true;
    wake_alerted(*th);
    return st::SUCCESS;
}

// (ThreadId, Lock): the lock is a hint for priority inheritance; waking the thread is what matters.
NTSYS(NtAlertThreadByThreadIdEx) {
    auto th = find_thread(c.arg(0));
    if (!th) return st::INVALID_CID;
    std::lock_guard lk(wait_mutex());
    th->id_alert = true;
    wake_alerted(*th);
    return st::SUCCESS;
}

NTSYS(NtAlertMultipleThreadByThreadId) {
    u64 ids = c.arg(0);
    u32 n = c.arg32(1);
    std::lock_guard lk(wait_mutex());
    for (u32 i = 0; i < n; ++i)
        if (auto th = find_thread(gp<u64>(ids)[i])) th->id_alert = true, wake_alerted(*th);
    return st::SUCCESS;
}

// ---- keyed events ---------------------------------------------------------------------------

struct KeyedEvent : Object {
    KeyedEvent() : Object(ObjType::KeyedEvent) {}
    std::vector<std::pair<u64, Thread*>> waiting;   // key, waiter
    std::vector<std::pair<u64, Thread*>> released;  // key, releaser waiting for a waiter
};

NTSYS(NtCreateKeyedEvent) {
    return create_named<KeyedEvent>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::KeyedEvent,
                                    [] { return std::make_shared<KeyedEvent>(); });
}
NTSYS(NtOpenKeyedEvent) {
    return create_named<KeyedEvent>(c, c.arg(0), c.arg32(1), c.arg(2), ObjType::KeyedEvent,
                                    [] { return std::shared_ptr<KeyedEvent>(); }, true);
}

static NTSTATUS keyed(Call& c, bool release) {
    // Without a handle it is the kernel's own one, whose keys are apart for every process. RtlRunOnce waits on it.
    static const auto own = std::make_shared<KeyedEvent>();
    NTSTATUS s = st::SUCCESS;
    auto ke = c.arg(0) ? ref_as<KeyedEvent>(c.arg(0), ObjType::KeyedEvent, s) : own;
    if (!ke) return s;
    u64 key = c.arg(1);
    Clock::time_point deadline;
    bool timed = deadline_of(c.arg(3), deadline);
    auto& mine = release ? ke->released : ke->waiting;
    auto& other = release ? ke->waiting : ke->released;
    std::unique_lock lk(wait_mutex());
    for (auto it = other.begin(); it != other.end(); ++it) {
        if (it->first == key) {
            other.erase(it);
            wake_waiters();
            // The partner sees its entry gone and returns.
            return st::SUCCESS;
        }
    }
    mine.emplace_back(key, c.th);
    auto present = [&] {
        for (auto& e : mine)
            if (e.first == key && e.second == c.th) return true;
        return false;
    };
    while (present()) {
        Waiting w(&lk);
        if (timed) {
            if (wait_cv().wait_until(lk, deadline) == std::cv_status::timeout && present()) {
                for (auto it = mine.begin(); it != mine.end(); ++it)
                    if (it->first == key && it->second == c.th) {
                        mine.erase(it);
                        break;
                    }
                return st::TIMEOUT;
            }
        } else {
            wait_cv().wait(lk);
        }
    }
    return st::SUCCESS;
}

NTSYS(NtWaitForKeyedEvent) { return keyed(c, false); }
NTSYS(NtReleaseKeyedEvent) { return keyed(c, true); }

// ---- handle services -------------------------------------------------------------------------

constexpr u32 DUPLICATE_CLOSE_SOURCE = 1, DUPLICATE_SAME_ACCESS = 2;

NTSYS(NtDuplicateObject) {
    // (SourceProcessHandle, SourceHandle, TargetProcessHandle, TargetHandle, DesiredAccess,
    //  HandleAttributes, Options)
    u64 src = c.arg(1);
    u64 out = c.arg(3);
    u32 options = c.arg32(6);
    u64 dst = c.arg(2);
    auto src_proc = remote_process(c.arg(0));
    auto dst_proc = dst ? remote_process(dst) : nullptr;
    for (u64 h : {c.arg(0), dst})
        if (NTSTATUS s = handle_rights(h, PROCESS_DUP_HANDLE); !nt_success(s)) return s;
    std::shared_ptr<Object> obj;
    HandleEntry e;
    if (src_proc) {
        ke::Message q, a;
        q.a[0] = src;
        if (!dst || !out) {  // only closing it there: how cmd drops the pipe ends its children have
            if (!(options & DUPLICATE_CLOSE_SOURCE)) return st::INVALID_PARAMETER;
            q.op = RpcOp::CloseHandle;
            return ke::call(src_proc->host_pid, q, a) ? a.status : st::PROCESS_IS_TERMINATING;
        }
        q.op = RpcOp::TakeHandle;
        q.a[1] = options & DUPLICATE_CLOSE_SOURCE;
        if (!ke::call(src_proc->host_pid, q, a)) return st::PROCESS_IS_TERMINATING;
        if (!nt_success(a.status)) return a.status;
        obj = ke::decode_object(a.objects[0], a.fds);
        for (int fd : a.fds)
            if (fd >= 0) ::close(fd);
        if (!obj) return st::INVALID_HANDLE;
        e.access = a.objects[0].access;
    } else if (src == kCurrentProcess) {
        obj = process_ref();
        e.access = 0x1FFFFF;
    } else if (src == kCurrentThread) {
        obj = find_thread(c.th->tid);
        e.access = 0x1FFFFF;
    } else if (handles().entry(src, e)) {
        obj = e.obj;
    } else {
        return st::INVALID_HANDLE;
    }
    u32 access = (options & DUPLICATE_SAME_ACCESS) ? e.access : c.arg32(4);
    // A handle may get more rights than the one it comes from had if the object's security allows them.
    // Programs that share memory for reading only rely on that it does not.
    if (!(options & DUPLICATE_SAME_ACCESS))
        if (NTSTATUS s = may_duplicate(*obj, e.access, access); !nt_success(s)) return s;
    NTSTATUS result = st::SUCCESS;
    if (dst_proc) {
        ke::Message q, a;
        SpecHandle h;
        h.access = access;
        h.attributes = c.arg32(5);
        if (!ke::encode_object(obj, h, q.fds)) {
            PN_INFO("[object] a %s cannot go to another process", type_name(obj->type));
            result = st::NOT_SUPPORTED;
        } else {
            q.op = RpcOp::GiveHandle;
            q.objects.push_back(h);
            if (!ke::call(dst_proc->host_pid, q, a)) result = st::PROCESS_IS_TERMINATING;
            else result = a.status;
            if (nt_success(result) && out) *gp<u64>(out) = a.a[0];
        }
    } else if (out) {
        result = open_rights(*obj, access);
        if (nt_success(result)) *gp<u64>(out) = handles().insert(obj, access, c.arg32(5));
    }
    if ((options & DUPLICATE_CLOSE_SOURCE) && !src_proc) handles().close(src);
    return result;
}

NTSYS(NtCompareObjects) {
    auto object = [&](u64 h) {
        return h == kCurrentProcess ? process_ref() : h == kCurrentThread ? std::shared_ptr<Object>(find_thread(c.th->tid)) : handles().get(h);
    };
    auto a = object(c.arg(0)), b = object(c.arg(1));
    if (!a || !b) return st::INVALID_HANDLE;
    return a == b ? st::SUCCESS : 0xC00001AC;  // STATUS_NOT_SAME_OBJECT
}

NTSYS(NtQueryObject) {
    u64 h = c.arg(0);
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32* ret = out_ptr<u32>(c.arg(4));
    std::shared_ptr<Object> obj;
    HandleEntry e{};
    if (h == kCurrentProcess) obj = process_ref();
    else if (h == kCurrentThread) obj = find_thread(c.th->tid);
    else if (handles().entry(h, e)) obj = e.obj;
    if (!obj) return st::INVALID_HANDLE;
    auto put_name = [&](const std::u16string& name, u32 extra_header) -> NTSTATUS {
        u32 need = sizeof(UnicodeString) + extra_header + static_cast<u32>(name.size() * 2 + 2);
        if (ret) *ret = need;
        if (len < need) return st::INFO_LENGTH_MISMATCH;
        std::memset(gp<void>(buf), 0, need);
        auto* us = gp<UnicodeString>(buf);
        us->Length = static_cast<u16>(name.size() * 2);
        us->MaximumLength = static_cast<u16>(name.size() * 2 + 2);
        us->Buffer = buf + sizeof(UnicodeString) + extra_header;
        std::memcpy(gp<void>(us->Buffer), name.data(), name.size() * 2);
        return st::SUCCESS;
    };
    switch (cls) {
        case 0: {  // ObjectBasicInformation
            if (len < 0x38) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x38);
            *gp<u32>(buf + 0) = e.attributes;
            *gp<u32>(buf + 4) = e.access;
            *gp<u32>(buf + 8) = 1;  // HandleCount
            *gp<u32>(buf + 12) = 2;  // PointerCount
            if (ret) *ret = 0x38;
            return st::SUCCESS;
        }
        case 1: {  // ObjectNameInformation
            std::u16string name = obj->name;
            if (obj->type == ObjType::File) {
                extern std::u16string file_device_path(Object*);
                name = file_device_path(obj.get());
            }
            return put_name(name, 0);
        }
        case 2: {  // ObjectTypeInformation: a UNICODE_STRING name then fixed fields
            std::u16string tn = widen(type_name(obj->type));
            return put_name(tn, 0x58);
        }
        case 4: {  // ObjectHandleFlagInformation
            if (len < 2) return st::INFO_LENGTH_MISMATCH;
            gp<u8>(buf)[0] = (e.attributes & OBJ_INHERIT) != 0;
            gp<u8>(buf)[1] = (e.attributes & OBJ_PROTECT_CLOSE) != 0;
            if (ret) *ret = 2;
            return st::SUCCESS;
        }
    }
    PN_REFUSED("[object] NtQueryObject class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

// NtSetInformationObject(Handle, Class, Information, Length)
NTSYS(NtSetInformationObject) {
    if (c.arg32(1) != 4) {  // ObjectHandleFlagInformation {Inherit, ProtectFromClose}
        PN_REFUSED("[object] NtSetInformationObject class %u not supported", c.arg32(1));
        return st::INVALID_INFO_CLASS;
    }
    if (c.arg32(3) < 2) return st::INFO_LENGTH_MISMATCH;
    HandleEntry e;
    if (!handles().entry(c.arg(0), e)) return st::INVALID_HANDLE;
    const u8* flags = gp<u8>(c.arg(2));
    u32 a = e.attributes & ~(OBJ_INHERIT | OBJ_PROTECT_CLOSE);
    if (flags[0]) a |= OBJ_INHERIT;
    if (flags[1]) a |= OBJ_PROTECT_CLOSE;
    return handles().set_attributes(c.arg(0), a) ? st::SUCCESS : st::INVALID_HANDLE;
}

}  // namespace pn
