#include "object.hpp"

#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>

#include "ke.hpp"
#include "thread.hpp"

namespace pn {

const char* type_name(ObjType t) {
    static const char* names[] = {"File", "Directory", "SymbolicLink", "Event", "Mutant", "Semaphore", "Timer",
                                  "Section", "Key", "Process", "Thread", "Token", "IoCompletion", "KeyedEvent",
                                  "TpWorkerFactory", "Job", "ALPC Port", "WaitCompletionPacket", "DxgkSharedResource", "Driver", "Other", "Composition"};
    return names[static_cast<int>(t)];
}

std::mutex& wait_mutex() {
    static std::mutex m;
    return m;
}

std::condition_variable& wait_cv() {
    static std::condition_variable cv;
    return cv;
}

static std::vector<ObjectWakeup*> g_wakeups;  // guarded by wait_mutex()

ObjectWakeup::ObjectWakeup(std::atomic<u32>* s) : seq(s) {
    std::lock_guard lk(wait_mutex());
    g_wakeups.push_back(this);
}

ObjectWakeup::~ObjectWakeup() {
    std::lock_guard lk(wait_mutex());
    std::erase(g_wakeups, this);
}

std::condition_variable& async_cv() {
    static std::condition_variable cv;
    return cv;
}

static Waiter* g_waiters = nullptr;  // guarded by wait_mutex(); the newest first

void Waiter::leave() {
    if (!listed) return;
    listed = false;
    (prev ? prev->next : g_waiters) = next;
    if (next) next->prev = prev;
}

void Waiter::wait(std::unique_lock<std::mutex>& lk, const std::chrono::steady_clock::time_point* deadline) {
    if (!listed) {
        listed = true;
        prev = nullptr;
        next = g_waiters;
        if (next) next->prev = this;
        g_waiters = this;
    }
    woken = false;
    {
        Waiting w(&lk, returns ? Waiting::Return : Waiting::Park);
        if (deadline) cv.wait_until(lk, *deadline);
        else cv.wait(lk);
    }
    woken = true;  // it is about to look, whatever ended the wait
}

static void wake(Waiter& w) {
    if (w.woken) return;
    w.woken = true;
    w.cv.notify_one();
}

static void bump_wakeups() {
    for (ObjectWakeup* w : g_wakeups) {
        w->seq->fetch_add(1);
        syscall(SYS_futex, reinterpret_cast<u32*>(w->seq), FUTEX_WAKE, 0x7FFFFFFF, nullptr, nullptr, 0);
    }
}

void wake_waiters() {
    for (Waiter* w = g_waiters; w; w = w->next) wake(*w);
    wait_cv().notify_all();
    async_cv().notify_all();
    bump_wakeups();
    ke::mail_self();
}

void wake_shared() {
    for (Waiter* w = g_waiters; w; w = w->next) {
        if (w->woken || (!w->objects && (w->port || w->alert))) continue;  // packets and alerts come from here
        bool shared = !w->objects;
        if (w->objects)
            for (auto& x : *w->objects) shared |= x->shared();
        if (shared) wake(*w);
    }
    wait_cv().notify_all();
    if (async_shared()) async_cv().notify_all();
    bump_wakeups();
}

void wake_object(Object& o) {
    for (Waiter* w = g_waiters; w; w = w->next) {
        if (w->woken || !w->objects) continue;
        for (auto& x : *w->objects)
            if (x.get() == &o || (o.cell && x->cell == o.cell)) {
                wake(*w);
                break;
            }
    }
    if (o.watched || o.cell) async_cv().notify_all();
    bump_wakeups();
}

void wake_port(Object& port) {
    for (Waiter* w = g_waiters; w; w = w->next)
        if (w->port == &port && !w->woken) {
            wake(*w);
            break;
        }
    wake_object(port);
}

void wake_alerted(Thread& t) {
    for (Waiter* w = g_waiters; w; w = w->next)
        if (w->alert == &t) wake(*w);
}

Object::~Object() {
    if (cell) ke::release(cell);
}

void signal_changed(Object& o) {
    if (o.cell) {
        ke::Guard g;
        ke::changed(o.cell);
    }
    wake_object(o);
}

u32 Process::status() const {
    // Our own children report through their control socket, with what else the parent has to know.
    return exited || !cell || ctl >= 0 ? exit_status : cell->exit_status;
}

bool Process::ended() const { return exited || (cell && ctl < 0 && cell->ended); }

bool Event::get() const { return cell ? cell->state : local; }

u32 Event::releases() const { return !manual ? 0 : cell ? cell->times_set : times_set; }

// One that is not manual lets a single thread go, the first that looks. Set and reset at once it may let none go:
// on Windows it would be one that waits.
void Event::set(bool on) {
    if (cell) {
        ke::Guard g;
        cell->state = on;
        cell->times_set += on;
        if (on) ke::changed(cell);
    } else {
        local = on;
        times_set += on;
    }
    if (on) wake_object(*this);
}

void Event::consume(Thread*) {
    if (manual) return;
    if (cell) cell->state = false;
    else local = false;
}

int32_t& Semaphore::value() const { return cell ? cell->count : const_cast<int32_t&>(count); }

bool Semaphore::add(int32_t n, int32_t* before) {
    ke::Guard g(cell != nullptr);
    int32_t& v = value();
    if (n <= 0 || v > max - n) return false;
    if (before) *before = v;
    v += n;
    signal_changed(*this);
    return true;
}

u64 Mutant::owner_now() const { return cell ? cell->owner : owner; }
u32 Mutant::depth() const { return cell ? cell->recursion : recursion; }

bool Mutant::signaled(Thread* t) const {
    u64 o = owner_now();
    return !o || (t && o == t->tid);
}

void Mutant::consume(Thread* t) {
    u64 tid = t ? t->tid : 0;
    if (cell) {
        cell->owner = tid;
        cell->recursion++;
    } else {
        owner = tid;
        ++recursion;
    }
}

bool Mutant::drop(u64 tid, i32* before) {
    ke::Guard g(cell != nullptr);
    if (owner_now() != tid) return false;
    if (before) *before = 1 - static_cast<i32>(depth());
    u32& r = cell ? cell->recursion : recursion;
    if (--r == 0) {
        (cell ? cell->owner : owner) = 0;
        signal_changed(*this);
    }
    return true;
}

HandleTable& handles() {
    static HandleTable t;
    return t;
}

u64 HandleTable::insert(std::shared_ptr<Object> obj, u32 access, u32 attributes) {
    obj->handle_opened(access);
    std::lock_guard lk(mu_);
    u32 idx;
    if (!free_.empty()) {
        idx = free_.back();
        free_.pop_back();
    } else {
        idx = static_cast<u32>(entries_.size());
        entries_.emplace_back();
    }
    entries_[idx] = HandleEntry{std::move(obj), access, attributes};
    return (static_cast<u64>(idx) + 1) * 4;
}

bool HandleTable::insert_at(u64 handle, std::shared_ptr<Object> obj, u32 access, u32 attributes) {
    handle &= ~3ull;  // the low bits are the program's own
    if (!handle || handle > 0xFFFFFFFFull) return false;
    Object* o = obj.get();
    {
        std::lock_guard lk(mu_);
        u64 idx = handle / 4 - 1;
        while (entries_.size() <= idx) {
            free_.push_back(static_cast<u32>(entries_.size()));
            entries_.emplace_back();
        }
        if (entries_[idx].obj) return false;
        free_.erase(std::remove(free_.begin(), free_.end(), static_cast<u32>(idx)), free_.end());
        entries_[idx] = HandleEntry{std::move(obj), access, attributes};
    }
    o->handle_opened(access);
    return true;
}

bool HandleTable::set_attributes(u64 handle, u32 attributes) {
    handle &= ~3ull;  // the low bits are the program's own
    if (!handle || handle > 0xFFFFFFFFull) return false;
    std::lock_guard lk(mu_);
    u64 idx = handle / 4 - 1;
    if (idx >= entries_.size() || !entries_[idx].obj) return false;
    entries_[idx].attributes = attributes;
    return true;
}

std::vector<std::pair<u64, HandleEntry>> HandleTable::snapshot() {
    std::lock_guard lk(mu_);
    std::vector<std::pair<u64, HandleEntry>> out;
    for (size_t i = 0; i < entries_.size(); ++i)
        if (entries_[i].obj) out.emplace_back((i + 1) * 4, entries_[i]);
    return out;
}

std::shared_ptr<Object> HandleTable::get(u64 handle) {
    HandleEntry e;
    return entry(handle, e) ? e.obj : nullptr;
}

bool HandleTable::entry(u64 handle, HandleEntry& out) {
    handle &= ~3ull;  // the low bits are the program's own
    if (!handle || handle > 0xFFFFFFFFull) return false;
    std::lock_guard lk(mu_);
    u64 idx = handle / 4 - 1;
    if (idx >= entries_.size() || !entries_[idx].obj) return false;
    out = entries_[idx];
    return true;
}

NTSTATUS HandleTable::close(u64 handle) {
    std::shared_ptr<Object> dropped;  // released outside the lock
    {
        std::lock_guard lk(mu_);
        handle &= ~3ull;  // the low bits are the program's own
        if (!handle || handle > 0xFFFFFFFFull) return st::INVALID_HANDLE;
        u64 idx = handle / 4 - 1;
        if (idx >= entries_.size() || !entries_[idx].obj) return st::INVALID_HANDLE;
        dropped = std::move(entries_[idx].obj);
        entries_[idx] = {};
        free_.push_back(static_cast<u32>(idx));
    }
    dropped->handle_closed();
    return st::SUCCESS;
}

Namespace& Namespace::get() {
    static Namespace ns;
    return ns;
}

std::shared_ptr<Object> Namespace::lookup(const std::u16string& path) {
    std::lock_guard lk(mu_);
    auto key = upcase(path);
    if (auto p = permanent_.find(key); p != permanent_.end()) return p->second;
    auto it = names_.find(key);
    if (it == names_.end()) return nullptr;
    auto o = it->second.lock();
    if (!o) names_.erase(it);
    return o;
}

bool Namespace::insert(const std::u16string& path, std::shared_ptr<Object> obj, std::shared_ptr<Object>& existing) {
    std::lock_guard lk(mu_);
    auto key = upcase(path);
    if (auto p = permanent_.find(key); p != permanent_.end()) {
        existing = p->second;
        return false;
    }
    auto it = names_.find(key);
    if (it != names_.end()) {
        if (auto o = it->second.lock()) {
            existing = o;
            return false;
        }
    }
    obj->name = path;
    if (obj->type == ObjType::Directory || obj->type == ObjType::SymbolicLink)
        permanent_[key] = obj;
    else
        names_[key] = obj;
    return true;
}

void Namespace::remove(const std::u16string& path, Object* obj) {
    std::lock_guard lk(mu_);
    auto key = upcase(path);
    auto it = names_.find(key);
    if (it != names_.end() && it->second.lock().get() == obj) names_.erase(it);
}

std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> Namespace::list(const std::u16string& dir) {
    std::lock_guard lk(mu_);
    std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> out;
    auto prefix = upcase(dir);
    if (prefix.empty() || prefix.back() != u'\\') prefix += u'\\';
    auto take = [&](const std::u16string& key, std::shared_ptr<Object> o) {
        if (!o || key.size() <= prefix.size() || key.compare(0, prefix.size(), prefix) != 0) return;
        if (key.find(u'\\', prefix.size()) != std::u16string::npos) return;
        out.emplace_back(o->name.substr(prefix.size()), o);
    };
    for (auto& [k, o] : permanent_) take(k, o);
    for (auto& [k, w] : names_) take(k, w.lock());
    return out;
}

}  // namespace pn
