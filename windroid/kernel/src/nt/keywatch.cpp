// NtNotifyChangeKey: hearing of changes in the registry, whoever makes them.
//
// Every change goes through registry.cpp, here when this process makes it, and when it is applied from the journal if
// another one did. That is where requests are answered. So that nobody has to look at the journal for nothing, each
// process keeps a filter of what it waits for in its slot of the session (ke.hpp): bits that belong to the hash of a
// key's path and the kind of change. Whoever changes something looks there, sets off the processes whose filter has the
// key or one above it, and no others; their bridge threads then read the journal. The filter may say yes too often, but
// never no. It is gone with its process.
//
// Lock order: registry_mutex(), then wait_mutex(). watch_mutex() is for the lists here and is held for nothing else.
#include "keywatch.hpp"

#include <algorithm>
#include <cstring>
#include <unordered_map>

#include "../ke.hpp"
#include "../log.hpp"
#include "../nls.hpp"
#include "../syscall.hpp"
#include "../thread.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"

namespace pn {

constexpr NTSTATUS S_PENDING = 0x103, S_CLEANUP = 0x10B, S_ENUM_DIR = 0x10C;
constexpr u32 OUTLIVES_THREAD = 0x10000000;  // in the filter: REG_NOTIFY_THREAD_AGNOSTIC
constexpr u32 DELETED = 0x10;                // a kind of change for the filters of processes: every watch has it

struct KeyRequest {
    KeyWatch* watch = nullptr;  // that has it in its list
    std::unique_ptr<KeyWatch> other;
    std::weak_ptr<Thread> thread;
    u64 tid = 0;
    std::shared_ptr<Event> event;
    u64 apc = 0, context = 0, iosb = 0;
    bool waits = false;     // the call itself waits for the answer
    bool outlives = false;  // the thread; there is only the event then
    bool taken = false;     // somebody gives the answer now; under watch_mutex()
    bool done = false;      // it is given; under wait_mutex()
    NTSTATUS status = S_PENDING;
};
using Requests = std::list<std::shared_ptr<KeyRequest>>;

namespace {

std::recursive_mutex& watch_mutex() {
    static std::recursive_mutex m;
    return m;
}

using Watches = std::unordered_multimap<const RegNode*, KeyWatch*>;
Watches& watches() {
    static auto* w = new Watches;
    return *w;
}

ke::KeyFilter g_filter;  // what the others see
u64 g_answers = 0;       // how often a change was one that somebody here waits for

// A hash for each key from the root to n.
std::vector<u64> path_hashes(const RegNode& n) {
    std::vector<const RegNode*> chain;
    for (const RegNode* p = &n; p; p = p->parent) chain.push_back(p);
    std::vector<u64> all;
    u64 h = 14695981039346656037u;
    for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
        for (char16_t c : u'\\' + upcase((*it)->name)) h = (h ^ c) * 1099511628211u;
        all.push_back(h);
    }
    return all;
}

// What stands for one kind of change of a key, or of the whole tree below it.
u32 key_mark(u64 path, u32 kind, bool tree) {
    u64 h = (path ^ (kind | (tree ? 0x100 : 0))) * 0x9E3779B97F4A7C15u;
    return static_cast<u32>((h ^ h >> 29) * 0xBF58476D1CE4E5B9u >> 32);
}

void add_to_filter(const KeyWatch& w) {
    const u64 path = path_hashes(*w.node).back();
    for (u32 kind = 1; kind < DELETED; kind <<= 1)
        if (w.filter & kind) g_filter.add(key_mark(path, kind, w.tree));
    g_filter.add(key_mark(path, DELETED, false));
}

void make_filter_new() {
    std::lock_guard lk(watch_mutex());
    g_filter = {};
    for (auto& [node, w] : watches()) add_to_filter(*w);
    ke::set_key_filter(g_filter, !watches().empty());
}

// Takes a request out of its list, to be answered by who does so. watch_mutex() held.
bool take(const std::shared_ptr<KeyRequest>& r) {
    if (r->taken) return false;
    r->taken = true;
    r->watch->requests.remove(r);
    if (r->other) r->other->requests.clear();  // it has only this one
    return true;
}

void put_status(u64 iosb, NTSTATUS s) {
    // The program may have freed it by now: this may be a thread that has nothing to do with it.
    const bool is32 = wow::active();  // wow64.dll passes on what the 32-bit program gave it
    if (!AddressSpace::get().writable(iosb, is32 ? 8 : 16)) return;
    if (is32) *gp<u64>(iosb) = s;
    else put_iosb(iosb, s, 0);
}

void answer(KeyRequest& r, NTSTATUS s) {  // neither watch_mutex() nor wait_mutex() held
    if (r.iosb && !r.outlives) put_status(r.iosb, s);
    std::lock_guard lk(wait_mutex());
    r.status = s;
    r.done = true;
    if (r.event) r.event->set(true);
    if (r.apc)
        if (auto th = r.thread.lock()) th->apcs.push_back(Apc{r.apc, r.context, r.iosb, 0});
    wake_waiters();
}

void answer_all(Requests& due, NTSTATUS s) {
    for (auto& r : due) answer(*r, s);
}

// All requests of a watch. watch_mutex() held.
void take_all(KeyWatch& w, Requests& due) {
    const Requests all = w.requests;
    for (auto& r : all)
        if (take(r)) due.push_back(r);
}

template <typename F>
void end_those(F which, NTSTATUS s) {
    Requests due;
    {
        std::lock_guard lk(watch_mutex());
        for (auto& [node, w] : watches()) {
            const Requests all = w->requests;
            for (auto& r : all)
                if (which(*w, *r) && take(r)) due.push_back(r);
        }
    }
    answer_all(due, s);
}

}  // namespace

KeyWatch::KeyWatch(std::shared_ptr<RegNode> n, u32 f, bool t, bool s) : node(std::move(n)), filter(f), tree(t), second(s) {
    std::lock_guard lk(watch_mutex());
    watches().emplace(node.get(), this);
    add_to_filter(*this);
    ke::set_key_filter(g_filter, true);
}

KeyWatch::~KeyWatch() {
    // Its bits stay in the filter until a change that was for nobody shows that they are too many.
    std::lock_guard lk(watch_mutex());
    auto [at, end] = watches().equal_range(node.get());
    while (at != end && at->second != this) ++at;
    if (at != end) watches().erase(at);
}

NTSTATUS check_key_request(Call& c, int first) {
    const u32 filter = c.arg32(first + 4);
    if (filter & OUTLIVES_THREAD) {
        if (!c.flag(first + 8) || c.arg(first + 1) || !c.arg(first)) return st::INVALID_PARAMETER;
    } else if (!AddressSpace::get().writable(c.arg(first + 3), wow::active() ? 8 : 16)) {
        return st::ACCESS_VIOLATION;
    }
    return filter & ~(OUTLIVES_THREAD | 15) ? st::INVALID_PARAMETER : st::SUCCESS;
}

std::shared_ptr<KeyRequest> new_key_request(Call& c, int first, NTSTATUS& s) {
    auto r = std::make_shared<KeyRequest>();
    s = st::SUCCESS;
    r->waits = !c.flag(first + 8);
    r->outlives = c.arg32(first + 4) & OUTLIVES_THREAD;
    r->iosb = c.arg(first + 3);
    if (!r->waits) {
        if (c.arg(first) && !(r->event = ref_as<Event>(c.arg(first), ObjType::Event, s))) return nullptr;
        r->apc = c.arg(first + 1);
        r->context = c.arg(first + 2);
    }
    if (c.th) {
        r->thread = std::static_pointer_cast<Thread>(c.th->shared_from_this());
        r->tid = c.th->tid;
    }
    return r;
}

NTSTATUS watch_keys(Call& c, const std::shared_ptr<KeyRequest>& r, KeyWatch& watch, std::unique_ptr<KeyWatch> other) {
    if (r->event) {
        std::lock_guard lk(wait_mutex());
        r->event->set(false);
    }
    if (!r->outlives) put_status(r->iosb, S_PENDING);

    bool now;
    {
        std::lock_guard lk(watch_mutex());
        r->watch = &watch;
        r->other = std::move(other);
        if (r->other) r->other->requests.push_back(r);
        watch.requests.push_back(r);
        now = watch.pending;
        watch.pending = false;
        if (now) take(r);
    }
    if (now) answer(*r, S_ENUM_DIR);
    // Another process may have changed something after the last look at the journal and before it could see our filter.
    else RegistryLock();
    if (!r->waits) return now ? st::SUCCESS : S_PENDING;

    std::unique_lock lk(wait_mutex());
    Waiter waiter;
    while (!r->done) {
        const bool ends = c.th && c.th->ending, apc = c.th && !c.th->apcs.empty();
        if (ends || apc) {
            waiter.leave();
            lk.unlock();
            bool mine;
            {
                std::lock_guard lk2(watch_mutex());
                mine = take(r);
            }
            lk.lock();
            if (!mine) {  // the answer is on its way
                while (!r->done) waiter.wait(lk);
                break;
            }
            if (ends) return st::THREAD_IS_TERMINATING;
            waiter.leave();
            lk.unlock();
            if (deliver_apc(c.uc, st::USER_APC)) c.replaced = true;
            return st::USER_APC;
        }
        waiter.wait(lk);
    }
    return r->status;
}

void key_handles_closed(KeyWatch& w) {
    Requests due;
    {
        std::lock_guard lk(watch_mutex());
        take_all(w, due);
    }
    answer_all(due, S_CLEANUP);
}

void key_requests_end(const Thread& th) {
    end_those([&](const KeyWatch& w, const KeyRequest& r) { return !w.second && r.tid == th.tid && !r.outlives && !r.waits; }, S_CLEANUP);
}

void key_changed(const RegNode& n, u32 what) {
    Requests due;
    {
        std::lock_guard lk(watch_mutex());
        if (watches().empty()) return;
        for (const RegNode* k = &n; k; k = k->parent) {
            auto [at, end] = watches().equal_range(k);
            for (; at != end; ++at) {
                KeyWatch& w = *at->second;
                if (!(w.filter & what) || (k != &n && !w.tree)) continue;
                ++g_answers;
                if (w.requests.empty()) w.pending = !w.second;
                else take_all(w, due);
            }
        }
    }
    answer_all(due, S_ENUM_DIR);
}

void key_deleted(const RegNode& n) {
    end_those([&](const KeyWatch& w, const KeyRequest&) {
        const bool it = w.node.get() == &n && !w.second;
        g_answers += it;
        return it;
    }, S_CLEANUP);
}

void tell_key_changed(const RegNode& n, u32 what) {
    if (!ke::keys_watched()) return;
    const std::vector<u64> path = path_hashes(n);
    std::vector<u32> marks;
    for (u32 kind = 1; kind < DELETED; kind <<= 1) {
        if (!(what & kind)) continue;
        marks.push_back(key_mark(path.back(), kind, false));
        for (u64 h : path) marks.push_back(key_mark(h, kind, true));
    }
    ke::tell_key_watchers(marks);
}

void tell_key_deleted(const RegNode& n) {
    if (ke::keys_watched()) ke::tell_key_watchers({key_mark(path_hashes(n).back(), DELETED, false)});
}

void keys_moved(const RegNode* below) {
    {
        std::lock_guard lk(watch_mutex());
        if (watches().empty()) return;
    }
    if (below)
        end_those([&](const KeyWatch& w, const KeyRequest&) {
            const RegNode* k = w.node.get();
            while (k && k != below) k = k->parent;
            return k && !w.second;
        }, S_CLEANUP);
    make_filter_new();
}

void tell_keys_moved() {
    if (ke::keys_watched()) ke::tell_key_watchers({});
}

void look_at_told_keys() {
    static u64 seen = 0;
    RegistryLock lk;  // reads the journal
    std::lock_guard lk2(watch_mutex());
    if (g_answers == seen) make_filter_new();  // it was for nobody
    seen = g_answers;
}

}  // namespace pn
