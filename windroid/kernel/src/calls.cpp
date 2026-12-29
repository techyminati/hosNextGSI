#include "calls.hpp"

#include <unistd.h>

#include <cstdio>
#include <vector>

#include "log.hpp"
#include "syscall.hpp"
#include "thread.hpp"
#include "win32k/session.hpp"

namespace pn {

namespace {

u64 me() { return static_cast<u64>(getpid()) << 32 | static_cast<u32>(gettid()); }
i32 process_of(u64 who) { return static_cast<i32>(who >> 32); }

struct Mine {
    ThreadRecord* record = nullptr;
    ~Mine() {
        if (!record || record->who.load() != me()) return;
        record->doing = 0;
        record->locks = 0;
        record->who = 0;
    }
};
thread_local Mine t_mine;

std::mutex g_ending_mu;
std::vector<void (*)()>& ending_functions() {
    static auto* v = new std::vector<void (*)()>;
    return *v;
}

// Calls f with the records of a process, but this thread's own.
template <typename F>
void each(i32 host_pid, F f) {
    ThreadRecord* all = win32k::thread_records();
    for (int i = 0; i < kThreadRecords; ++i)
        if (u64 who = all[i].who.load(); who && process_of(who) == host_pid && who != me()) f(all[i], static_cast<u32>(who));
}

template <typename F>
bool until_none(u32 ms, const char* what, F busy) {
    ThreadRecord* found = nullptr;
    u32 tid = 0;
    for (u64 end = win32k::now_ms() + ms;; ::usleep(200)) {
        found = nullptr;
        each(getpid(), [&](ThreadRecord& r, u32 t) {
            if (busy(r)) found = &r, tid = t;
        });
        if (!found) return true;
        if (win32k::now_ms() >= end) break;
    }
    PN_INFO("[process] ends although thread %u %s %s (locks %x)", tid, what, call_name(found->doing).c_str(), found->locks.load());
    return false;
}

}  // namespace

ThreadRecord& my_record() {
    const u64 id = me();
    // A child of fork() has its parent's variables, but not its parent's threads.
    if (t_mine.record && t_mine.record->who.load(std::memory_order_relaxed) == id) return *t_mine.record;
    ThreadRecord* all = win32k::thread_records();
    for (u32 i = 0, at = static_cast<u32>(id) % kThreadRecords; i < kThreadRecords; ++i, at = (at + 1) % kThreadRecords) {
        u64 free = 0;
        if (!all[at].who.compare_exchange_strong(free, id) && free != id) continue;
        if (free == 0) all[at].doing = 0, all[at].locks = 0;
        t_mine.record = &all[at];
        return all[at];
    }
    fatal("session: too many threads");
}

ThreadRecord* record_of(u32 tid) {
    ThreadRecord* all = win32k::thread_records();
    for (int i = 0; i < kThreadRecords; ++i)
        if (u64 who = all[i].who.load(); who && static_cast<u32>(who) == tid) return &all[i];
    return nullptr;
}

std::string call_name(u32 doing) {
    if (!doing) return "nothing";
    const u32 service = (doing & ~(kDoingWait | kDoingUnwinds)) - 1;
    std::string name = service < 0x10000 ? syscall_name(service) : "?";
    if (name == "?") {  // the session's host has no table of them
        char number[24];
        std::snprintf(number, sizeof number, "%s %x", service < 0x10000 ? "system call" : "host work", service);
        name = number;
    }
    return name + (doing & kDoingWait ? ", waiting" : "");
}

void call_begins(u32 service) { my_record().doing = service + 1; }
void call_ends() { my_record().doing = 0; }
u32 call_leaves() { return my_record().doing.exchange(0); }
void call_returns(u32 before) { my_record().doing = before; }

Waiting::Waiting(std::unique_lock<std::mutex>* held, How h) : lk(held), how(h), before(my_record().doing.load()) {
    if (before) my_record().doing = before | kDoingWait | (how == Return ? kDoingUnwinds : 0);
}

Waiting::~Waiting() {
    if (!before) return;
    // First say that it goes on, then look whether it may: the thread that ends the process does it the
    // other way round, so one of the two sees the other.
    my_record().doing = before;
    if (how == Return || !ending()) return;
    if (lk && lk->owns_lock()) lk->unlock();
    park_thread();
}

bool Waiting::ending() const { return process_ending(); }

void on_ending(void (*f)()) {
    std::lock_guard lk(g_ending_mu);
    ending_functions().push_back(f);
}

void wake_for_end() {
    std::lock_guard lk(g_ending_mu);
    for (auto f : ending_functions()) f();
}

bool wait_for_calls(u32 ms) {
    return until_none(ms, "is in", [](ThreadRecord& r) {
        u32 d = r.doing.load();
        return d && (!(d & kDoingWait) || d & kDoingUnwinds);
    });
}

bool wait_for_locks(u32 ms) {
    return until_none(ms, "holds a lock in", [](ThreadRecord& r) { return r.locks.load() != 0; });
}

Left look_at(i32 host_pid) {
    Left l;
    each(host_pid, [&](ThreadRecord& r, u32) {
        u32 d = r.doing.load();
        if (d && !(d & kDoingWait)) l.doing = d;
        if (u32 k = r.locks.load()) l.locks |= k, l.lock_call = d;
    });
    return l;
}

}  // namespace pn
