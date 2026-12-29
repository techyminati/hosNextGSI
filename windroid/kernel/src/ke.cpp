#include "ke.hpp"

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <csignal>
#include <cstring>
#include <thread>
#include <unordered_map>

#include "calls.hpp"
#include "console.hpp"
#include "deaths.hpp"
#include "file.hpp"
#include "log.hpp"
#include "nt/condrv.hpp"
#include "nt/alpc.hpp"
#include "dcomp/driver.hpp"
#include "nt/keywatch.hpp"
#include "nt/protection.hpp"
#include "nt/security.hpp"
#include "nt/token.hpp"
#include "registry.hpp"
#include "syscall.hpp"
#include "thread.hpp"
#include "vm.hpp"
#include "nt/afd.hpp"
#include "win32k/dxgk.hpp"
#include "win32k/host.hpp"
#include "wow/wow.hpp"

namespace pn::ke {

using namespace win32k;

namespace {

struct Slot {
    std::atomic<u32> seq;    // changed when something this process may wait for did
    std::atomic<u32> mail;   // the same for messages of ports, whose readers look for themselves
    std::atomic<u32> readers;
    i32 host_pid;
    Cell* process;
    std::atomic<u32> key_news;     // it has to look at the registry's journal
    std::atomic<u32> waits_for_keys;
    std::atomic<u64> key_filter[KeyFilter::kBits / 64];
    std::atomic<u32> oplocks;      // that it holds
    std::atomic<u32> oplock_news;  // somebody waits for one
    i32 before;  // the host pid of who had the slot last, until it is gone,
    u64 before_end_by;  // which may take until then
};

struct State {
    ShmLock lock{LOCK_KE};
    Slot slots[kMaxProcesses];
    Cell* cells = nullptr;
    smap<sstring, Cell*> names;
    smap<sstring, std::basic_string<char, std::char_traits<char>, ShmAlloc<char>>> directories;  // with their security
    smap<sstring, sstring> shadows;
};

State& state() { return shared_state<State>(SLOT_KE); }

int g_slot = -1;
// This process's proxies. Guarded by the lock. While the last one of a cell goes another thread may make a new one, and that
// may be going, too: the cell is held until as many have been released as there were.
struct Proxy {
    std::weak_ptr<Object> newest;
    u32 count = 0;
};
std::unordered_map<Cell*, Proxy>& proxies() {
    static auto* m = new std::unordered_map<Cell*, Proxy>;
    return *m;
}

long futex(std::atomic<u32>* w, int op, u32 val) {
    return syscall(SYS_futex, reinterpret_cast<u32*>(w), op, val, nullptr, nullptr, 0);
}

Cell* new_cell(ObjType t) {
    State& s = state();
    Cell* c = shm_new<Cell>();
    c->type = t;
    c->next = s.cells;
    if (s.cells) s.cells->prev = c;
    s.cells = c;
    return c;
}

// The process has ended: its jobs hear of it.
void leave_jobs(Cell* process) {
    Job* first = process->job;
    process->job = nullptr;
    for (Job* j = first; j; j = j->parent) {
        if (j->active) --j->active;
        post(j, JOB_MSG_EXIT_PROCESS, process->pid);
        if (!j->active) post(j, JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
    }
    if (first) unref(first);
}

void drop(Cell* c, u64 bits) {
    c->holders &= ~bits;
    if (c->holders || c->in_flight.load()) return;
    State& s = state();
    if (c->type == ObjType::Job) {
        Job* j = c->job;
        j->cell = nullptr;
        if (j->flags() & 0x2000 /*KILL_ON_JOB_CLOSE*/) end_members(j, 0, 0);
        post(j, 0, 0);  // whoever tells its port looks
        unref(j);
    }
    if (!c->name.empty()) s.names.erase(sstr(upcase(str(c->name))));
    if (c->prev) c->prev->next = c->next;
    else s.cells = c->next;
    if (c->next) c->next->prev = c->prev;
    if (c->port) alpc_port_gone(c->port);
    if (c->block) shm_free(c->block);
    if (c->dcomp) dcomp::cell_gone(c);
    if (c->graphics) dxgk::shared_gone(c->graphics);
    c->magic = 0;
    shm_delete(c);
}

socklen_t address_of(i32 host_pid, sockaddr_un& a) {
    a = {};
    a.sun_family = AF_UNIX;
    int n = std::snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "pnt-%llx-%d", (unsigned long long)session_id(), host_pid);
    return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + static_cast<size_t>(n));
}

}  // namespace

bool in_job(const Cell* process, const Job* job) {
    for (const Job* j = process->job; j; j = j->parent)
        if (j == job) return true;
    return false;
}

bool frozen(const Cell* process) {
    for (const Job* j = process->job; j; j = j->parent)
        if (j->frozen) return true;
    return false;
}

void unref(Job* job) {
    while (job && --job->refs == 0) {
        Job* parent = job->parent;
        shm_delete(job);
        job = parent;
    }
}

void post(Job* job, u32 message, u64 pid) {
    if (message && (!job->port || !(job->filter >> message & 1))) return;
    u32 n = job->posted.load();
    if (message) {
        job->ring[n % Job::kRing] = {message, pid};
        job->posted.store(n + 1);
    }
    futex(&job->posted, FUTEX_WAKE, 0x7FFFFFFF);
}

void join(Cell* process, Job* job) {
    if (process->job && !job->parent && process->job != job) {  // a job inside the one it was in
        job->parent = process->job;
        ++job->parent->refs;
    }
    Job* before = process->job;
    process->job = job;
    ++job->refs;
    for (Job* j = job; j; j = j->parent) {
        bool was = false;
        for (Job* b = before; b; b = b->parent) was |= b == j;
        if (was) break;
        ++j->total;
        ++j->active;
        post(j, JOB_MSG_NEW_PROCESS, process->pid);
    }
    if (before) unref(before);
}

void end_members(Job* job, u32 status, i32 but) {
    for (Cell* p : processes()) {
        if (!in_job(p, job) || p->host_pid == but) continue;
        if (end_process(p->host_pid, status)) ++job->terminated;
    }
}

void lock() { state().lock.lock(); }
void unlock() { state().lock.unlock(); }
bool locked() { return session_has(SLOT_KE) && state().lock.mine(); }
u64 my_slot_bit() { return g_slot < 0 ? 0 : 1ull << g_slot; }

void wake_holders(u64 slots) {
    slots &= ~my_slot_bit();
    State& s = state();
    while (slots) {
        int i = __builtin_ctzll(slots);
        slots &= slots - 1;
        s.slots[i].seq.fetch_add(1);
        futex(&s.slots[i].seq, FUTEX_WAKE, 0x7FFFFFFF);
    }
}

void changed(Cell* c) { wake_holders(c->holders); }

static void ring(Slot& s) {
    s.mail.fetch_add(1);
    if (s.readers.load()) futex(&s.mail, FUTEX_WAKE, 0x7FFFFFFF);
}

void mail(Cell* c) {
    for (u64 slots = c->holders; slots; slots &= slots - 1) ring(state().slots[__builtin_ctzll(slots)]);
}

void mail_self() {
    if (g_slot >= 0) ring(state().slots[g_slot]);
}

u32 mail_seen() { return state().slots[g_slot].mail.load(); }

void wait_mail(u32 seen, const std::chrono::steady_clock::time_point* deadline) {
    Slot& s = state().slots[g_slot];
    timespec left{}, *timeout = nullptr;
    if (deadline) {
        i64 ns = std::max<i64>(0, std::chrono::nanoseconds(*deadline - std::chrono::steady_clock::now()).count());
        left = {static_cast<time_t>(ns / 1000000000), static_cast<long>(ns % 1000000000)};
        timeout = &left;
    }
    s.readers.fetch_add(1);
    Waiting w;
    syscall(SYS_futex, reinterpret_cast<u32*>(&s.mail), FUTEX_WAIT, seen, timeout, nullptr, 0);
    s.readers.fetch_sub(1);
}

// ---- proxies ------------------------------------------------------------------------------

static void adopt(Cell* c, const std::shared_ptr<Object>& o) {
    o->cell = c;
    c->holders |= my_slot_bit();
    Proxy& p = proxies()[c];
    p.newest = o;
    ++p.count;
    if (!c->name.empty()) o->name = str(c->name);
}

bool share(const std::shared_ptr<Object>& o) {
    Guard g;
    if (o->cell) return true;
    Cell* c = nullptr;
    switch (o->type) {
        case ObjType::Event: {
            auto* e = static_cast<Event*>(o.get());
            c = new_cell(o->type);
            c->manual = e->manual;
            c->state = e->local;
            c->times_set = e->times_set;
            break;
        }
        case ObjType::Semaphore: {
            auto* m = static_cast<Semaphore*>(o.get());
            c = new_cell(o->type);
            c->count = m->count;
            c->max = m->max;
            break;
        }
        case ObjType::Mutant: {
            auto* m = static_cast<Mutant*>(o.get());
            c = new_cell(o->type);
            c->owner = m->owner;
            c->recursion = m->recursion;
            break;
        }
        case ObjType::Job: {
            c = new_cell(o->type);
            c->job = shm_new<Job>();
            c->job->cell = c;
            break;
        }
        default: return false;
    }
    c->security.assign(o->security.data(), o->security.size());
    adopt(c, o);
    return true;
}

std::shared_ptr<Object> share_section(const Section& s, u64 align) {
    Guard g;
    Cell* c = new_cell(ObjType::Section);
    c->size = s.size;
    c->prot = s.prot;
    c->attrs = s.attrs;
    c->image = s.image;
    c->nt_path = sstr(s.nt_path);
    c->host_path.assign(s.host_path.data(), s.host_path.size());
    c->security.assign(s.security.data(), s.security.size());
    if (s.host_path.empty()) {
        c->block = shm_alloc(align_up(s.size, kPage) + align);
        c->mem = align_up(c->block, align);
    }
    return proxy(c);
}

std::shared_ptr<Object> proxy(Cell* c) {
    Guard g;
    if (auto it = proxies().find(c); it != proxies().end())
        if (auto o = it->second.newest.lock()) return o;
    std::shared_ptr<Object> o;
    switch (c->type) {
        case ObjType::Event: o = std::make_shared<Event>(c->manual, c->state); break;
        case ObjType::Semaphore: o = std::make_shared<Semaphore>(c->count, c->max); break;
        case ObjType::Mutant: o = std::make_shared<Mutant>(); break;
        case ObjType::Section: {
            auto s = std::make_shared<Section>();
            s->size = c->size;
            s->prot = c->prot;
            s->attrs = c->attrs;
            s->image = c->image;
            s->nt_path = str(c->nt_path);
            s->host_path.assign(c->host_path.data(), c->host_path.size());
            if (c->mem) {
                s->fd = fcntl(kSessionFd, F_DUPFD_CLOEXEC, 200);
                s->fd_base = c->mem - kSessionBase;
            } else {
                int file = s->image || closed_to_apps(s->host_path, false, 0x2 /*FILE_WRITE_DATA*/) ? -1 : ::open(s->host_path.c_str(), O_RDWR | O_CLOEXEC);
                s->use_file(file >= 0 ? file : ::open(s->host_path.c_str(), O_RDONLY | O_CLOEXEC));
                if (s->image) read_image_info(s->fd, s->img);
            }
            o = s;
            break;
        }
        case ObjType::Process: {
            auto p = std::make_shared<Process>();
            p->remote = true;
            p->host_pid = c->host_pid;
            p->pid = c->pid;
            p->peb = c->peb;
            p->params = c->params;
            p->peb32 = c->peb32;
            p->params32 = c->params32;
            p->main_tid = c->main_tid;
            p->image_path = str(c->nt_path);
            p->command_line = str(c->command_line);
            p->image = c->info;
            o = p;
            break;
        }
        case ObjType::Port: o = alpc_port_object(c); break;
        case ObjType::Job: o = std::make_shared<Generic>(ObjType::Job); break;
        case ObjType::Composition: o = dcomp::make_proxy(); break;
        case ObjType::Graphics: o = dxgk::make_shared_proxy(); break;
        default: fatal("ke: no proxy for a %s", type_name(c->type));
    }
    adopt(c, o);
    return o;
}

Cell* new_port_cell() { return new_cell(ObjType::Port); }

Cell* new_composition_cell(u64 body) {
    Guard g;
    Cell* c = new_cell(ObjType::Composition);
    c->dcomp = body;
    c->in_flight = 1;
    return c;
}

Cell* new_graphics_cell(u64 thing) {
    Guard g;
    Cell* c = new_cell(ObjType::Graphics);
    c->graphics = thing;
    c->in_flight = 1;
    return c;
}

void put(Cell* c) {
    for (u32 n = c->in_flight.load(); n > 1;)
        if (c->in_flight.compare_exchange_weak(n, n - 1)) return;
    Guard g;
    if (--c->in_flight == 0) drop(c, 0);
}

void permanent_event(const std::u16string& path) {
    Guard g;
    if (find_name(path)) return;
    Cell* c = new_cell(ObjType::Event);
    c->manual = true;
    c->in_flight = 1;  // like a message that is never received
    set_name(c, path);
}

std::vector<std::shared_ptr<Object>> local_ports() {
    std::vector<std::shared_ptr<Object>> v;
    for (auto& [c, p] : proxies())
        if (c->type == ObjType::Port)
            if (auto o = p.newest.lock()) v.push_back(o);
    return v;
}

void release(Cell* c) {
    Guard g;
    if (g_slot < 0) return;  // detach() has let go of everything already
    auto it = proxies().find(c);
    if (it == proxies().end()) fatal("ke: an object was released twice");
    if (--it->second.count) return;
    proxies().erase(it);
    drop(c, my_slot_bit());
}

void thread_ended(u64 tid) {
    Guard g;
    u64 wake = 0;
    for (Cell* c = state().cells; c; c = c->next)
        if (c->type == ObjType::Mutant && c->owner == tid) {
            c->owner = 0;
            c->recursion = 0;
            c->abandoned = true;
            wake |= c->holders;
        }
    if (wake) wake_holders(wake);
}

// ---- who waits for keys of the registry ----------------------------------------------------

void set_key_filter(const KeyFilter& f, bool any) {
    if (g_slot < 0) return;
    Slot& me = state().slots[g_slot];
    for (size_t i = 0; i < std::size(f.bits); ++i)
        if (me.key_filter[i].load(std::memory_order_relaxed) != f.bits[i]) me.key_filter[i] = f.bits[i];
    me.waits_for_keys = any;
}

bool keys_watched() {
    if (g_slot < 0) return false;
    for (int i = 0; i < kMaxProcesses; ++i)
        if (i != g_slot && state().slots[i].waits_for_keys) return true;
    return false;
}

void tell_key_watchers(const std::vector<u32>& marks) {
    for (int i = 0; i < kMaxProcesses; ++i) {
        Slot& s = state().slots[i];
        if (i == g_slot || !s.waits_for_keys) continue;
        auto has = [&](u32 bit) { return s.key_filter[bit % KeyFilter::kBits / 64] >> bit % 64 & 1; };
        if (!marks.empty() && std::none_of(marks.begin(), marks.end(), [&](u32 m) { return has(m) && has(m >> 16); })) continue;
        s.key_news = 1;
        s.seq.fetch_add(1);  // its bridge_loop() looks at this
        futex(&s.seq, FUTEX_WAKE, 0x7FFFFFFF);
    }
}

void set_oplocks(u32 count) { state().slots[g_slot].oplocks = count; }

bool oplocks_held() {
    for (const Slot& s : state().slots)
        if (s.oplocks) return true;
    return false;
}

void tell_oplock_holders() {
    for (Slot& s : state().slots) {
        if (!s.oplocks) continue;
        s.oplock_news = 1;
        s.seq.fetch_add(1);  // its bridge_loop() looks at this
        futex(&s.seq, FUTEX_WAKE, 0x7FFFFFFF);
    }
}

// ---- names --------------------------------------------------------------------------------

Cell* find_name(const std::u16string& path) {
    auto& n = state().names;
    auto it = n.find(sstr(upcase(path)));
    return it == n.end() ? nullptr : it->second;
}

void set_name(Cell* c, const std::u16string& path) {
    c->name = sstr(path);
    state().names[sstr(upcase(path))] = c;
    if (auto it = proxies().find(c); it != proxies().end())
        if (auto o = it->second.newest.lock()) o->name = path;
}

void remove_directory(const std::u16string& path) {
    Guard g;
    state().directories.erase(sstr(upcase(path)));
    state().shadows.erase(sstr(upcase(path)));
}

void add_directory(const std::u16string& path) {
    Guard g;
    state().directories[sstr(upcase(path))];
}

std::string directory_security(const std::u16string& path) {
    Guard g;
    auto& all = state().directories;
    auto it = all.find(sstr(upcase(path)));
    return it == all.end() ? std::string() : std::string(it->second.data(), it->second.size());
}

void set_directory_security(const std::u16string& path, const std::string& sd) {
    Guard g;
    state().directories[sstr(upcase(path))].assign(sd.data(), sd.size());
}

void set_shadow(const std::u16string& directory, const std::u16string& behind) {
    Guard g;
    state().shadows[sstr(upcase(directory))] = sstr(behind);
}

std::u16string shadow(const std::u16string& directory) {
    Guard g;
    auto& all = state().shadows;
    auto it = all.find(sstr(upcase(directory)));
    return it == all.end() ? std::u16string() : str(it->second);
}

bool has_directory(const std::u16string& path) {
    Guard g;
    return state().directories.count(sstr(upcase(path))) != 0;
}

std::vector<std::pair<std::u16string, ObjType>> names_in(const std::u16string& directory) {
    Guard g;
    std::u16string prefix = upcase(directory);
    if (prefix.empty() || prefix.back() != u'\\') prefix += u'\\';
    std::vector<std::pair<std::u16string, ObjType>> out;
    for (auto& [k, c] : state().names) {
        std::u16string key = str(k);
        if (key.size() > prefix.size() && key.compare(0, prefix.size(), prefix) == 0 &&
            key.find(u'\\', prefix.size()) == std::u16string::npos)
            out.emplace_back(str(c->name).substr(prefix.size()), c->type);
    }
    return out;
}

// ---- processes ----------------------------------------------------------------------------

void attach(u64 parent_pid) {
    announce_life();
    Guard g;
    State& s = state();
    for (int i = 0; i < kMaxProcesses && g_slot < 0; ++i)
        if (!s.slots[i].host_pid) g_slot = i;
    if (g_slot < 0) fatal("too many processes in the session");
    Slot& me = s.slots[g_slot];
    me.waits_for_keys = me.key_news = me.oplocks = me.oplock_news = 0;  // of who had the slot before
    me.host_pid = getpid();
    Cell* c = new_cell(ObjType::Process);
    c->pid = static_cast<u64>(getpid()) * 8;
    c->host_pid = getpid();
    c->parent = parent_pid;
    me.process = c;
    adopt(c, process_ref());
}

// Something has ended that was set to be critical (NtSetInformationProcess, NtSetInformationThread). Windows stops there
// with a bug check and starts again; so does the session (DESIGN 3.7a). Lock held.
static void critical_end(const Cell& p, u64 tid, u32 status) {
    if (status == 0x40010004) return;  // DBG_TERMINATE_PROCESS: the session ends already (end_all)
    // Without a display there is no host yet that could end anything.
    if (session_has(SLOT_DISPLAY) && !end_session(true)) return;
    logf("[process] WINDOWS HAS TO START AGAIN: the critical %s %llu has ended with 0x%x (process %llu: %s)", tid ? "thread" : "process",
         (unsigned long long)(tid ? tid : p.pid), status, (unsigned long long)p.pid, narrow(str(p.command_line)).c_str());
}

void critical_thread_ended(u64 tid, u32 status) {
    Guard g;
    if (g_slot < 0) return;
    Cell* p = state().slots[g_slot].process;
    if (p->kept.critical_threads) --p->kept.critical_threads;
    critical_end(*p, tid, status);
}

// Takes from a process what it has; lock held. Its slot is free afterwards.
static void take_all(int slot, u32 status) {
    State& s = state();
    Slot& its = s.slots[slot];
    const u64 bit = 1ull << slot, pid = static_cast<u64>(its.host_pid) * 8;
    u64 wake = 0;
    if (its.process) {
        if (its.process->kept.critical || its.process->kept.critical_threads) critical_end(*its.process, 0, status);
        its.process->exit_status = status;
        its.process->ended = true;
        leave_jobs(its.process);
    }
    for (Cell *c = s.cells, *next; c; c = next) {
        // What goes with this one (the messages of a port, with the handles in them) may take others along, but not the next.
        next = c->next;
        if (next) ++next->in_flight;
        const bool mine = c->holders & bit;
        if (mine && c->type == ObjType::Mutant && c->owner && process_of_thread(c->owner) == pid) {
            c->owner = 0;
            c->recursion = 0;
            c->abandoned = true;
        }
        if (mine) wake |= c->holders;
        if (mine || (!c->holders && !c->in_flight.load())) drop(c, bit);
        if (next) --next->in_flight;
    }
    its.process = nullptr;
    its.before = its.host_pid, its.before_end_by = now_ms() + 5000;
    its.host_pid = 0;
    wake_holders(wake & ~bit);
}

void detach(u32 status) {
    Guard g;
    if (g_slot < 0) return;
    // Threads that are still running may use a cell once more; the memory is not theirs any longer,
    // so nothing of this process may touch the state after this.
    const int slot = g_slot;
    g_slot = -1;
    take_all(slot, status);
    announce_end(status);
}

static int slot_of(i32 host_pid) {
    if (!session_has(SLOT_KE) || host_pid <= 0) return -1;
    for (int i = 0; i < kMaxProcesses; ++i)
        if (state().slots[i].host_pid == host_pid) return i;
    return -1;
}

bool end_process(i32 host_pid, u32 status) {
    Guard g;
    int i = slot_of(host_pid);
    Cell* p = i < 0 ? nullptr : state().slots[i].process;
    if (!p || p->end_by) return false;
    p->end_status = status;
    p->end_by = now_ms() + 5000;
    // Its bridge_loop() looks at this.
    Slot& s = state().slots[i];
    s.seq.fetch_add(1);
    futex(&s.seq, FUTEX_WAKE, 0x7FFFFFFF);
    return true;
}

static bool still_there(Slot& s) {  // who had the slot last
    if (s.before && kill(s.before, 0) != 0) s.before = 0;
    return s.before;
}

std::vector<i32> overdue() {
    std::vector<i32> all;
    if (!session_has(SLOT_KE)) return all;
    Guard g;
    for (auto& s : state().slots) {
        if (s.host_pid > 0 && s.process && s.process->end_by && s.process->end_by < now_ms()) all.push_back(s.host_pid);
        if (still_there(s) && s.before_end_by < now_ms()) all.push_back(s.before);
    }
    return all;
}

bool bury(i32 host_pid, u32& status) {
    if (!session_has(SLOT_KE)) return false;
    Guard g;
    int i = slot_of(host_pid);
    if (i < 0) return false;
    const Cell* p = state().slots[i].process;
    status = p && p->end_by ? p->end_status : 0xC0000005;
    take_all(i, status);
    return true;
}

int leaving() {
    int n = 0;
    for (auto& s : state().slots) n += (s.host_pid > 0 && s.process && s.process->end_by) + still_there(s);
    return n;
}

bool present(i32 host_pid) { return host_pid > 0 && (slot_of(host_pid) >= 0 || kill(host_pid, 0) == 0); }

void end_all() {
    if (!session_has(SLOT_KE)) return;
    std::vector<i32> all;
    {
        Guard g;
        for (auto& s : state().slots)
            if (s.host_pid > 0) all.push_back(s.host_pid);
    }
    for (i32 pid : all) end_process(pid, 0x40010004);  // DBG_TERMINATE_PROCESS, as when Windows shuts down
    auto left = [&] { return std::count_if(all.begin(), all.end(), [](i32 pid) { return slot_of(pid) >= 0; }); };
    for (int i = 0; i < 3000 && left(); ++i) usleep(1000);
    for (i32 pid : all)
        if (slot_of(pid) >= 0) kill_at_boundary(pid);
}

std::vector<u32> user_programs() {
    std::vector<u32> out;
    if (!session_has(SLOT_KE)) return out;
    Guard g;
    for (auto& s : state().slots)
        if (s.host_pid > 0 && s.process && (s.process->token & 0xF) == 0 && process_alive(static_cast<u32>(s.host_pid) * 8))
            out.push_back(static_cast<u32>(s.host_pid) * 8);
    return out;
}

std::vector<Cell*> processes() {
    std::vector<Cell*> out;
    for (Slot& s : state().slots)
        if (s.host_pid && s.process) out.push_back(s.process);
    return out;
}

std::shared_ptr<Process> open_process(u64 pid) {
    for (const StandIn& s : stand_ins) {
        if (s.pid != pid) continue;
        auto p = std::make_shared<Process>();
        p->remote = p->stand_in = true;
        p->pid = pid;
        p->session = s.session;
        p->image_path = pid == 4 ? u"" : std::u16string(u"\\??\\C:\\Windows\\System32\\") + s.name;
        p->command_line = s.name;
        return p;
    }
    Guard g;
    for (Cell* c : processes())
        if (c->pid == pid) return std::static_pointer_cast<Process>(proxy(c));
    return nullptr;
}

void adopt_process(u64 pid, const std::shared_ptr<Process>& p) {
    Guard g;
    for (Cell* c : processes())
        if (c->pid == pid) adopt(c, p);
}

u64 process_of_thread(u64 tid) {
    char path[48], buf[1024];
    std::snprintf(path, sizeof path, "/proc/%llu/status", (unsigned long long)(tid / 8));
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = ::read(fd, buf, sizeof buf - 1);
    ::close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    const char* t = std::strstr(buf, "Tgid:");
    return t ? std::strtoull(t + 5, nullptr, 10) * 8 : 0;
}

// ---- objects on the way -------------------------------------------------------------------

bool encode_object(const std::shared_ptr<Object>& o, SpecHandle& h, std::vector<int>& fds) {
    auto send_fd = [&](int fd) {
        int d = fd < 0 ? -1 : fcntl(fd, F_DUPFD_CLOEXEC, 3);
        if (d < 0) return false;
        h.fd = static_cast<int>(fds.size());
        fds.push_back(d);
        return true;
    };
    switch (o->type) {
        case ObjType::File: {
            auto* f = static_cast<File*>(o.get());
            h.options = f->options;
            h.dev = static_cast<u8>(f->dev);
            if (f->dev == Device::Console) {
                h.kind = 1;
                h.part = f->part;
                return true;
            }
            h.kind = 0;
            h.part = f->part;
            h.directory = f->directory;
            h.nt_path = f->nt_path;
            h.host_path = f->dev == Device::Afd ? afd_encode(*f) : f->dev == Device::ConDrv ? condrv_encode(*f) : f->dev == Device::Pipe ? pipe_encode(*f) : f->host_path;
            return send_fd(f->fd);
        }
        case ObjType::Token: {
            h.kind = 4;
            h.size = token_state(o.get());
            return true;
        }
        case ObjType::Key:
            h.kind = 5;
            h.nt_path = key_path(o.get());
            return true;
        case ObjType::Directory:
            h.kind = 7;
            h.nt_path = o->name;
            return true;
        case ObjType::Thread: {
            auto* t = static_cast<Thread*>(o.get());
            auto p = t->remote ? t->remote : process_ref();
            if (!p->cell) return false;
            h.kind = 6;
            h.cell = reinterpret_cast<u64>(p->cell);
            h.size = t->tid;
            p->cell->in_flight++;
            return true;
        }
        case ObjType::Section:
            if (!o->cell) {
                auto* s = static_cast<Section*>(o.get());
                h.kind = 3;
                h.size = s->size;
                h.prot = s->prot;
                h.sec = s->attrs;
                h.security = s->security;
                h.directory = s->image;
                h.nt_path = s->nt_path;
                h.host_path = s->host_path;
                return send_fd(s->fd);
            }
            break;
        default: break;
    }
    if (!o->cell) {
        std::lock_guard lk(wait_mutex());
        if (!share(o)) return false;
    }
    h.kind = 2;
    h.cell = reinterpret_cast<u64>(o->cell);
    o->cell->in_flight++;
    return true;
}

// A file as an app gets it from another program: only to read where the app itself could not change it.
static int as_given(int fd, const std::string& host_path, bool no_data) {
    if (fd < 0 || no_data || host_path.empty() || !closed_to_apps(host_path, false, 0x2 /*FILE_WRITE_DATA*/)) return fd;
    const int own = reopen_file(fd, true);
    ::close(fd);
    return own;
}

std::shared_ptr<Object> decode_object(const SpecHandle& h, std::vector<int>& fds) {
    auto take_fd = [&]() {
        if (h.fd < 0 || h.fd >= static_cast<int>(fds.size())) return -1;
        int fd = fds[static_cast<size_t>(h.fd)];
        fds[static_cast<size_t>(h.fd)] = -1;
        return fd;
    };
    switch (h.kind) {
        case 0: {
            int fd = take_fd();
            if (h.dev == static_cast<u8>(Device::Disk)) fd = as_given(fd, h.host_path, h.directory);
            if (fd < 0) return nullptr;
            auto f = make_fd_file(fd, true, static_cast<Device>(h.dev));
            f->host_path = h.host_path;
            f->nt_path = h.nt_path;
            f->directory = h.directory;
            f->access = h.access;
            f->options = h.options;
            f->part = h.part;
            if (f->dev == Device::Afd) afd_decode(*f, h.host_path), f->host_path.clear();
            if (f->dev == Device::ConDrv) condrv_decode(*f, h.host_path), f->host_path.clear();
            if (f->dev == Device::Pipe) pipe_decode(*f, h.host_path), f->host_path.clear();
            return f;
        }
        case 1: {
            auto f = console_file(static_cast<ConKind>(h.part));
            f->access = h.access;
            f->options = h.options;
            return f;
        }
        case 2: {
            Guard g;
            Cell* c = reinterpret_cast<Cell*>(h.cell);
            auto o = proxy(c);
            c->in_flight--;
            return o;
        }
        case 3: {
            auto s = std::make_shared<Section>();
            s->fd = as_given(take_fd(), h.host_path, h.directory);  // the views of an image are copies
            s->size = h.size;
            s->prot = h.prot;
            s->attrs = h.sec;
            s->security = h.security;
            s->image = h.directory;
            s->nt_path = h.nt_path;
            s->host_path = h.host_path;
            if (s->image) read_image_info(s->fd, s->img);
            return s;
        }
        case 4: return make_token(h.size);
        case 5: return open_key_path(h.nt_path);
        case 6: {
            Guard g;
            Cell* c = reinterpret_cast<Cell*>(h.cell);
            auto p = std::static_pointer_cast<Process>(proxy(c));
            c->in_flight--;
            if (!p->remote) return find_thread(h.size);
            return remote_thread(p, h.size);
        }
        case 7: {
            auto d = std::make_shared<Generic>(ObjType::Directory);
            d->name = h.nt_path;
            return d;
        }
    }
    return nullptr;
}

// ---- calls between processes ----------------------------------------------------------------

namespace {

std::string pack(const Message& m) {
    std::string s(4, '\0');
    auto raw = [&](const void* p, size_t n) { s.append(static_cast<const char*>(p), n); };
    raw(&m.op, 4);
    raw(&m.status, 4);
    raw(m.a, sizeof m.a);
    u32 n = static_cast<u32>(m.objects.size());
    raw(&n, 4);
    for (auto& h : m.objects) s += encode_handle(h);
    u32 len = static_cast<u32>(s.size() - 4);
    std::memcpy(s.data(), &len, 4);
    return s;
}

bool unpack(const std::string& s, Message& m) {
    constexpr size_t kFixed = 8 + sizeof m.a + 4;
    if (s.size() < kFixed) return false;
    std::memcpy(&m.op, s.data(), 4);
    std::memcpy(&m.status, s.data() + 4, 4);
    std::memcpy(m.a, s.data() + 8, sizeof m.a);
    u32 n;
    std::memcpy(&n, s.data() + 8 + sizeof m.a, 4);
    size_t at = kFixed;
    for (u32 i = 0; i < n; ++i) {
        SpecHandle h;
        if (!decode_handle(s, at, h)) return false;
        m.objects.push_back(std::move(h));
    }
    return true;
}

bool send_message(int sock, const Message& m) {
    std::string s = pack(m);
    return send_fds(sock, s.data(), s.size(), m.fds);
}

bool receive_message(int sock, Message& m) {
    std::string s;
    char buf[4096];
    u32 want = 4;
    while (s.size() < want) {
        ssize_t n = recv_fds(sock, buf, sizeof buf, m.fds);
        if (n <= 0) return false;
        s.append(buf, static_cast<size_t>(n));
        if (want == 4 && s.size() >= 4) {
            std::memcpy(&want, s.data(), 4);
            if (want > (16u << 20)) return false;
            want += 4;
        }
    }
    return unpack(s.substr(4), m);
}

void answer(Message& q, Message& a) {
    auto& as = AddressSpace::get();
    switch (q.op) {
        case RpcOp::Allocate: {  // (base, size, type, prot, zero_bits)
            a.a[0] = q.a[0];
            a.a[1] = q.a[1];
            VmPlacement where;
            where.zero_bits = q.a[4];
            a.status = as.allocate(a.a[0], a.a[1], static_cast<u32>(q.a[2]), static_cast<u32>(q.a[3]), where);
            break;
        }
        case RpcOp::Free:  // (base, size, type)
            a.a[0] = q.a[0];
            a.a[1] = q.a[1];
            a.status = as.free(a.a[0], a.a[1], static_cast<u32>(q.a[2]));
            break;
        case RpcOp::Protect: {  // (base, size, prot)
            a.a[0] = q.a[0];
            a.a[1] = q.a[1];
            u32 old = 0;
            a.status = as.protect(a.a[0], a.a[1], static_cast<u32>(q.a[2]), old);
            a.a[2] = old;
            break;
        }
        case RpcOp::MapView: {
            auto sec = q.objects.empty() ? nullptr : decode_object(q.objects[0], q.fds);
            if (!sec || sec->type != ObjType::Section) {
                a.status = st::INVALID_HANDLE;
                break;
            }
            ViewPlace v{q.a[0], q.a[1], q.a[2], static_cast<u32>(q.a[3]), static_cast<u32>(q.a[4]), q.a[5]};
            a.status = place_view(std::static_pointer_cast<Section>(sec), v);
            a.a[0] = v.base;
            a.a[1] = v.size;
            a.a[2] = v.offset;
            break;
        }
        case RpcOp::UnmapView: a.status = as.unmap_view(q.a[0], q.a[1] != 0); break;
        case RpcOp::Query: {  // (address): MEMORY_BASIC_INFORMATION in a
            MemInfo mi;
            static_assert(sizeof(MemInfo) <= sizeof(a.a));
            a.status = as.query(q.a[0], mi) ? st::SUCCESS : st::INVALID_PARAMETER;
            std::memcpy(a.a, &mi, sizeof(mi));
            break;
        }
        case RpcOp::CloseHandle:
            a.status = handles().close(q.a[0]);
            break;
        case RpcOp::TakeHandle: {  // (handle, DUPLICATE_* options)
            HandleEntry e;
            std::shared_ptr<Object> o;
            if (q.a[0] == kCurrentProcess) {
                o = process_ref();
                e.access = 0x1FFFFF;
            } else if (handles().entry(q.a[0], e)) {
                o = e.obj;
            }
            if (!o) {
                a.status = st::INVALID_HANDLE;
                break;
            }
            SpecHandle h;
            h.access = e.access;
            h.attributes = e.attributes;
            if (!encode_object(o, h, a.fds)) {
                PN_INFO("[object] a %s cannot go to another process", type_name(o->type));
                a.status = st::NOT_SUPPORTED;
                break;
            }
            a.objects.push_back(std::move(h));
            if (q.a[1] & 1) handles().close(q.a[0]);
            break;
        }
        case RpcOp::GiveHandle: {
            auto o = q.objects.empty() ? nullptr : decode_object(q.objects[0], q.fds);
            if (!o) {
                a.status = st::INVALID_HANDLE;
                break;
            }
            u32 access = q.objects[0].access;
            a.status = open_rights(*o, access);
            if (nt_success(a.status)) a.a[0] = handles().insert(o, access, q.objects[0].attributes);
            break;
        }
        case RpcOp::ConsoleReference: {
            auto f = condrv_reference();
            SpecHandle h;
            if (!f || !encode_object(f, h, a.fds)) a.status = st::INVALID_HANDLE;
            else a.objects.push_back(std::move(h));
            break;
        }
        case RpcOp::ConsoleControl: {
            // The new thread takes over this one's signal mask, and Windows threads need theirs open.
            sigset_t none, mine;
            sigemptyset(&none);
            pthread_sigmask(SIG_SETMASK, &none, &mine);
            a.status = run_control_handlers(static_cast<u32>(q.a[0]));
            pthread_sigmask(SIG_SETMASK, &mine, nullptr);
            break;
        }
        case RpcOp::JobChanged: freeze_threads(); break;
        case RpcOp::ControlThread: {
            auto th = find_thread(q.a[0]);
            u32 previous = 0;
            a.status = !th ? st::THREAD_IS_TERMINATING : q.a[1] ? suspend_thread(*th, previous) : resume_thread(*th, previous);
            a.a[0] = previous;
            break;
        }
        case RpcOp::DrainUnmaps: dcomp::drain_unmaps(); break;
        case RpcOp::KsecVm: answer_ksec_vm(q, a); break;
        default: a.status = st::NOT_IMPLEMENTED; break;
    }
}

void close_all(std::vector<int>& fds) {
    for (int fd : fds)
        if (fd >= 0) ::close(fd);
    fds.clear();
}

void listen_loop(int listener) {
    block_signals();
    for (;;) {
        pollfd p[] = {{listener, POLLIN, 0}, {host_connection(), 0, 0}};  // of a closed one poll always tells
        if (::poll(p, 2, -1) < 0) continue;
        if (p[1].revents) {
            // The session's host ends the others before it goes. This time it did not: Android has killed it. Nobody is
            // there any more who would take away what is left of the session, which may be half changed.
            if (process().exiting) return;
            PN_INFO("[session] the host has died: this process ends, too");
            _exit(4);
        }
        int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            return;
        }
        ucred who{};
        socklen_t n = sizeof who;
        Message q, a;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &who, &n) == 0 && who.uid == getuid() && receive_message(fd, q)) {
            // Until its last step it could still do what is asked. Whoever has heard of its end would wonder.
            if (process().exited) a.status = st::PROCESS_IS_TERMINATING;
            else answer(q, a);
            send_message(fd, a);
        }
        close_all(q.fds);
        close_all(a.fds);
        ::close(fd);
    }
}

bool asked_to_end(u32& status) {
    Guard g;
    const Cell* p = g_slot < 0 ? nullptr : state().slots[g_slot].process;
    if (!p || !p->end_by) return false;
    status = p->end_status;
    return true;
}

void bridge_loop(std::atomic<u32>* seq) {
    block_signals();
    bool ending = false;
    for (;;) {
        u32 seen = seq->load();
        if (u32 status = 0; !ending && asked_to_end(status)) {
            ending = true;
            std::thread([status] {
                block_signals();
                exit_process(status);
            }).detach();
        }
        {
            std::lock_guard lk(wait_mutex());
            alpc_announce();
            wake_shared();
        }
        dxgk::look_again();
        if (const int slot = g_slot; slot >= 0 && state().slots[slot].key_news.exchange(0)) look_at_told_keys();
        if (const int slot = g_slot; slot >= 0 && state().slots[slot].oplock_news.exchange(0)) look_at_oplocks();
        while (seq->load() == seen) futex(seq, FUTEX_WAIT, seen);
    }
}

}  // namespace

bool call(i32 host_pid, Message& in, Message& out) {
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    sockaddr_un a;
    socklen_t n = address_of(host_pid, a);
    timeval tv{15, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    bool ok = ::connect(fd, reinterpret_cast<sockaddr*>(&a), n) == 0 && send_message(fd, in) && receive_message(fd, out);
    ::close(fd);
    close_all(in.fds);
    return ok;
}

void start() {
    {
        Guard g;
        Cell* c = state().slots[g_slot].process;
        Process& p = process();
        c->peb = p.peb;
        c->params = p.params;
        c->peb32 = wow::peb32();
        c->params32 = wow::params32();
        c->main_tid = p.main_tid;
        c->nt_path = sstr(p.image_path);
        c->command_line = sstr(p.command_line);
        c->info = p.image;
        c->token = token_state(process_token().get());
    }
    int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un a;
    socklen_t n = address_of(getpid(), a);
    if (s < 0 || ::bind(s, reinterpret_cast<sockaddr*>(&a), n) != 0 || ::listen(s, 16) != 0)
        fatal("ke: cannot listen for other processes: %s", strerror(errno));
    std::thread(listen_loop, s).detach();
    std::thread(bridge_loop, &state().slots[g_slot].seq).detach();
}

}  // namespace pn::ke
