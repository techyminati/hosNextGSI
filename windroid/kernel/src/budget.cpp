#include "budget.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <vector>

#include "calls.hpp"
#include "ke.hpp"
#include "log.hpp"
#include "nt/token.hpp"
#include "win32k/session.hpp"

namespace pn::budget {

namespace {

using win32k::now_ms;

constexpr int kUsual = 28;     // POCKETNT_PROCESSES
constexpr int kOver = 3;       // so many more start when there is no app to end,
constexpr int kMost = 29;      // but no more than this: with the app's two spare ones (POCKETNT_CANARY) and one of another app 32,
                               // which Android still allows. One more has a place if it has waited in vain: that is the last
constexpr int kLess = 3;       // when Android has begun to end processes of the app
constexpr u32 kEnded = 1;      // the status with which psmsrv.dll ends an app's job
// In ms:
constexpr u64 kSettled = 1000;   // an app has to be suspended for so long: Windows makes jobs that are, and lets them go on when the app is in
// How long a start waits for a place:
constexpr u64 kBefore = 1200;    // before it gets the last one: longer than kSettled, so that an app just suspended goes first
constexpr u64 kPatience = 5000;  // before it is refused; somebody looks at the screen
constexpr u64 kLeaving = 3000;   // and longer, if somebody is about to end: who does not is killed after 5 s
constexpr u64 kSetup = 60000;    // our service: nobody looks, but what it was to do would be lost
constexpr u64 kFull = 500;       // a task: a process that was just made counts twice for a moment
constexpr u64 kIdle = 10000;     // for so long a helper has used no processor time before it is taken for idle

// These help an app for a moment and stay for minutes in case of more. They start anew when they are wanted.
constexpr const char* kHelpers[] = {"backgroundTaskHost.exe", "smartscreen.exe"};
// What runs for Windows itself or for an app that is not seen. The same service starts these and the user's programs, so
// that only the names tell them apart. The speech runtime waits for "Hey Cortana".
constexpr const char* kTasks[] = {"backgroundTaskHost.exe", "Groveler.exe", "SecTask.exe", "SpeechRuntime.exe", "UpdateUEFIDb.exe", "wermgr.exe"};
struct Helper {
    i32 pid = 0;
    u64 used = 0, since = 0;  // its processor time, and when it was last another
};

struct State {
    // The host's and the zygote's children. In the app the host is the zygote as well, and is counted as one more. When a
    // program is started from a shell there are two processes more and that program: they are left out, so that the numbers
    // are those of the app.
    std::atomic<i32> children{0};
    std::atomic<i32> limit{kUsual};  // 0: none
    std::atomic<i32> keep{0};  // POCKETNT_SUSPENDED: so many apps may stay suspended, 0: all
    Helper helpers[8];         // watch() looks at them. The lock of ke.hpp
};
State* g_state = nullptr;

State& state() { return win32k::shared_state<State>(win32k::SLOT_BUDGET); }
int most(int limit) { return std::max(limit, std::min(limit + kOver, kMost)); }

// All with the lock of ke.hpp.
int starting() {
    int n = 0;
    for (ke::Cell* p : ke::processes()) n += static_cast<int>(p->starting);
    return n;
}
int running() { return 1 + state().children.load() + starting(); }  // and those about to

std::string name_of(const std::u16string& path) { return narrow(path.substr(path.find_last_of(u'\\') + 1)); }

bool is_one_of(const std::string& name, auto& names) {
    return std::any_of(std::begin(names), std::end(names), [&](const char* n) { return name == n; });
}

const ke::Job* frozen_job(const ke::Cell* p) {
    const ke::Job* outer = nullptr;
    for (const ke::Job* j = p->job; j; j = j->parent)
        if (j->frozen) outer = j;
    return outer;
}

u64 front_until(const ke::Cell* p) {
    u64 t = 0;
    for (const ke::Job* j = p->job; j; j = j->parent) t = std::max(t, j->front_until);
    return t;
}

struct App {
    const ke::Job* job;
    u64 since;
    std::u16string image;
    bool last = false;  // it was in front before the one that is now
};

// The apps that are suspended, the one longest ago first, but the one that was in front last at the end. Not among them: one of
// whose package something runs, such as a background task in a process of its own. The app in front is none of them either way,
// because Windows does not suspend it.
std::vector<App> suspended() {
    struct Seen {
        App app;
        u64 token;
        bool needed;  // Windows does not go on without it
        u64 front;
        u32 package = 0;
    };
    std::vector<Seen> all;
    {
        ke::Guard g;
        for (ke::Cell* p : ke::processes()) {
            if (p->end_by || p->ended) continue;
            const ke::Job* j = frozen_job(p);
            all.push_back({{j, j ? j->frozen_since : 0, win32k::str(p->nt_path)}, p->token,
                           p->kept.critical || p->kept.critical_threads, front_until(p)});
        }
    }
    u64 last = 1;  // of all, for it may be Start
    for (auto& s : all) last = std::max(last, s.front);
    for (auto& s : all) s.package = identity_of(*make_token(s.token))->container;
    std::vector<App> apps;
    for (auto& s : all) {
        if (!s.app.job || std::any_of(apps.begin(), apps.end(), [&](App& a) { return a.job == s.app.job; })) continue;
        const bool spared = std::any_of(all.begin(), all.end(), [&](Seen& o) {  // one of the job's processes, and with it all
            return o.app.job == s.app.job && (o.needed || (o.package && std::any_of(all.begin(), all.end(), [&](Seen& other) {
                                                  return !other.app.job && other.package == o.package;
                                              })));
        });
        s.app.last = s.front == last;
        if (!spared && now_ms() - s.app.since >= kSettled) apps.push_back(s.app);
    }
    std::sort(apps.begin(), apps.end(), [](App& a, App& b) { return std::pair(a.last, a.since) < std::pair(b.last, b.since); });
    return apps;
}

// Ends an app; it is gone a moment later. How many processes these are, 0 if it goes on again or has ended meanwhile. Lock held.
int end(const App& a) {
    int n = 0;
    for (ke::Cell* p : ke::processes()) n += !p->end_by && frozen_job(p) == a.job && a.job->frozen_since == a.since;
    if (n) ke::end_members(const_cast<ke::Job*>(a.job), kEnded, 0);
    return n;
}

// Ends the app that was suspended the longest time ago; the one that was in front last only if it has to be. False: there is none.
bool end_one(bool has_to_be) {
    for (App& a : suspended()) {
        if (a.last && !has_to_be) return false;
        ke::Guard g;
        const int before = running() - ke::leaving(), n = end(a);
        if (!n) continue;
        logf("[process] BUDGET: ended %s (suspended for %llu s), %d left", name_of(a.image).c_str(),
             (unsigned long long)((now_ms() - a.since) / 1000), before - n);
        return true;
    }
    return false;
}

// Ends those suspended the longest time ago until no more than so many are left. The host of a background task is not
// counted: it is small, and Windows ends it by itself after two minutes or so.
void keep_only(size_t most) {
    std::vector<App> apps = suspended();
    std::erase_if(apps, [](App& a) { return name_of(a.image) == "backgroundTaskHost.exe"; });
    for (size_t left = apps.size(); const App& a : apps) {
        if (left <= most) return;
        --left;
        ke::Guard g;
        if (end(a)) logf("[process] SUSPENDED: ended %s (suspended for %llu s), %zu kept", name_of(a.image).c_str(),
                         (unsigned long long)((now_ms() - a.since) / 1000), left);
    }
}

struct Times {
    u64 born = 0, used = 0;  // when it was started, and the processor time that it had, in ticks
};
Times times(i32 pid) {  // born 0: there is no such process, or it has ended
    char path[48], line[512];
    std::snprintf(path, sizeof path, "/proc/%d/stat", pid);
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    const ssize_t n = ::read(fd, line, sizeof line - 1);
    ::close(fd);
    if (n <= 0) return {};
    line[n] = 0;
    const char* at = std::strrchr(line, ')');  // then a space, the state, and numbers
    if (!at || !at[1] || std::strchr("ZX", at[2])) return {};
    Times t;
    for (int field = 3; (at = std::strchr(at + 1, ' ')) && field <= 22; ++field) {
        if (field == 14 || field == 15) t.used += std::strtoull(at, nullptr, 10);
        if (field == 22) t.born = std::strtoull(at, nullptr, 10);
    }
    return t;
}
u64 birth(i32 pid) { return times(pid).born; }

// Once a second.
void look_at_helpers() {
    Helper* const helpers = state().helpers;
    ke::Guard g;
    for (Helper* h = helpers; h < std::end(state().helpers); ++h)
        if (h->pid && !times(h->pid).born) *h = {};
    for (ke::Cell* p : ke::processes()) {
        const std::string name = name_of(win32k::str(p->nt_path));
        if (p->end_by || p->ended || !is_one_of(name, kHelpers)) continue;
        Helper* h = std::find_if(helpers, std::end(state().helpers), [&](Helper& x) { return x.pid == p->host_pid; });
        if (h == std::end(state().helpers)) h = std::find_if(helpers, h, [](Helper& x) { return !x.pid; });
        if (h == std::end(state().helpers)) return;
        const u64 used = times(p->host_pid).used;
        if (h->pid != p->host_pid || h->used != used) *h = {p->host_pid, used, now_ms()};
    }
}

// Ends the helper that has been idle the longest. False: there is none.
bool end_helper() {
    ke::Guard g;
    Helper* idle = nullptr;
    for (Helper& h : state().helpers)
        if (h.pid && now_ms() - h.since >= kIdle && (!idle || h.since < idle->since)) idle = &h;
    if (!idle) return false;
    const Helper h = std::exchange(*idle, {});
    for (ke::Cell* p : ke::processes()) {
        if (p->host_pid != h.pid || p->ended) continue;
        const std::string name = name_of(win32k::str(p->nt_path));
        const int before = running() - ke::leaving();
        if (!ke::end_process(h.pid, kEnded)) return false;
        logf("[process] BUDGET: ended %s (idle for %llu s), %d left", name.c_str(), (unsigned long long)((now_ms() - h.since) / 1000), before - 1);
        return true;
    }
    return false;
}

// The processes that the app has started before us, for Android to end first (POCKETNT_CANARY).
struct Canary {
    i32 pid;
    u64 born;
};
std::vector<Canary> canaries() {
    std::vector<Canary> all;
    const char* list = std::getenv("POCKETNT_CANARY");
    for (char* end; list && *list; list = *end ? end + 1 : end) {
        const i32 pid = static_cast<i32>(std::strtol(list, &end, 10));
        if (end == list) break;
        if (pid > 0) all.push_back({pid, birth(pid)});
    }
    return all;
}

}  // namespace

void init() {
    g_state = &state();
    if (const char* n = std::getenv("POCKETNT_PROCESSES")) g_state->limit = std::max(0, std::atoi(n));
    if (const char* n = std::getenv("POCKETNT_SUSPENDED")) g_state->keep = std::max(0, std::atoi(n));
}

pid_t fork() {
    g_state->children.fetch_add(1);
    const pid_t pid = ::fork();
    if (pid < 0) ended();
    return pid;
}

void ended() { g_state->children.fetch_sub(1); }

// Which start may cost what:
//   one of Windows' tasks    a suspended app, and it leaves the last place below the limit to others; else it is refused at once
//   any other                a suspended app, then a helper that is idle. Without these it goes over the limit; when that is
//                            full it waits, gets the last place, and before it is refused the app that was in front last ends
//   our service              as any other, but it waits instead for as long as it takes, and only costs what nobody sees
Place::Place(const std::u16string& image) {
    const std::string name = name_of(image);
    const bool ours = upcase(image).ends_with(u"\\PROGRAMS\\W10M\\SETUP.EXE");
    const bool task = is_one_of(name, kTasks);
    const u64 begin = now_ms(), patience = task ? kFull : ours ? kSetup : kPatience;
    ke::Cell* me = process().cell;
    for (bool waits = false;;) {
        const int limit = state().limit, over = most(limit), usual = task ? limit - 1 : limit;
        const u64 waited = now_ms() - begin;
        int stay;  // when those are gone that are about to end
        {
            ke::Guard g;
            stay = running() - ke::leaving();
        }
        bool none = false;  // to end, although those that are ending already do not make room enough
        if (limit && stay >= usual && !end_one(false)) none = task || stay < over || !(end_helper() || (stay > over && !ours && end_one(true)));
        {
            ke::Guard g;
            const int n = running();
            const bool room = !limit || n < usual, late = waited >= patience + (ke::leaving() && !task ? kLeaving : 0);
            const bool more = !task && (none || late) && n < over, last = !task && !ours && waited >= kBefore && n <= over;
            if (room || more || last) {
                if (!room) logf("[process] BUDGET: no app to end, %s starts all the same, %d run", name.c_str(), n - ke::leaving() + 1);
                ++me->starting;
                taken_ = true;
                return;
            }
            if (late) {
                logf("[process] BUDGET: refused %s, %d run", name.c_str(), n);
                return;
            }
            if (!task && none && !std::exchange(waits, true)) logf("[process] BUDGET: %s waits for a place, %d run", name.c_str(), n);
        }
        Waiting w;
        ::usleep(waited < kFull ? 4000 : 50000);
    }
}

void Place::used() {
    ke::Guard g;
    if (std::exchange(taken_, false)) --process().cell->starting;
}

void watch() {
    static std::vector<Canary> birds = canaries();
    const size_t before = birds.size();
    std::erase_if(birds, [](Canary& c) { return !c.born || birth(c.pid) != c.born; });
    State& s = state();
    if (birds.size() < before && s.limit) {
        s.limit = std::max(1, s.limit - kLess);
        logf("[process] BUDGET: Android has begun to end processes of the app, from now on %d", s.limit.load());
    }
    if (s.limit && win32k::session_has(win32k::SLOT_KE)) look_at_helpers();
    if (const int most = s.keep; most && win32k::session_has(win32k::SLOT_KE)) keep_only(static_cast<size_t>(most));
    // Some may have been started over the budget, and an app suspended since.
    while (win32k::session_has(win32k::SLOT_KE)) {
        {
            ke::Guard g;
            if (!s.limit || running() - ke::leaving() <= s.limit) return;
        }
        if (!end_one(false) && !end_helper()) return;
    }
}

}  // namespace pn::budget
