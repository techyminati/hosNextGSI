// NtNotifyChangeDirectoryFile: hearing of what changes in a directory. The host's inotify keeps the
// changes; one thread, the notify thread, waits for them while a request is there to take them.
//
// Lock order: notify_mutex(), then wait_mutex().
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <list>
#include <map>
#include <vector>

#include "../file.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../nls.hpp"
#include "../syscall.hpp"
#include "../thread.hpp"
#include "alpc.hpp"

namespace pn {

namespace {

constexpr NTSTATUS S_PENDING = 0x103, S_CLEANUP = 0x10B, S_ENUM_DIR = 0x10C, S_CANCELLED = 0xC0000120;
constexpr u32 ADDED = 1, REMOVED = 2, MODIFIED = 3, RENAMED_OLD = 4, RENAMED_NEW = 5;
constexpr u32 FILTER_FILE_NAME = 1, FILTER_DIR_NAME = 2, FILTER_ATTRIBUTES = 4;  // the rest: contents
constexpr size_t kMaxWatches = 512;  // directories of one watched tree

std::mutex& notify_mutex() {
    static std::mutex m;
    return m;
}

struct Request {
    std::weak_ptr<File> file;
    std::weak_ptr<Thread> thread;
    std::shared_ptr<Event> event;
    std::shared_ptr<Object> port;
    u64 port_key = 0, apc = 0, context = 0, buffer = 0;
    LateStatus iosb;
    u32 length = 0;
    bool extended = false;
    bool done = false;
};

struct Change {
    u32 action;
    std::string path;  // below the directory
};

// What a directory's handle keeps from its first request on.
struct Watch {
    ~Watch() {
        if (fd >= 0) ::close(fd);
    }
    int fd = -1;
    std::string root;
    u32 filter = 0;
    bool tree = false;
    std::map<int, std::string> below;  // of each watched directory: "" or "sub/dir/"
    std::list<std::shared_ptr<Request>> requests;
};

struct State {
    std::list<std::weak_ptr<Watch>> watches;
    int wake = -1;
};
State& state() {
    static State s;
    return s;
}

void watch_directory(Watch& w, const std::string& sub) {
    if (w.below.size() >= kMaxWatches) return;
    u32 mask = IN_ONLYDIR | IN_EXCL_UNLINK;
    if ((w.filter & (FILTER_FILE_NAME | FILTER_DIR_NAME)) || w.tree) mask |= IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO;
    if (w.filter & ~(FILTER_FILE_NAME | FILTER_DIR_NAME | FILTER_ATTRIBUTES)) mask |= IN_MODIFY;
    if (w.filter & FILTER_ATTRIBUTES) mask |= IN_ATTRIB;
    int id = inotify_add_watch(w.fd, (w.root + "/" + sub).c_str(), mask);
    if (id < 0) return;
    w.below[id] = sub;
    if (!w.tree) return;
    DIR* d = opendir((w.root + "/" + sub).c_str());
    if (!d) return;
    while (dirent* e = readdir(d))
        if (e->d_type == DT_DIR && std::strcmp(e->d_name, ".") && std::strcmp(e->d_name, "..")) watch_directory(w, sub + e->d_name + "/");
    closedir(d);
}

// Everything inotify has for w; true if it lost some.
bool read_changes(Watch& w, std::vector<Change>& out) {
    alignas(inotify_event) char buf[16384];
    bool lost = false;
    u32 cookie = 0;  // of the first half of a rename, the last of `out`
    for (ssize_t n; (n = ::read(w.fd, buf, sizeof buf)) > 0;) {
        for (char* p = buf; p < buf + n;) {
            auto* e = reinterpret_cast<inotify_event*>(p);
            p += sizeof *e + e->len;
            if (e->mask & IN_Q_OVERFLOW) lost = true;
            if (e->mask & IN_IGNORED) w.below.erase(e->wd);
            auto dir = w.below.find(e->wd);
            if (dir == w.below.end() || !e->len) continue;
            std::string path = dir->second + e->name;
            bool is_dir = (e->mask & IN_ISDIR) != 0;
            if (is_dir && w.tree && (e->mask & (IN_CREATE | IN_MOVED_TO))) watch_directory(w, path + "/");
            if (e->mask & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)) {
                if (!(w.filter & (is_dir ? FILTER_DIR_NAME : FILTER_FILE_NAME))) continue;
                if (e->mask & IN_CREATE) out.push_back({ADDED, path});
                else if (e->mask & (IN_DELETE | IN_MOVED_FROM)) out.push_back({REMOVED, path});
                else if (cookie && cookie == e->cookie) {
                    out.back().action = RENAMED_OLD;
                    out.push_back({RENAMED_NEW, path});
                } else out.push_back({ADDED, path});
                cookie = (e->mask & IN_MOVED_FROM) ? e->cookie : 0;
            } else if (e->mask & (IN_MODIFY | IN_ATTRIB)) {
                // A file written in pieces is one change.
                if (!out.empty() && out.back().action == MODIFIED && out.back().path == path) continue;
                out.push_back({MODIFIED, path});
                cookie = 0;
            }
        }
    }
    return lost;
}

// FILE_NOTIFY_INFORMATION, or its extended form, for each change; 0 if they do not fit.
u32 write_changes(const Watch& w, const Request& r, const std::vector<Change>& changes) {
    const u32 head = r.extended ? 0x54 : 12;
    std::string all;
    size_t last = 0;
    for (const Change& ch : changes) {
        std::u16string name = widen(ch.path);
        std::replace(name.begin(), name.end(), u'/', u'\\');
        last = all.size();
        std::string e(head, '\0');
        auto put = [&](size_t at, auto v) { std::memcpy(&e[at], &v, sizeof v); };
        put(4, ch.action);
        if (r.extended) {
            FileStat fs;
            if (file_stat(w.root + "/" + ch.path, fs)) {
                put(0x08, fs.created);
                put(0x10, fs.written);
                put(0x18, fs.changed);
                put(0x20, fs.accessed);
                put(0x28, fs.allocated);
                put(0x30, fs.size);
                put(0x38, fs.attributes);
                put(0x40, fs.id);
            }
            if (FileStat parent; file_stat((w.root + "/" + ch.path).substr(0, (w.root + "/" + ch.path).rfind('/')), parent)) put(0x48, parent.id);
            put(0x50, static_cast<u32>(name.size() * 2));
        } else {
            put(8, static_cast<u32>(name.size() * 2));
        }
        e.append(reinterpret_cast<const char*>(name.data()), name.size() * 2);
        e.resize(align_up(e.size(), r.extended ? 8 : 4));
        put(0, static_cast<u32>(e.size()));
        all += e;
        if (all.size() > r.length) return 0;
    }
    if (all.empty()) return 0;
    std::memset(&all[last], 0, 4);
    std::memcpy(gp<void>(r.buffer), all.data(), all.size());
    return static_cast<u32>(all.size());
}

void finish(Request& r, NTSTATUS s, u64 info) {  // wait_mutex not held
    auto f = r.file.lock();
    std::lock_guard lk(wait_mutex());
    r.iosb.put(s, info);
    if (r.event) r.event->set(true);
    if (f) f->io_done = true;
    if (r.apc) {
        if (auto th = r.thread.lock()) th->apcs.push_back(Apc{r.apc, r.context, r.iosb.at, 0});
    } else if (r.port && r.context) {
        iocp_post(r.port.get(), r.port_key, r.context, s, info);
    }
    r.done = true;
    wake_waiters();
}

// Gives the oldest request what has happened. notify_mutex() held.
void serve(Watch& w) {
    if (w.requests.empty()) return;
    std::vector<Change> changes;
    bool lost = read_changes(w, changes);
    if (changes.empty() && !lost) return;
    auto r = w.requests.front();
    w.requests.pop_front();
    u32 n = lost ? 0 : write_changes(w, *r, changes);
    finish(*r, n ? st::SUCCESS : S_ENUM_DIR, n);
}

void* notify_main(void*) {
    for (;;) {
        std::vector<pollfd> fds{{state().wake, POLLIN, 0}};
        std::vector<std::shared_ptr<Watch>> open;
        {
            std::lock_guard lk(notify_mutex());
            state().watches.remove_if([](auto& w) { return w.expired(); });
            for (auto& weak : state().watches)
                if (auto w = weak.lock(); w && !w->requests.empty()) {
                    fds.push_back({w->fd, POLLIN, 0});
                    open.push_back(w);
                }
        }
        if (::poll(fds.data(), fds.size(), -1) < 0) continue;
        if (fds[0].revents) {
            u64 n;
            (void)!::read(fds[0].fd, &n, 8);
        }
        std::lock_guard lk(notify_mutex());
        for (size_t i = 0; i < open.size(); ++i)
            if (fds[i + 1].revents) serve(*open[i]);
    }
}

void wake_notify() {  // notify_mutex() held
    State& s = state();
    if (s.wake < 0) {
        s.wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_t t;
        if (pthread_create(&t, &attr, notify_main, nullptr) != 0) fatal("cannot start the notify thread");
        pthread_attr_destroy(&attr);
    }
    u64 one = 1;
    (void)!::write(s.wake, &one, 8);
}

NTSTATUS notify_change(Call& c, bool extended) {
    NTSTATUS s;
    auto f = ref_as<File>(c.arg(0), ObjType::File, s);
    if (!f) return s;
    if (!f->directory || f->host_path.empty()) return st::INVALID_PARAMETER;
    auto r = std::make_shared<Request>();
    if (c.arg(1) && !(r->event = ref_as<Event>(c.arg(1), ObjType::Event, s))) return s;
    r->file = f;
    if (c.th) r->thread = std::static_pointer_cast<Thread>(c.th->shared_from_this());
    r->apc = c.arg(2);
    r->context = c.arg(3);
    r->iosb.at = c.arg(4);
    if (!f->synchronous()) r->iosb.pend();
    r->buffer = c.arg(5);
    r->length = c.arg(5) ? c.arg32(6) : 0;
    r->extended = extended;
    {
        std::lock_guard lk(notify_mutex());
        auto w = std::static_pointer_cast<Watch>(f->state);
        if (!w) {
            w = std::make_shared<Watch>();
            w->fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
            if (w->fd < 0) return 0xC000009A;  // STATUS_INSUFFICIENT_RESOURCES
            w->root = f->host_path;
            w->filter = c.arg32(7);
            w->tree = c.flag(8);
            watch_directory(*w, "");
            f->state = w;
            state().watches.push_back(w);
        }
        {
            std::lock_guard lk2(wait_mutex());
            r->port = f->port;
            r->port_key = f->port_key;
            if (r->event) r->event->set(false);
            f->io_done = false;
        }
        w->requests.push_back(r);
        wake_notify();
    }
    if (!f->synchronous()) return S_PENDING;
    std::unique_lock lk(wait_mutex());
    Waiter waiter;
    while (!r->done) waiter.wait(lk, nullptr);
    return static_cast<NTSTATUS>(*gp<u32>(r->iosb.at));
}

}  // namespace

// Ends the requests of a handle: all of them, those of one status block, or those of one thread.
bool notify_cancel(File& f, u64 iosb, Thread* th, bool closing) {
    if (!f.directory || !f.state) return false;
    std::lock_guard lk(notify_mutex());
    auto& all = static_cast<Watch*>(f.state.get())->requests;
    bool any = false;
    for (auto it = all.begin(); it != all.end();) {
        auto r = *it;
        if ((iosb && r->iosb.at != iosb) || (th && r->thread.lock().get() != th)) {
            ++it;
            continue;
        }
        it = all.erase(it);
        finish(*r, closing ? S_CLEANUP : S_CANCELLED, 0);
        any = true;
    }
    return any;
}

// NtNotifyChangeDirectoryFile(file, event, apc, context, iosb, buffer, length, filter, tree)
NTSYS(NtNotifyChangeDirectoryFile) { return notify_change(c, false); }
// ... and which information: 1 as above, 2 extended
NTSYS(NtNotifyChangeDirectoryFileEx) { return notify_change(c, c.arg32(9) == 2); }

}  // namespace pn
