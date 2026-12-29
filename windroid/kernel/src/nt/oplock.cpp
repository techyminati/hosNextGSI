// Opportunistic locks (FSCTL_REQUEST_OPLOCK). Who holds one is told when somebody else wants to open the file, and the
// other one waits until the holder has let go. That somebody has it open already shows in that it is not granted: the
// installer deletes the files of old packages like this, and leaves those in use for later.
//
// Everyone sees an oplock as a mark on the file (nt/lock.cpp), which ends with the holder however it ends. The request
// stays open until then. It is broken to nothing at once, never first to a lower level, and for a writer when it opens
// the file, not when it writes; a holder has to be prepared for both.
//
// Lock order: g_looking, g_mutex, then wait_mutex() or the session's lock.
#include <algorithm>
#include <list>

#include "../file.hpp"
#include "../ke.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"

namespace pn {

constexpr u32 kRead = 1, kHandle = 2, kWrite = 4;         // OPLOCK_LEVEL_CACHE_...
constexpr u32 kRequest = 1, kAcknowledge = 2;             // REQUEST_OPLOCK_INPUT_FLAG_...
constexpr NTSTATUS NOT_GRANTED = 0xC00000E2, INVALID_PROTOCOL = 0xC00000E3, HANDLE_CLOSED = 0x216;

struct Oplock : PendingIo {
    u64 out = 0;
    u32 level = 0;
    bool broken = false;  // the holder has been told, and has not answered yet
};

static std::mutex g_mutex;
static std::mutex g_looking;  // while the bridge thread keeps files: a file must not end there because of it
static std::list<std::pair<File*, std::weak_ptr<File>>> g_held;

static void release(File& f) {  // g_mutex held
    f.oplock = nullptr;
    oplock_unmark(f.fd);
    g_held.remove_if([&](auto& h) { return h.first == &f; });  // not by the other one: it could be the last to let go
    ke::set_oplocks(static_cast<u32>(g_held.size()));
}

// Input {version, length, level, flags}; output, when it is broken, {version, length, old level, new level, flags,
// access, share}.
NTSTATUS oplock_request(Call& c, const std::shared_ptr<File>& f, u64 in, u32 in_len, u64 out, u32 out_len) {
    if (in_len < 12 || out_len < 24) return st::BUFFER_TOO_SMALL;
    const u32 level = *gp<u32>(in + 4), flags = *gp<u32>(in + 8);
    if (*gp<u16>(in) != 1 || (flags != kRequest && flags != kAcknowledge)) return st::INVALID_PARAMETER;
    std::lock_guard lk(g_mutex);
    if (flags == kAcknowledge) {
        if (!f->oplock || !f->oplock->broken || level) return INVALID_PROTOCOL;
        release(*f);
        complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, 0);
        return st::SUCCESS;
    }
    if (!(level & kRead) || level > (kRead | kHandle | kWrite)) return st::INVALID_PARAMETER;
    if (f->synchronous() || f->directory || f->oplock) return NOT_GRANTED;
    auto o = std::make_shared<Oplock>();
    o->out = out;
    o->level = level;
    {
        ke::Guard g;  // nobody opens it meanwhile
        f->had_oplock = true;
        ke::set_oplocks(static_cast<u32>(g_held.size() + 1));
        if (!oplock_mark(f->fd, level & kWrite)) {
            ke::set_oplocks(static_cast<u32>(g_held.size()));
            return NOT_GRANTED;
        }
    }
    if (NTSTATUS s = o->begin(c, f); !nt_success(s)) {
        release(*f);
        return s;
    }
    f->oplock = std::move(o);
    g_held.emplace_back(f.get(), f);
    return st::PENDING;
}

// Somebody waits to open a file that has an oplock, perhaps one of ours. On the bridge thread.
void look_at_oplocks() {
    std::lock_guard looking(g_looking);
    std::vector<std::shared_ptr<File>> files;  // released outside the other lock: the last to let go of one takes it
    std::lock_guard lk(g_mutex);
    for (auto& h : g_held)
        if (auto f = h.second.lock()) files.push_back(std::move(f));
    for (auto& f : files) {
        auto o = f->oplock;
        if (!o || o->broken || !oplock_unwanted(f->fd)) continue;
        o->broken = true;
        const bool answer = o->level & (kHandle | kWrite);  // the other one waits for it
        if (AddressSpace::get().writable(o->out, 24)) {
            u32* v = gp<u32>(o->out);
            v[0] = 24u << 16 | 1, v[1] = o->level, v[2] = 0, v[3] = answer, v[4] = v[5] = 0;
        }
        o->finish(st::SUCCESS, 24);
        if (!answer) release(*f);
    }
}

// A handle of the file has been closed. What its end brings has happened when that call returns: the request's end, and the
// deletion of the file if one was asked for.
void oplock_closed(std::shared_ptr<Object> f) {
    if (!static_cast<File&>(*f).had_oplock) return;
    std::lock_guard looking(g_looking);
    f = nullptr;
}

// The request ends because its handle is closed, or it is cancelled: by its status block, its thread or altogether.
bool oplock_cancel(File& f, u64 iosb, Thread* th, bool closing) {
    if (!f.oplock) return false;
    std::lock_guard lk(g_mutex);
    auto o = f.oplock;
    if (!o || (iosb && block_address(o->iosb) != iosb) || (th && o->thread.lock().get() != th)) return false;
    if (o->broken && !closing) return false;  // that request is over; the answer is still to come
    if (!o->broken) o->finish(closing ? HANDLE_CLOSED : 0xC0000120 /* STATUS_CANCELLED */, 0);
    release(f);
    return true;
}

}  // namespace pn
