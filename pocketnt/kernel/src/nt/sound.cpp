// The sound device. A handle is a stream: a ring of frames in memory that every process of the
// session shares with the one that has Android's audio (driver/sound), which the session's host
// starts when a stream first runs.
#include "sound.hpp"

#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <bit>
#include <cstring>

#include "../../../driver/common/sound.hpp"
#include "../log.hpp"
#include "../win32k/session.hpp"
#include "../win32k/window.hpp"

namespace pn {
namespace {

using sound::Frame, sound::Shared, sound::Stream;

Shared* shared() {
    static Shared* s = [] {
        void* p = mmap(nullptr, sound::kSize, PROT_READ | PROT_WRITE, MAP_SHARED, win32k::kSoundFd, 0);
        return p == MAP_FAILED ? nullptr : static_cast<Shared*>(p);
    }();
    return s;
}

struct Open {
    int stream = -1;
    ~Open() {
        if (stream < 0) return;
        Stream& s = shared()->streams[stream];
        s.running = 0;
        s.pid = 0;
    }
};

long futex(std::atomic<u32>& w, int op, u32 val, const timespec* ts = nullptr) {
    return syscall(SYS_futex, reinterpret_cast<u32*>(&w), op, val, ts, nullptr, 0);
}

void copy(Frame* ring, u64 at, Frame* frames, u32 n, bool into) {
    while (n) {
        u32 start = static_cast<u32>(at % sound::kRingFrames), k = std::min(n, sound::kRingFrames - start);
        if (into) std::memcpy(ring + start, frames, k * sizeof(Frame));
        else std::memcpy(frames, ring + start, k * sizeof(Frame));
        at += k, frames += k, n -= k;
    }
}

int take_stream(bool recording) {
    Shared* s = shared();
    for (u32 i = 0; i < sound::kStreams; ++i) {
        Stream& t = s->streams[i];
        u32 nobody = 0;
        if (!t.pid.compare_exchange_strong(nobody, static_cast<u32>(getpid()))) continue;
        t.running = 0;
        t.recording = recording;
        t.written = t.read = 0;
        t.restart = 0;
        for (int c = 0; c < 2; ++c) t.gain[c] = std::bit_cast<u32>(1.0f), t.peak[c] = 0;
        return static_cast<int>(i);
    }
    return -1;
}

}  // namespace

void sound_open(File& f) { f.state = std::make_shared<Open>(); }

NTSTATUS sound_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    Shared* all = shared();
    auto* open = static_cast<Open*>(f.state.get());
    if (!all || !open) return st::OBJECT_NAME_NOT_FOUND;
    sound::Request r{};
    if (code != sound::kWrite) std::memcpy(&r, gp<void>(in), std::min<u32>(in_len, sizeof r));
    if (code == sound::kMaster) {
        if (r.value & 1) all->gain = std::bit_cast<u32>(r.gain[0]);
        if (r.value & 2) all->mute = r.value2 != 0;
        if (out_len < sizeof(sound::Master)) return st::SUCCESS;
        auto peak = [&](int c) { return all->alive ? std::bit_cast<float>(all->peak[c].load()) : 0; };
        *gp<sound::Master>(out) = {std::bit_cast<float>(all->gain.load()), all->mute, {peak(0), peak(1)}};
        info = sizeof(sound::Master);
        return st::SUCCESS;
    }
    if (code == sound::kOpen) {
        if (open->stream >= 0) return st::INVALID_PARAMETER;
        open->stream = take_stream(r.value == 1);
        return open->stream < 0 ? st::NO_MEMORY : st::SUCCESS;
    }
    if (open->stream < 0) return st::INVALID_PARAMETER;
    Stream& s = all->streams[open->stream];
    Frame* ring = sound::ring(all, open->stream);
    switch (code) {
        case sound::kStart:
            s.running = 1;
            all->wake.fetch_add(1);
            futex(all->wake, FUTEX_WAKE, 1);
            if (!all->alive && !all->wanted.exchange(1)) win32k::display().ev.notify_all();
            return st::SUCCESS;
        case sound::kStop:
            s.running = 0;
            return st::SUCCESS;
        case sound::kReset:
            if (s.running) return st::INVALID_PARAMETER;
            s.written = s.read = 0;
            return st::SUCCESS;
        case sound::kWrite: {
            u64 at = s.written;
            u64 room = sound::kRingFrames - std::min<u64>(at - s.read, sound::kRingFrames);
            u32 n = static_cast<u32>(std::min<u64>(in_len / sizeof(Frame), room));
            copy(ring, at, gp<Frame>(in), n, true);
            s.written = at + n;
            info = n * sizeof(Frame);
            return st::SUCCESS;
        }
        case sound::kRead: {
            u64 at = s.read;
            u32 n = static_cast<u32>(std::min<u64>(out_len / sizeof(Frame), s.written - at));
            copy(ring, at, gp<Frame>(out), n, false);
            s.read = at + n;
            info = n * sizeof(Frame);
            return st::SUCCESS;
        }
        case sound::kWait: {
            // Waits are short, so that a thread that is to end does.
            u32 seen = all->tick;
            if ((s.recording ? s.written : s.read) < r.value) {
                timespec ts{0, 20'000'000};
                futex(all->tick, FUTEX_WAIT, seen, &ts);
            }
            [[fallthrough]];
        }
        case sound::kStatus: {
            if (out_len < sizeof(sound::Status)) return st::BUFFER_TOO_SMALL;
            auto peak = [&](int c) { return s.running ? std::bit_cast<float>(s.peak[c].load()) : 0; };
            u64 read = s.read;  // first: it never passes `written`
            *gp<sound::Status>(out) = {s.written, read, s.running, all->latency, {peak(0), peak(1)}};
            info = sizeof(sound::Status);
            return st::SUCCESS;
        }
        case sound::kGain:
            for (int c = 0; c < 2; ++c) s.gain[c] = std::bit_cast<u32>(r.gain[c]);
            return st::SUCCESS;
    }
    return st::INVALID_DEVICE_REQUEST;
}

}  // namespace pn
