// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's native/screen.cc.
// HarmonyOS' sound and microphone: AAudio takes the samples straight out of the memory shared with
// its driver (droidmony/protocol/pcm.h), or puts them there.
#define LOG_TAG "hosnext-display"

#include "media.h"

#include <aaudio/AAudio.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <log/log.h>

#include "sound_ring.h"
#include "wire.h"

namespace hosnext {
namespace {

void wakeDriver(DRing* r) {
    syscall(SYS_futex, &r->tick, FUTEX_WAKE, 1, nullptr, nullptr, 0);
}

}  // namespace

struct Sound::State {
    Ring ring;
    size_t length = 0;
    AAudioStream* stream = nullptr;
    // the data callback's
    u32 calls = 0, xruns = 0;

    static aaudio_data_callback_result_t play(AAudioStream* a, void* who, void* out,
                                              int32_t frames) {
        State* q = static_cast<State*>(who);
        if (takeSound(q->ring, out, u32(frames))) wakeDriver(q->ring.r);
        if (!(q->calls++ & 15)) q->measure(a, frames);
        return AAUDIO_CALLBACK_RESULT_CONTINUE;
    }

    static aaudio_data_callback_result_t record(AAudioStream*, void* who, void* in,
                                                int32_t frames) {
        State* q = static_cast<State*>(who);
        putSound(q->ring, in, u32(frames));
        wakeDriver(q->ring.r);
        return AAUDIO_CALLBACK_RESULT_CONTINUE;
    }

    // The driver connects again, then to where the sound goes now.
    static void lost(AAudioStream*, void* who, aaudio_result_t e) {
        State* q = static_cast<State*>(who);
        ALOGW("sound ends: %s", AAudio_convertResultToText(e));
        __atomic_store_n(&q->ring.r->dead, 1, __ATOMIC_RELEASE);
        __atomic_add_fetch(&q->ring.r->tick, 1, __ATOMIC_RELEASE);
        wakeDriver(q->ring.r);
    }

    // How many frames are still inside Android, and a longer buffer there if it ran dry.
    void measure(AAudioStream* a, int32_t frames) {
        DRing* r = ring.r;
        int64_t at = 0, when = 0;
        if (!AAudioStream_getTimestamp(a, CLOCK_MONOTONIC, &at, &when)) {
            timespec t;
            clock_gettime(CLOCK_MONOTONIC, &t);
            const int64_t since = t.tv_sec * 1000000000LL + t.tv_nsec - when;
            const int64_t held = AAudioStream_getFramesWritten(a) + frames -
                                 (at + since * ring.rate / 1000000000);
            r->hw = held > 0 && held < ring.rate ? u32(held) : 0;
        } else {
            r->hw = u32(AAudioStream_getBufferSizeInFrames(a));
        }
        const u32 now = u32(AAudioStream_getXRunCount(a));
        if (now > xruns) {
            xruns = now;
            AAudioStream_setBufferSizeInFrames(
                    a, AAudioStream_getBufferSizeInFrames(a) + AAudioStream_getFramesPerBurst(a));
        }
    }

    aaudio_result_t start(const DMsg& m, bool mic) {
        AAudioStreamBuilder* b = nullptr;
        aaudio_result_t e = AAudio_createStreamBuilder(&b);
        if (e != AAUDIO_OK) return e;
        AAudioStreamBuilder_setFormat(b, aaudio_format_t(m.fmt));
        AAudioStreamBuilder_setSampleRate(b, m.w);
        AAudioStreamBuilder_setChannelCount(b, m.h);
        if (mic) {
            AAudioStreamBuilder_setDirection(b, AAUDIO_DIRECTION_INPUT);
            AAudioStreamBuilder_setInputPreset(b, AAUDIO_INPUT_PRESET_CAMCORDER);
        } else {
            // Without it a phone may choose the way made for saving power, 150 ms long.
            AAudioStreamBuilder_setPerformanceMode(b, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
        }
        AAudioStreamBuilder_setDataCallback(b, mic ? record : play, this);
        AAudioStreamBuilder_setErrorCallback(b, lost, this);
        e = AAudioStreamBuilder_openStream(b, &stream);
        AAudioStreamBuilder_delete(b);
        if (e != AAUDIO_OK) {
            stream = nullptr;
            return e;
        }
        if (!mic) size(m.w);
        return AAudioStream_requestStart(stream);
    }

    void size(int rate) {
        const int sip = AAudioStream_getFramesPerBurst(stream);
        // More than what is there at once would never come whole.
        if (sip > 0 && u32(sip) > ring.part) {
            ring.least = u32(sip) * 2 + ring.part;
            if (ring.least > ring.most) ring.least = ring.most;
            ring.r->fill = ring.least;
        }
        const bool quick =
                AAudioStream_getPerformanceMode(stream) == AAUDIO_PERFORMANCE_MODE_LOW_LATENCY;
        if (sip > 0 && quick) {
            AAudioStream_setBufferSizeInFrames(stream,
                                               sip * 3 > rate / 100 ? sip * 3 : rate / 100);
        }
        ALOGI("sound: Android takes %d frames at a time, %d ready inside it", sip,
              AAudioStream_getBufferSizeInFrames(stream));
    }

    // The callbacks are over when this returns; only then may the ring go.
    void stop() {
        if (!stream) return;
        AAudioStream_requestStop(stream);
        aaudio_stream_state_t state = AAUDIO_STREAM_STATE_STOPPING;
        AAudioStream_waitForStateChange(stream, state, &state, 500000000);
        AAudioStream_close(stream);
        stream = nullptr;
    }

    ~State() {
        const bool ran = stream != nullptr;
        stop();
        DRing* r = ring.r;
        if (!r) return;
        if (ran && ring.part) {
            ALOGI("sound ends: ran dry %u times, Android %u times, %u ms kept ready", ring.dry,
                  xruns, r->fill * 1000 / ring.rate);
        }
        munmap(r, length);
    }
};

std::unique_ptr<Sound> Sound::open(int s, DMsg m) {
    const bool mic = m.type == D_MIC;
    auto state = std::make_unique<State>();
    const u32 bytes = m.fmt == AAUDIO_FORMAT_PCM_I16          ? 2
                      : m.fmt == AAUDIO_FORMAT_PCM_I24_PACKED ? 3
                                                              : 4;
    int fd = -1;
    aaudio_result_t e = AAUDIO_ERROR_ILLEGAL_ARGUMENT;
    if (m.w >= 8000 && m.w <= 384000 && m.h > 0 && m.h <= 8 && m.fmt >= AAUDIO_FORMAT_PCM_I16 &&
        m.fmt <= AAUDIO_FORMAT_PCM_I32 && m.stride == bytes * u32(m.h)) {
        Ring& q = state->ring;
        const u32 cap = ringCapacity(u32(m.w), mic);
        q.frameBytes = m.stride;
        q.rate = u32(m.w);
        if (!mic) {
            q.part = m.n && m.n <= cap / 8 ? m.n : cap / 8;
            q.least = q.part * 3;
            q.most = cap;
        }
        state->length = kSamplesAt + size_t(cap) * q.frameBytes;
        fd = memfd_create("msh sound", MFD_CLOEXEC);
        void* memory = MAP_FAILED;
        if (fd >= 0 && !ftruncate(fd, off_t(state->length))) {
            memory = mmap(nullptr, state->length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        }
        e = AAUDIO_ERROR_NO_MEMORY;
        if (memory != MAP_FAILED) {
            q.r = static_cast<DRing*>(memory);
            q.samples = static_cast<u8*>(memory) + kSamplesAt;
            q.r->cap = q.cap = cap;
            q.r->fill = q.least;
            e = state->start(m, mic);
        }
    }
    ALOGI("%s: %d Hz, %d channels, format %u: %s", mic ? "microphone" : "sound", m.w, m.h, m.fmt,
          e == AAUDIO_OK ? "open" : AAudio_convertResultToText(e));
    const bool ok = e == AAUDIO_OK;
    m.size = ok ? state->length : 0;
    sendMessage(s, m, D_HEAD, ok ? fd : -1);
    if (fd >= 0) close(fd);
    if (!ok) return nullptr;
    std::unique_ptr<Sound> sound(new Sound);
    sound->mState = std::move(state);
    return sound;
}

Sound::~Sound() = default;

}  // namespace hosnext
