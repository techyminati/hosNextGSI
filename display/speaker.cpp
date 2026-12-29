// SPDX-License-Identifier: GPL-3.0-or-later
// Derived from WinDroid's crates/w10m-sound (https://github.com/WindySha/WinDroid).
#define LOG_TAG "wingsi-display"

#include "speaker.h"

#include <aaudio/AAudio.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <thread>

#include <log/log.h>

#include "ring.h"

#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#define F_SEAL_SHRINK 2
#endif

namespace wingsi {
namespace {

constexpr int64_t kSecond = 1000000000;
constexpr int64_t kRest = 3 * kSecond;  // the stream stays that long after the last sound

int64_t now() {
    timespec t;
    clock_gettime(CLOCK_BOOTTIME, &t);
    return t.tv_sec * kSecond + t.tv_nsec;
}

// Until `word` is no longer `seen`, or for `most` ns; for ever with 0.
void waitOn(std::atomic<uint32_t>& word, uint32_t seen, int64_t most) {
    const timespec t{time_t(most / kSecond), long(most % kSecond)};
    syscall(SYS_futex, &word, FUTEX_WAIT, seen, most ? &t : nullptr, nullptr, 0);
}

void wake(std::atomic<uint32_t>& word) {
    syscall(SYS_futex, &word, FUTEX_WAKE, INT32_MAX, nullptr, nullptr, 0);
}

}  // namespace

struct Speaker::Player {
    Ring ring;
    void* memory = nullptr;
    std::atomic<bool> ends{false}, ended{false}, broken{false};
    std::thread thread;
    AAudioStream* stream = nullptr;  // the thread's

    static aaudio_data_callback_result_t fetch(AAudioStream*, void* who, void* to, int32_t frames) {
        if (to && frames > 0) {
            static_cast<Player*>(who)->ring.take(static_cast<sound::Frame*>(to), uint32_t(frames),
                                                 uint64_t(now()));
        }
        return AAUDIO_CALLBACK_RESULT_CONTINUE;
    }
    // Not to be closed on this thread.
    static void failed(AAudioStream*, void* who, aaudio_result_t) {
        auto* p = static_cast<Player*>(who);
        p->broken = true;
        wake(p->ring.turn());
    }

    aaudio_result_t start() {
        AAudioStreamBuilder* b = nullptr;
        aaudio_result_t r = AAudio_createStreamBuilder(&b);
        if (r != AAUDIO_OK) return r;
        AAudioStreamBuilder_setSampleRate(b, sound::kRate);
        AAudioStreamBuilder_setChannelCount(b, 2);
        AAudioStreamBuilder_setFormat(b, AAUDIO_FORMAT_PCM_I16);
        AAudioStreamBuilder_setPerformanceMode(b, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
        AAudioStreamBuilder_setUsage(b, AAUDIO_USAGE_MEDIA);
        AAudioStreamBuilder_setContentType(b, AAUDIO_CONTENT_TYPE_MUSIC);
        AAudioStreamBuilder_setDataCallback(b, fetch, this);
        AAudioStreamBuilder_setErrorCallback(b, failed, this);
        r = AAudioStreamBuilder_openStream(b, &stream);
        AAudioStreamBuilder_delete(b);
        if (r != AAUDIO_OK) {
            stream = nullptr;
            return r;
        }
        // fetch() counts on these.
        if (AAudioStream_getFormat(stream) != AAUDIO_FORMAT_PCM_I16 ||
            AAudioStream_getChannelCount(stream) != 2 ||
            AAudioStream_getSampleRate(stream) != int32_t(sound::kRate)) {
            stop();
            return AAUDIO_ERROR_INVALID_FORMAT;
        }
        const int32_t burst =
                std::clamp<int32_t>(AAudioStream_getFramesPerBurst(stream), 1, sound::kFrames / 4);
        const int32_t buffer = AAudioStream_setBufferSizeInFrames(stream, burst * 2);
        ring.begin(uint64_t(now()), uint32_t(std::max(buffer, 0)));
        r = AAudioStream_requestStart(stream);
        if (r != AAUDIO_OK) stop();
        return r;
    }

    void stop() {
        if (!stream) return;
        AAudioStream_requestStop(stream);
        AAudioStream_close(stream);
        stream = nullptr;
        ring.end();
    }

    void run() {
        aaudio_result_t told = AAUDIO_OK;
        int64_t heard = now();
        while (!ends) {
            const uint32_t seen = ring.turn().load(std::memory_order_acquire);
            if (broken.exchange(false)) stop();  // the output has changed: a new stream
            const bool plays = ring.running();
            if (plays) heard = now();
            int64_t most = plays ? kSecond : 0;
            if (plays && !stream) {
                const aaudio_result_t r = start();
                if (r != told && r != AAUDIO_OK) ALOGW("no sound: %s", AAudio_convertResultToText(r));
                told = r;
            } else if (!plays && stream) {
                if (now() - heard >= kRest) stop();
                else most = kRest;
            }
            if (!ends) waitOn(ring.turn(), seen, most);
        }
        stop();
        ended = true;
    }
};

bool Speaker::open(int fd) {
    close();
    // Memory that ended too early would end this process with a signal; so it must not shrink.
    struct stat s{};
    const int seals = fcntl(fd, F_GET_SEALS);
    void* memory = MAP_FAILED;
    if (fstat(fd, &s) == 0 && s.st_size >= off_t(sound::kSize) && seals >= 0 &&
        (seals & F_SEAL_SHRINK)) {
        memory = mmap(nullptr, sound::kSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    }
    ::close(fd);
    if (memory == MAP_FAILED) {
        ALOGW("no memory for sound");
        return false;
    }
    auto* p = new Player;
    if (!p->ring.attach(memory)) {
        ALOGW("the memory for sound is of another version");
        munmap(memory, sound::kSize);
        delete p;
        return false;
    }
    p->memory = memory;
    p->thread = std::thread([p] { p->run(); });
    mPlayer = p;
    return true;
}

void Speaker::close() {
    if (!mPlayer) return;
    Player* p = mPlayer;
    mPlayer = nullptr;
    p->ends = true;
    while (!p->ended) {
        wake(p->ring.turn());  // again, if it was just about to wait
        usleep(1000);
    }
    p->thread.join();
    // AAudio's threads may come once more, even after the stream is closed, on some phones: they
    // find empty memory, in which nothing plays. The little that is left of it stays.
    mmap(p->memory, sound::kSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS,
         -1, 0);
}

}  // namespace wingsi
