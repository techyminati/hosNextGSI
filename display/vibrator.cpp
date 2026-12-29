// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's app/src/main/java/moe/n4tsu/ash/Main.java.
// HarmonyOS' vibrator (droidmony/drivers/vibrator). There is no VibratorManager without the
// framework, so this talks to the vibrator HAL itself. As there, a newer message replaces what is
// still running.
#define LOG_TAG "hosnext-display"

#include "media.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>

#include <errno.h>
#include <sys/socket.h>

#include <aidl/android/hardware/vibrator/IVibrator.h>
#include <android/binder_manager.h>
#include <log/log.h>

#include "vib.h"

namespace hosnext {
namespace {

using aidl::android::hardware::vibrator::Effect;
using aidl::android::hardware::vibrator::EffectStrength;
using aidl::android::hardware::vibrator::IVibrator;

class Motor {
public:
    void tell(const VibMsg& m) {
        std::lock_guard lock(mMutex);
        if (!mStarted) {
            std::thread([this] { run(); }).detach();
            mStarted = true;
        }
        mWanted = m;
        mTurn++;
        mChanged.notify_one();
    }

    void connected(int by) {
        std::lock_guard lock(mMutex);
        mConnections += by;
    }

    bool unused() {
        std::lock_guard lock(mMutex);
        return mConnections == 0;
    }

private:
    void run() {
        uint64_t done = 0;
        for (;;) {
            VibMsg m;
            {
                std::unique_lock lock(mMutex);
                mChanged.wait(lock, [&] { return mTurn != done; });
                m = mWanted;
                done = mTurn;
            }
            if (find()) play(m, done);
        }
    }

    // False once a newer message has come.
    bool pause(uint32_t ms, uint64_t turn) {
        std::unique_lock lock(mMutex);
        return !mChanged.wait_for(lock, std::chrono::milliseconds(ms),
                                  [&] { return mTurn != turn; });
    }

    bool find() {
        if (mHal) return true;
        const std::string name = std::string(IVibrator::descriptor) + "/default";
        if (!AServiceManager_isDeclared(name.c_str())) return false;
        mHal = IVibrator::fromBinder(
                ndk::SpAIBinder(AServiceManager_waitForService(name.c_str())));
        if (!mHal) return false;
        int32_t capabilities = 0;
        mHal->getCapabilities(&capabilities);
        mAmplitudes = capabilities & IVibrator::CAP_AMPLITUDE_CONTROL;
        return true;
    }

    // A HAL that has died is looked up again for the next message.
    void check(const ndk::ScopedAStatus& status) {
        if (status.isOk()) return;
        ALOGW("vibrator: %s", status.getDescription().c_str());
        if (status.getStatus() == STATUS_DEAD_OBJECT) mHal = nullptr;
    }

    void off() {
        if (mHal) check(mHal->off());
    }

    // `amplitude` 1..255, or -1 for the device's own, which is full strength.
    void on(uint32_t ms, int amplitude) {
        if (!mHal) return;
        check(mHal->on(int32_t(ms), nullptr));
        if (mHal && mAmplitudes) {
            const int a = amplitude < 0 ? 255 : std::clamp(amplitude, 1, 255);
            check(mHal->setAmplitude(float(a) / 255));
        }
    }

    void effect(const VibMsg& m, uint64_t turn) {
        const int fx = m.effect;
        const uint32_t ms = fx == VIB_FX_HEAVY ? 35
                            : fx == VIB_FX_SOFT ? 10
                            : fx == VIB_FX_TICK ? 12
                                                : 20;
        if (m.amplitude > 0 && mAmplitudes) {
            if (fx != VIB_FX_DOUBLE) return on(ms, m.amplitude);
            on(15, m.amplitude);
            if (!pause(60, turn)) return;  // 15 ms on, 45 ms of rest
            return on(15, m.amplitude);
        }
        if (fx == VIB_FX_SOFT && mAmplitudes) return on(10, 80);
        const Effect wanted = fx == VIB_FX_TICK     ? Effect::TICK
                              : fx == VIB_FX_HEAVY  ? Effect::HEAVY_CLICK
                              : fx == VIB_FX_DOUBLE ? Effect::DOUBLE_CLICK
                                                    : Effect::CLICK;
        int32_t length = 0;
        const ndk::ScopedAStatus status =
                mHal->perform(wanted, EffectStrength::MEDIUM, nullptr, &length);
        // Not every HAL has the presets.
        if (status.getExceptionCode() == EX_UNSUPPORTED_OPERATION) return on(ms, -1);
        check(status);
    }

    void wave(const VibMsg& m, uint64_t turn) {
        const u32 count = std::min<u32>(m.count, VIB_MAX_STEPS);
        for (u32 i = 0; i < count && mHal; i++) {
            const u32 ms = std::clamp<u32>(m.durations[i], 1, 60000);
            if (m.amplitudes[i]) {
                on(ms, m.amplitudes[i]);
            } else {
                off();
            }
            if (!pause(ms, turn)) return;
        }
    }

    void play(const VibMsg& m, uint64_t turn) {
        off();
        if (!mHal) return;
        if (m.op == VIB_ONCE) {
            on(std::clamp<u32>(m.duration, 1, 60000), m.amplitude);
        } else if (m.op == VIB_EFFECT) {
            effect(m, turn);
        } else if (m.op == VIB_WAVE) {
            wave(m, turn);
        }
    }

    std::mutex mMutex;
    std::condition_variable mChanged;
    VibMsg mWanted{};
    uint64_t mTurn = 0;
    int mConnections = 0;
    bool mStarted = false;
    // the worker's
    std::shared_ptr<IVibrator> mHal;
    bool mAmplitudes = false;
};

// Never destroyed: its thread runs as long as the process.
Motor& motor() {
    static Motor* m = new Motor;
    return *m;
}

}  // namespace

void serveVibrator(int s) {
    motor().connected(1);
    for (;;) {
        VibMsg m;
        ssize_t n;
        do n = recv(s, &m, sizeof m, 0);
        while (n < 0 && errno == EINTR);
        if (n < ssize_t(sizeof m)) break;
        motor().tell(m);
    }
    motor().connected(-1);
    if (motor().unused()) stopVibrator();
}

void stopVibrator() {
    VibMsg stop{};
    stop.op = VIB_STOP;
    motor().tell(stop);
}

}  // namespace hosnext
