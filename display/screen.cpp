// SPDX-License-Identifier: GPL-3.0-or-later
// Derived in part from iGSI's display/host.cpp, and from Droidmony's native/screen.cc (the
// layers, AGPL-3.0-only).
#define LOG_TAG "hosnext-display"

#include "screen.h"

#include <poll.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <mutex>
#include <thread>
#include <vector>

#include <android/native_window.h>
#include <binder/IServiceManager.h>
#include <binder/ProcessState.h>
#include <gui/DisplayEventReceiver.h>
#include <gui/LayerState.h>
#include <gui/Surface.h>
#include <gui/SurfaceComposerClient.h>
#include <gui/SurfaceControl.h>
#include <log/log.h>
#include <ui/DisplayMode.h>
#include <ui/Fence.h>
#include <ui/PixelFormat.h>
#include <utils/String16.h>
#include <utils/String8.h>

#include "backlight.h"

using namespace android;
using Transaction = SurfaceComposerClient::Transaction;

namespace hosnext::screen {
namespace {

// Below Recovery's layer (0x40000001), above the boot animation's.
constexpr int32_t kLayerZ = 0x40000000;
constexpr int kPowerOff = 0, kPowerOn = 2;  // the composer HAL's

sp<SurfaceComposerClient> gClient;
sp<IBinder> gToken;
sp<SurfaceControl> gRoot;
sp<Surface> gRootSurface;
Mode gSize;
Viewport gViewport;
float gLevel = -1;
bool gLights = false;  // the brightness is the lights HAL's

// Each of HarmonyOS' layers is a buffer's or a plain colour's: one of the two is shown.
struct Layer {
    sp<SurfaceControl> picture, colour;
    u64 ino = 0;  // of the buffer on it, which is pinned
    bool shown = false;
};
Layer gLayers[D_MAXL];
std::mutex gLock;  // of the layers and the pacing
bool gVisible = false;

// Every picture gets a refresh of the panel of its own. Given to Android as soon as they are
// finished, pictures of a fluent movement come in pairs for the same refresh and one is dropped.
int64_t gBeatAt = 0, gBeatLength = 8333333, gSlot = 0;

int64_t nanoseconds() {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

// When the next picture should be on the screen; 0: whenever. Called with gLock held.
int64_t nextSlot() {
    const int64_t now = nanoseconds(), length = gBeatLength, beat = gBeatAt;
    const int64_t at = now + length * 3 / 4;
    if (!beat || now > beat + 1000000000) return 0;
    int64_t t = beat + (at > beat ? (at - beat + length - 1) / length : 0) * length;
    if (t < gSlot + length / 2) t += length * ((gSlot + length / 2 - t) / length + 1);
    if (t > at + length * 3) t = at;
    gSlot = t;
    return t - length / 2;
}

Rect rect(const Box& b) {
    return Rect(b.left, b.top, b.right, b.bottom);
}

sp<SurfaceControl> child(const char* name, int32_t kind, int z) {
    sp<SurfaceControl> layer = gClient->createSurface(
            String8(name), 0, 0, PIXEL_FORMAT_RGBA_8888,
            kind | ISurfaceComposerClient::eHidden, gRoot->getHandle());
    if (layer == nullptr || !layer->isValid()) return nullptr;
    Transaction().setLayer(layer, z).apply();
    return layer;
}

// Puts one of HarmonyOS' layers on `layer`; false if there is nothing of it to see.
bool put(Transaction& t, Layer& layer, const DLayer& d, Buffers& buffers) {
    const Box to = gViewport.place({d.dst[0], d.dst[1], d.dst[0] + d.dst[2], d.dst[1] + d.dst[3]});
    if (to.left >= to.right || to.top >= to.bottom) return false;
    if (d.flags & 1) {
        const half3 colour((d.color & 255) / 255.f, (d.color >> 8 & 255) / 255.f,
                           (d.color >> 16 & 255) / 255.f);
        t.setColor(layer.colour, colour).setAlpha(layer.colour, d.alpha);
        t.setCrop(layer.colour, Rect(to.right - to.left, to.bottom - to.top));
        t.setPosition(layer.colour, to.left, to.top).show(layer.colour).hide(layer.picture);
        layer.ino = 0;
        return true;
    }
    const sp<GraphicBuffer> buffer = buffers.pin(d.ino);
    if (buffer == nullptr) {
        static int said;
        if (said++ < 10) ALOGW("unknown buffer %llu", static_cast<unsigned long long>(d.ino));
        return false;
    }
    // A layer's own axes are those of the buffer once it is turned, and so is its crop.
    const int width = buffer->getWidth(), height = buffer->getHeight();
    const int quarters = ((d.flags >> 2 & 3) + gViewport.quarters) & 3;
    const Box crop = turnBox(
            {d.crop[0], d.crop[1], d.crop[0] + d.crop[2], d.crop[1] + d.crop[3]}, width, height,
            quarters);
    if (crop.left >= crop.right || crop.top >= crop.bottom) {
        buffers.drop(d.ino);
        return false;
    }
    const float sx = float(to.right - to.left) / float(crop.right - crop.left);
    const float sy = float(to.bottom - to.top) / float(crop.bottom - crop.top);
    t.setBuffer(layer.picture, buffer);
    t.setTransform(layer.picture, gViewport.transform(d.flags >> 2 & 3));
    t.setCrop(layer.picture, rect(crop));
    t.setMatrix(layer.picture, sx, 0, 0, sy);
    t.setPosition(layer.picture, to.left - crop.left * sx, to.top - crop.top * sy);
    t.setAlpha(layer.picture, d.alpha);
    t.setFlags(layer.picture, d.flags & 2 ? layer_state_t::eLayerOpaque : 0,
               layer_state_t::eLayerOpaque);
    // A picture whose white is brighter than an ordinary one: sRGB that goes beyond its white.
    const float over = std::max(1.f, d.over);
    t.setDataspace(layer.picture, over > 1 ? static_cast<ui::Dataspace>(0x18810000)
                                           : ui::Dataspace::UNKNOWN);
    t.setExtendedRangeBrightness(layer.picture, over, over);
    t.show(layer.picture).hide(layer.colour);
    layer.ino = d.ino;
    return true;
}

bool find(ui::DisplayMode* mode) {
    std::vector<PhysicalDisplayId> ids;
    for (int i = 0; i < 100 && (ids = SurfaceComposerClient::getPhysicalDisplayIds()).empty(); i++) {
        usleep(100000);
    }
    if (ids.empty()) return false;
    gToken = SurfaceComposerClient::getPhysicalDisplayToken(ids.front());
    return gToken != nullptr &&
           SurfaceComposerClient::getActiveDisplayMode(gToken, mode) == NO_ERROR;
}

}  // namespace

bool mode(Mode* m) {
    ProcessState::self()->startThreadPool();
    ui::DisplayMode found;
    if (!find(&found)) return false;
    *m = {found.resolution.getWidth(), found.resolution.getHeight(),
          int(found.peakRefreshRate + 0.5f), int((found.xDpi + found.yDpi) / 2 + 0.5f)};
    return true;
}

bool open(const Viewport& viewport) {
    if (!mode(&gSize)) return false;
    const sp<IBinder> flinger =
            defaultServiceManager()->waitForService(String16("SurfaceFlingerAIDL"));
    // Its layers die with it: end, and init starts this again.
    struct Death : IBinder::DeathRecipient {
        void binderDied(const wp<IBinder>&) override { _exit(1); }
    };
    static sp<Death> death = sp<Death>::make();
    if (flinger != nullptr) flinger->linkToDeath(death);
    gViewport = viewport;

    gClient = sp<SurfaceComposerClient>::make();
    // Hidden until there is a picture: Recovery's logo stays until then.
    gRoot = gClient->createSurface(String8("HosNextGSI"), gSize.width, gSize.height,
                                   PIXEL_FORMAT_RGBA_8888,
                                   ISurfaceComposerClient::eOpaque |
                                           ISurfaceComposerClient::eHidden);
    if (gRoot == nullptr || !gRoot->isValid()) return false;
    Transaction t;
    t.setDisplayLayerStack(gToken, ui::DEFAULT_LAYER_STACK);
    t.setLayerStack(gRoot, ui::DEFAULT_LAYER_STACK).setLayer(gRoot, kLayerZ);
    t.apply(true);
    gRootSurface = gRoot->getSurface();
    ANativeWindow_setBuffersGeometry(gRootSurface.get(), gSize.width, gSize.height,
                                     WINDOW_FORMAT_RGBA_8888);
    ANativeWindow_Buffer b;
    if (ANativeWindow_lock(gRootSurface.get(), &b, nullptr) != 0) return false;
    for (int y = 0; y < b.height; y++) {
        uint32_t* row = static_cast<uint32_t*>(b.bits) + size_t(y) * b.stride;
        std::fill(row, row + b.width, 0xff000000u);
    }
    ANativeWindow_unlockAndPost(gRootSurface.get());
    for (int i = 0; i < D_MAXL; i++) {
        gLayers[i].picture = child("HarmonyOS layer", ISurfaceComposerClient::eFXSurfaceBufferState,
                                   i + 1);
        gLayers[i].colour = child("HarmonyOS colour", ISurfaceComposerClient::eFXSurfaceEffect,
                                  i + 1);
        if (gLayers[i].picture == nullptr || gLayers[i].colour == nullptr) return false;
    }
    ALOGI("screen %dx%d %d Hz, turned by %d", gSize.width, gSize.height, gSize.hz,
          gViewport.quarters * 90);
    return true;
}

const Mode& size() {
    return gSize;
}

void show(const DMsg& m, Buffers& buffers, std::function<void()> done) {
    struct Flight {
        Buffers* buffers;
        std::vector<u64> old;
        std::function<void()> done;
    };
    std::lock_guard lock(gLock);
    Flight* f = new Flight{&buffers, {}, std::move(done)};
    Transaction t;
    const int n = int(std::min<u32>(m.n, D_MAXL));
    for (int i = 0; i < D_MAXL; i++) {
        Layer& layer = gLayers[i];
        const u64 old = layer.ino;
        if (i < n && put(t, layer, m.l[i], buffers)) {
            layer.shown = true;
        } else if (layer.shown) {
            t.hide(layer.picture).hide(layer.colour);
            layer.shown = false;
            layer.ino = 0;
        } else {
            continue;
        }
        if (old) f->old.push_back(old);
    }
    if (!gVisible) {
        t.show(gRoot);
        gVisible = true;
    }
    if (const int64_t at = nextSlot()) t.setDesiredPresentTime(at);
    t.addTransactionCompletedCallback(
            [](void* context, nsecs_t, const sp<Fence>&,
               const std::vector<SurfaceControlStats>& stats) {
                Flight* flight = static_cast<Flight*>(context);
                for (const SurfaceControlStats& s : stats) {
                    if (s.previousReleaseFence != nullptr) s.previousReleaseFence->wait(100);
                }
                for (u64 ino : flight->old) flight->buffers->drop(ino);
                flight->done();
                delete flight;
            },
            f);
    t.apply();
}

void forget(Buffers& buffers) {
    std::lock_guard lock(gLock);
    for (Layer& layer : gLayers) {
        // SurfaceFlinger has its own hold on the buffer, so the picture stays.
        if (layer.ino) buffers.drop(layer.ino);
        layer.ino = 0;
    }
}

void beats(std::function<void(int64_t)> beat) {
    std::thread([beat = std::move(beat)] {
        setpriority(PRIO_PROCESS, 0, -8);  // the picture waits for this
        DisplayEventReceiver events;
        if (events.initCheck() != NO_ERROR || events.setVsyncRate(1) != NO_ERROR) {
            ALOGE("no vsync from SurfaceFlinger");
            _exit(1);
        }
        pollfd fd{events.getFd(), POLLIN, 0};
        for (;;) {
            if (poll(&fd, 1, -1) <= 0) continue;
            DisplayEventReceiver::Event event[8];
            for (ssize_t n; (n = events.getEvents(event, 8)) > 0;) {
                for (ssize_t i = 0; i < n; i++) {
                    if (event[i].header.type != DisplayEventType::DISPLAY_EVENT_VSYNC) continue;
                    const int64_t t = event[i].header.timestamp;
                    {
                        std::lock_guard lock(gLock);
                        const int64_t length = t - gBeatAt;
                        if (length > 4000000 && length < 45000000) gBeatLength = length;
                        gBeatAt = t;
                    }
                    beat(t);
                }
            }
        }
    }).detach();
}

void power(bool on) {
    if (!on && gLights) setBacklight(gLevel, false);
    SurfaceComposerClient::setDisplayPowerMode(gToken, on ? kPowerOn : kPowerOff);
    if (on && gLevel >= 0) brightness(gLevel);
}

void brightness(float level) {
    gLevel = std::clamp(level, 0.01f, 1.f);
    gLights = false;
    if (!SurfaceComposerClient::getDisplayBrightnessSupport(gToken)) {
        gLights = setBacklight(gLevel, true);
        if (gLights) return;
    }
    gui::DisplayBrightness b;
    b.sdrWhitePoint = b.displayBrightness = gLevel;
    const status_t status = SurfaceComposerClient::setDisplayBrightness(gToken, b);
    if (status != NO_ERROR) ALOGW("brightness %.2f: error %d", gLevel, status);
}

}  // namespace hosnext::screen
