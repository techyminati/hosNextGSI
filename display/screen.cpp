// SPDX-License-Identifier: GPL-3.0-or-later
// Derived in part from iGSI's display/host.cpp.
#define LOG_TAG "hosnext-display"

#include "screen.h"

#include <math.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <algorithm>
#include <vector>

#include <android/native_window.h>
#include <binder/IServiceManager.h>
#include <binder/ProcessState.h>
#include <gui/Surface.h>
#include <gui/SurfaceComposerClient.h>
#include <gui/SurfaceControl.h>
#include <log/log.h>
#include <ui/DisplayMode.h>
#include <ui/PixelFormat.h>
#include <utils/String16.h>
#include <utils/String8.h>

#include "backlight.h"
#include "fit.h"

using namespace android;
using Transaction = SurfaceComposerClient::Transaction;

namespace hosnext::screen {
namespace {

// Below Recovery's layer (0x40000001), above the boot animation's.
constexpr int32_t kLayerZ = 0x40000000;
constexpr int kPowerOff = 0, kPowerOn = 2;  // the composer HAL's
constexpr int kArrow = 20;                  // the pointer's rows, before it is enlarged

sp<SurfaceComposerClient> gClient;
sp<IBinder> gToken;
sp<SurfaceControl> gRoot, gPicture, gPointer;
sp<Surface> gRootSurface, gPictureSurface;
Mode gSize;
int gRotation = 0;
int gWidth = 0, gHeight = 0;  // of the picture's layer
float gLevel = -1;
bool gLights = false;  // the brightness is the lights HAL's
bool gKeepShape = false;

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

// A layer of width by height turned and enlarged to where the picture has x, y. x' = dsdx x +
// dtdy y, y' = dtdx x + dsdy y.
void place(Transaction& t, const sp<SurfaceControl>& layer, float x, float y, float sx, float sy) {
    const float w = gSize.width, h = gSize.height;
    switch (gRotation) {
    case 90: t.setMatrix(layer, 0, sx, -sy, 0).setPosition(layer, w - y, x); break;
    case 180: t.setMatrix(layer, -sx, 0, 0, -sy).setPosition(layer, w - x, h - y); break;
    case 270: t.setMatrix(layer, 0, -sx, sy, 0).setPosition(layer, y, h - x); break;
    default: t.setMatrix(layer, sx, 0, 0, sy).setPosition(layer, x, y);
    }
}

// The panel's size along the picture's own axes.
Mode panel() {
    return gRotation % 180 ? Mode{gSize.height, gSize.width} : gSize;
}

Fit fitted(int width, int height) {
    return fit(width, height, panel().width, panel().height, gKeepShape);
}

bool makePicture(int width, int height) {
    if (gPicture != nullptr) Transaction().reparent(gPicture, nullptr).apply();
    gPictureSurface.clear();
    gWidth = gHeight = 0;
    gPicture = gClient->createSurface(String8("HosNextGSI Windows"), width, height,
                                      PIXEL_FORMAT_RGBA_8888, ISurfaceComposerClient::eOpaque,
                                      gRoot->getHandle());
    if (gPicture == nullptr || !gPicture->isValid()) {
        gPicture.clear();
        return false;
    }
    const Fit f = fitted(width, height);
    Transaction t;
    place(t, gPicture, f.left, f.top, f.scaleX, f.scaleY);
    t.setLayer(gPicture, 1).show(gPicture).show(gRoot).apply();
    gPictureSurface = gPicture->getSurface();
    ANativeWindow_setBuffersGeometry(gPictureSurface.get(), width, height,
                                     WINDOW_FORMAT_RGBA_8888);
    gWidth = width, gHeight = height;
    return true;
}

void makePointer() {
    gPointer = gClient->createSurface(String8("HosNextGSI pointer"), kArrow, kArrow,
                                      PIXEL_FORMAT_RGBA_8888, ISurfaceComposerClient::eHidden,
                                      gRoot->getHandle());
    if (gPointer == nullptr || !gPointer->isValid()) {
        gPointer.clear();
        return;
    }
    Transaction().setLayer(gPointer, 2).apply();
    const sp<Surface> surface = gPointer->getSurface();
    ANativeWindow_setBuffersGeometry(surface.get(), kArrow, kArrow, WINDOW_FORMAT_RGBA_8888);
    ANativeWindow_Buffer b;
    if (ANativeWindow_lock(surface.get(), &b, nullptr) != 0) return;
    for (int y = 0; y < b.height; y++) {
        uint32_t* row = static_cast<uint32_t*>(b.bits) + size_t(y) * b.stride;
        for (int x = 0; x < b.width; x++) {
            // A white triangle with a black edge.
            const int last = y < 14 ? y : 19 - y;
            const bool edge = x == 0 || x == last || (y >= 14 && x >= last - 1);
            row[x] = y > 18 || x > last ? 0 : edge ? 0xff000000u : 0xffffffffu;
        }
    }
    ANativeWindow_unlockAndPost(surface.get());
}

}  // namespace

bool mode(Mode* m) {
    ProcessState::self()->startThreadPool();
    ui::DisplayMode found;
    if (!find(&found)) return false;
    *m = {found.resolution.getWidth(), found.resolution.getHeight()};
    return true;
}

bool open(int rotation) {
    ProcessState::self()->startThreadPool();
    const sp<IBinder> flinger =
            defaultServiceManager()->waitForService(String16("SurfaceFlingerAIDL"));
    // Its layers die with it: end, and init starts this again.
    struct Death : IBinder::DeathRecipient {
        void binderDied(const wp<IBinder>&) override { _exit(1); }
    };
    static sp<Death> death = sp<Death>::make();
    if (flinger != nullptr) flinger->linkToDeath(death);

    ui::DisplayMode found;
    if (!find(&found)) return false;
    gSize = {found.resolution.getWidth(), found.resolution.getHeight()};
    gRotation = rotation;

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
    makePointer();
    ALOGI("screen %dx%d, turned by %d", gSize.width, gSize.height, gRotation);
    return true;
}

void keepShape(bool keep) {
    if (keep == gKeepShape) return;
    gKeepShape = keep;
    gWidth = gHeight = 0;  // the next picture gets a layer in its new place
}

const Mode& size() {
    return gSize;
}

void draw(const uint32_t* pixels, int width, int height, int stride, Box dirty) {
    if (width != gWidth || height != gHeight) {
        if (!makePicture(width, height)) return;
        dirty = {0, 0, width, height};
    }
    if (dirty.empty()) return;
    ARect r{dirty.left, dirty.top, dirty.right, dirty.bottom};
    ANativeWindow_Buffer b;
    // It enlarges the part to what this buffer lacks of the last ones.
    if (ANativeWindow_lock(gPictureSurface.get(), &b, &r) != 0) return;
    const Box part = Box{r.left, r.top, r.right, r.bottom}.within(std::min(width, b.width),
                                                                  std::min(height, b.height));
    for (int y = part.top; y < part.bottom; y++) {
        const uint32_t* __restrict from = pixels + size_t(y) * stride;
        uint32_t* __restrict to = static_cast<uint32_t*>(b.bits) + size_t(y) * b.stride;
        // Windows has blue in the lowest byte, the buffer red.
        for (int x = part.left; x < part.right; x++) {
            const uint32_t p = from[x];
            to[x] = 0xff000000u | (p & 0xff00u) | ((p >> 16) & 0xffu) | ((p & 0xffu) << 16);
        }
    }
    ANativeWindow_unlockAndPost(gPictureSurface.get());
}

void pointer(bool shown, int x, int y, int width, int height) {
    if (gPointer == nullptr || width <= 0 || height <= 0) return;
    Transaction t;
    if (shown) {
        const Fit f = fitted(width, height);
        const float larger = std::max(1.f, std::min(gSize.width, gSize.height) / 540.f);
        place(t, gPointer, f.left + x * f.scaleX, f.top + y * f.scaleY, larger, larger);
        t.show(gPointer);
    } else {
        t.hide(gPointer);
    }
    t.apply();
}

void toPicture(float u, float v, int width, int height, int* x, int* y) {
    float a = u, b = v;
    switch (gRotation) {
    case 90: a = v, b = 1 - u; break;
    case 180: a = 1 - u, b = 1 - v; break;
    case 270: a = 1 - v, b = u; break;
    }
    if (width <= 0 || height <= 0) {
        *x = *y = 0;
        return;
    }
    hosnext::toPicture(fitted(width, height), a, b, width, height, panel().width, panel().height, x, y);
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
