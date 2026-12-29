// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's native/screen.cc. The memory HarmonyOS draws into: Android's allocator makes it,
// so that the compositor can show it without a copy, and HarmonyOS gets its file.
#pragma once

#include <mutex>
#include <unordered_map>

#include <ui/GraphicBuffer.h>

#include "disp.h"

namespace hosnext {

class Buffers {
public:
    // D_ALLOC: answers on `s` with the buffer's file, or without one.
    void allocate(int s, DMsg m);
    // D_PLAIN: memory for a picture that is never shown.
    static void plain(int s, DMsg m);

    // The buffer whose file has this inode, held until drop(); null if unknown.
    android::sp<android::GraphicBuffer> pin(u64 ino);
    void drop(u64 ino);  // one pin
    void free(u64 ino);  // D_FREE: it goes once nothing holds it
    void forget();       // HarmonyOS has ended

private:
    struct Buffer {
        android::sp<android::GraphicBuffer> memory;
        int pins = 0;
        bool dead = false;
    };
    std::mutex mLock;
    std::unordered_map<u64, Buffer> mBuffers;
};

}  // namespace hosnext
