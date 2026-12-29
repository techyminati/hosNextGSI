// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's native/screen.cc.
#define LOG_TAG "hosnext-display"

#include "buffers.h"

#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#include <android/hardware_buffer.h>
#include <log/log.h>
#include <vndk/hardware_buffer.h>

#include "wire.h"

namespace hosnext {
namespace {

// Of the files of a buffer the one that is the picture's memory. Qualcomm's allocator has it first,
// MediaTek's behind two of its own.
int pixels(const native_handle_t* h) {
    for (int i = 0; h && i < h->numFds; i++) {
        char path[40], target[24];
        snprintf(path, sizeof path, "/proc/self/fd/%d", h->data[i]);
        const ssize_t n = readlink(path, target, sizeof target);
        if ((n >= 7 && !memcmp(target, "/dmabuf", 7)) ||
            (n >= 17 && !memcmp(target, "anon_inode:dmabuf", 17))) {
            return h->data[i];
        }
    }
    return h && h->numFds > 0 ? h->data[0] : -1;
}

// Mali phones get memory that goes through the CPU's caches: MediaTek's other kind cannot do atomic
// operations, and a single one takes the phone down.
bool cached() {
    static const bool mali = [] {
        char l[8];
        return readlink("/sys/class/misc/mali0", l, sizeof l) > 0 || !access("/dev/mali0", F_OK);
    }();
    return mali;
}

}  // namespace

void Buffers::allocate(int s, DMsg m) {
    const u32 bpp = d_bpp(m.fmt);
    int fd = -1;
    android::sp<android::GraphicBuffer> memory;  // keeps the file open until it is sent
    if (m.stride >= bpp && m.size < 1ull << 31) {
        AHardwareBuffer_Desc d{};
        d.width = m.stride / bpp;
        d.height = u32((((m.size + 4095) & ~4095ull) + D_META + m.stride - 1) / m.stride);
        d.layers = 1;
        d.format = d_android(m.fmt);
        d.usage = (cached() ? 0x33 : 0x22) | 0x100 | 0x200 | 0x800;
        AHardwareBuffer* b = nullptr;
        if (const int e = AHardwareBuffer_allocate(&d, &b); e) {
            ALOGW("%dx%d format %u: %d", m.w, m.h, m.fmt, e);
        } else {
            AHardwareBuffer_describe(b, &d);
            const int file = pixels(AHardwareBuffer_getNativeHandle(b));
            struct stat st;
            if (d.stride * bpp == m.stride && file >= 0 && !fstat(file, &st)) {
                memory = android::GraphicBuffer::fromAHardwareBuffer(b);
                fd = file;
                m.seq = st.st_ino;
                std::lock_guard lock(mLock);
                mBuffers[st.st_ino] = {memory};
            } else {
                ALOGW("%dx%d format %u: row of %u bytes, wanted %u", m.w, m.h, m.fmt,
                      d.stride * bpp, m.stride);
            }
            AHardwareBuffer_release(b);  // the GraphicBuffer has its own reference
        }
    }
    sendMessage(s, m, D_HEAD, fd);
}

// The file keeps the memory, the buffer's own object is not needed.
void Buffers::plain(int s, DMsg m) {
    AHardwareBuffer_Desc d{};
    d.width = u32(m.size);
    d.height = d.layers = 1;
    d.format = AHARDWAREBUFFER_FORMAT_BLOB;
    d.usage = 3 | 0x30 | 1u << 24;
    AHardwareBuffer* b = nullptr;
    int fd = -1;
    const int e = m.size && m.size < 1u << 31 ? AHardwareBuffer_allocate(&d, &b) : -EINVAL;
    if (!e) {
        const native_handle_t* h = AHardwareBuffer_getNativeHandle(b);
        if (h && h->numFds > 0) fd = h->data[0];
    }
    if (fd < 0) ALOGW("%llu bytes: %d", static_cast<unsigned long long>(m.size), e);
    sendMessage(s, m, D_HEAD, fd);
    if (b) AHardwareBuffer_release(b);
}

android::sp<android::GraphicBuffer> Buffers::pin(u64 ino) {
    std::lock_guard lock(mLock);
    const auto it = mBuffers.find(ino);
    if (it == mBuffers.end()) return nullptr;
    it->second.pins++;
    return it->second.memory;
}

void Buffers::drop(u64 ino) {
    std::lock_guard lock(mLock);
    const auto it = mBuffers.find(ino);
    if (it != mBuffers.end() && --it->second.pins <= 0 && it->second.dead) mBuffers.erase(it);
}

void Buffers::free(u64 ino) {
    std::lock_guard lock(mLock);
    const auto it = mBuffers.find(ino);
    if (it == mBuffers.end()) return;
    it->second.dead = true;
    if (it->second.pins <= 0) mBuffers.erase(it);
}

void Buffers::forget() {
    std::lock_guard lock(mLock);
    std::erase_if(mBuffers, [](auto& entry) {
        entry.second.dead = true;
        return entry.second.pins <= 0;
    });
}

}  // namespace hosnext
