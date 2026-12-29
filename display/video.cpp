// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's native/video.h.
// Video for HarmonyOS: one connection of drivers/video/omx.cc is one MediaCodec, that is the
// phone's own video chip. The bitstream comes in shared memory; a picture is copied out of the
// decoder into HarmonyOS' picture (a dma-buf), or out of that into the encoder.
#define LOG_TAG "hosnext-display"

#include "media.h"

#include <linux/dma-buf.h>
#include <media/NdkMediaCodec.h>
#include <media/NdkMediaFormat.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <log/log.h>

#include "video.h"
#include "wire.h"

namespace hosnext {
namespace {

// HarmonyOS' pixel formats (VMsg::color)
constexpr u32 kNv21 = 25, kP010 = 35, kP010Swapped = 36, kP010Other = 37;
// Android's (the codec's "color-format")
constexpr int kPlanar = 19, kNv12 = 21, kTenBit = 54;
constexpr u32 kOmxCodecConfig = 0x80;  // VMsg::flags of V_IN
constexpr int kPictures = 64;          // finished ones that wait, and mappings kept

// How a picture lies in the codec's buffer.
struct Shape {
    int w = 0, h = 0, x = 0, y = 0, stride = 0, slice = 0, format = 0;
};

bool isTenBit(u32 color) {
    return color == kP010 || color == kP010Swapped;
}

bool isSwapped(u32 color) {
    return color == kNv21 || color == kP010Swapped;
}

// Copies a row of interleaved U and V, the two exchanged if HarmonyOS wants that.
void copyChroma(u8* to, const u8* from, size_t row, bool tenBit, bool swap) {
    if (!swap) {
        memcpy(to, from, row);
    } else if (!tenBit) {
        for (size_t x = 0; x < row; x += 2) to[x] = from[x + 1], to[x + 1] = from[x];
    } else {
        for (size_t x = 0; x < row; x += 4) {
            memcpy(to + x, from + x + 2, 2);
            memcpy(to + x + 2, from + x, 2);
        }
    }
}

void syncPicture(int fd, uint64_t flags) {
    dma_buf_sync sync{flags};
    ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync);
}

// Length of what comes before the first picture of a stream.
size_t parameterSets(bool hevc, const u8* p, size_t n) {
    for (size_t i = 0; i + 3 < n; i++) {
        if (p[i] || p[i + 1] || p[i + 2] != 1) continue;
        const int type = hevc ? p[i + 3] >> 1 & 63 : p[i + 3] & 31;
        if (hevc ? type < 32 : type >= 1 && type <= 5) return i && !p[i - 1] ? i - 1 : i;
    }
    return n;
}

class Codec {
public:
    Codec(bool hevc, bool encodes) : mHevc(hevc), mEncodes(encodes) {}

    ~Codec() {
        if (mCodec) {
            if (mOn) AMediaCodec_stop(mCodec);
            AMediaCodec_delete(mCodec);
            ALOGI("video: closed");
        }
        for (int i = 0; i < mMaps; i++) munmap(mMap[i].p, mMap[i].n);
        if (mShm) munmap(mShm, mCapacity);
    }

    bool share(int fd, size_t size) {
        if (mShm) munmap(mShm, mCapacity);
        const int prot = mEncodes ? PROT_READ | PROT_WRITE : PROT_READ;
        void* p = fd >= 0 ? mmap(nullptr, size, prot, MAP_SHARED, fd, 0) : MAP_FAILED;
        mShm = p == MAP_FAILED ? nullptr : static_cast<u8*>(p);
        mCapacity = mShm ? size : 0;
        return mShm != nullptr;
    }

    // Does what `m` asks and makes it the answer. `fd` is the file that came along, or -1.
    void handle(VMsg& m, int fd) {
        m.err = 0;
        if (mEncodes) {
            encoder(m, fd);
        } else {
            decoder(m, fd);
        }
        m.err = mError;
    }

private:
    const char* mime() const { return mHevc ? "video/hevc" : "video/avc"; }

    // Configures and starts; takes the format over.
    bool begin(AMediaFormat* f, u32 flags) {
        media_status_t e = AMediaCodec_configure(mCodec, f, nullptr, nullptr, flags);
        if (e == AMEDIA_OK) e = AMediaCodec_start(mCodec);
        AMediaFormat_delete(f);
        mOn = e == AMEDIA_OK;
        mError = e;
        return mOn;
    }

    // --- decoding ---

    bool startDecoder(const VMsg& m) {
        mCodec = AMediaCodec_createDecoderByType(mime());
        if (!mCodec) return false;
        AMediaFormat* f = AMediaFormat_new();
        AMediaFormat_setString(f, "mime", mime());
        AMediaFormat_setInt32(f, "width", m.w > 0 ? m.w : 1920);
        AMediaFormat_setInt32(f, "height", m.h > 0 ? m.h : 1080);
        const bool ten = m.color == kP010Swapped || m.color == kP010Other;
        AMediaFormat_setInt32(f, "color-format", ten ? kTenBit : kNv12);
        AMediaFormat_setInt32(f, "max-input-size", int(mCapacity));
        AMediaFormat_setInt32(f, "priority", 0);
        const bool ok = begin(f, 0);
        ALOGI("video: %s %dx%d format %u: %d", mime(), m.w, m.h, m.color, mError);
        return ok;
    }

    void readShape() {
        AMediaFormat* f = AMediaCodec_getOutputFormat(mCodec);
        int32_t w = 0, h = 0, left = 0, top = 0, right = -1, bottom = -1;
        AMediaFormat_getInt32(f, "width", &w);
        AMediaFormat_getInt32(f, "height", &h);
        int32_t stride = w, slice = h, format = kNv12;
        AMediaFormat_getInt32(f, "stride", &stride);
        AMediaFormat_getInt32(f, "slice-height", &slice);
        AMediaFormat_getInt32(f, "color-format", &format);
        if (AMediaFormat_getRect(f, "crop", &left, &top, &right, &bottom) && right >= left &&
            bottom >= top) {
            w = right - left + 1;
            h = bottom - top + 1;
        }
        AMediaFormat_delete(f);
        mShape = {w, h, left, top, stride, slice, format};
        ALOGI("video: pictures %dx%d, rows of %d, %d rows, layout %d", w, h, stride, slice, format);
    }

    // Takes what the decoder has finished into the queue.
    void drain(int64_t wait) {
        while (mHead - mTail < kPictures) {
            AMediaCodecBufferInfo info;
            const ssize_t i = AMediaCodec_dequeueOutputBuffer(mCodec, &info, wait);
            if (i == AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED) continue;
            if (i == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED) {
                readShape();
                continue;
            }
            if (i < 0) {
                if (i != AMEDIACODEC_INFO_TRY_AGAIN_LATER) mError = int(i);
                return;
            }
            wait = 0;
            if (info.flags & AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM) mOutputEnded = true;
            if (info.size <= 0) {
                AMediaCodec_releaseOutputBuffer(mCodec, size_t(i), false);
                continue;
            }
            if (mFlying > 0) mFlying--;
            mQueue[mHead++ % kPictures] = {size_t(i), info, mShape};
        }
    }

    // Puts one buffer of bitstream in. VS_BUSY if the decoder has no room for it yet.
    int put(const u8* p, size_t n, int64_t pts, u32 flags, int64_t wait) {
        const ssize_t i = AMediaCodec_dequeueInputBuffer(mCodec, wait);
        if (i == AMEDIACODEC_INFO_TRY_AGAIN_LATER) return VS_BUSY;
        if (i < 0) {
            mError = int(i);
            return -1;
        }
        size_t room = 0;
        u8* to = AMediaCodec_getInputBuffer(mCodec, size_t(i), &room);
        if (!to || n > room) {
            AMediaCodec_queueInputBuffer(mCodec, size_t(i), 0, 0, uint64_t(pts), 0);
            mError = -100;
            return -1;
        }
        if (n) memcpy(to, p, n);
        const media_status_t e =
                AMediaCodec_queueInputBuffer(mCodec, size_t(i), 0, n, uint64_t(pts), flags);
        if (e != AMEDIA_OK) mError = e;
        return e == AMEDIA_OK ? 0 : -1;
    }

    // HarmonyOS' picture, mapped; kept, as the same few come again and again.
    u8* map(int fd, size_t n) {
        struct stat st;
        if (fd < 0 || fstat(fd, &st)) return nullptr;
        for (int i = 0; i < mMaps; i++) {
            if (mMap[i].inode == st.st_ino) return mMap[i].n >= n ? mMap[i].p : nullptr;
        }
        void* p = mmap(nullptr, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) return nullptr;
        if (mMaps == kPictures) {
            munmap(mMap[0].p, mMap[0].n);
            mMap[0] = mMap[--mMaps];
        }
        mMap[mMaps] = {st.st_ino, static_cast<u8*>(p), n};
        return mMap[mMaps++].p;
    }

    // NV12 (or its 10-bit form, P010) comes from the chip; NV21 and planar pictures are rearranged.
    bool copyOut(const VMsg& m, int fd) {
        const auto& picture = mQueue[mTail % kPictures];
        const Shape& g = picture.shape;
        size_t length = 0;
        const u8* from = AMediaCodec_getOutputBuffer(mCodec, picture.index, &length);
        const bool ten = isTenBit(m.color), swap = isSwapped(m.color), planar = g.format == kPlanar;
        const int bytes = g.format == kTenBit ? 2 : 1;
        const size_t stride = size_t(g.stride), uv = stride * size_t(g.slice);
        const size_t row = size_t((g.w + 1) & ~1) * bytes, to = size_t(m.stride);
        const int half = (g.h + 1) / 2;
        const size_t needed = planar ? uv + uv / 2 : uv + stride * size_t(g.y / 2 + half - 1) + row;
        // The sizes are HarmonyOS' word: none may run over what is checked here.
        if (!from || m.stride < 0 || m.uv > m.size || ten != (bytes == 2) || to < row ||
            to * size_t(g.h) > m.uv || m.uv + to * size_t(half) > m.size || needed > length) {
            ALOGW("video: picture %dx%d layout %d does not fit: row %d of %zu, %zu of %zu bytes",
                  g.w, g.h, g.format, m.stride, row, length, needed);
            return false;
        }
        u8* d = map(fd, m.size);
        if (!d) return false;
        syncPicture(fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
        for (int i = 0; i < g.h; i++) {
            memcpy(d + to * size_t(i), from + stride * size_t(g.y + i) + size_t(g.x * bytes), row);
        }
        u8* c = d + m.uv;
        for (int i = 0; i < half; i++, c += to) {
            if (planar) {
                const u8* u = from + uv + stride / 2 * size_t(g.y / 2 + i) + g.x / 2;
                const u8* v = u + uv / 4;
                for (int x = 0; x < (g.w + 1) / 2; x++) {
                    c[2 * x] = swap ? v[x] : u[x];
                    c[2 * x + 1] = swap ? u[x] : v[x];
                }
                continue;
            }
            const u8* q = from + uv + stride * size_t(g.y / 2 + i) + size_t((g.x & ~1) * bytes);
            copyChroma(c, q, row, bytes == 2, swap);
        }
        syncPicture(fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
        return true;
    }

    int decodeIn(const VMsg& m) {
        if (!mOn && !mCodec) startDecoder(m);
        bool config = false;
        size_t head = 0;
        if (m.flags & kOmxCodecConfig && mShm && m.size <= mCapacity) {
            head = parameterSets(mHevc, mShm, m.size);
            config = head == m.size;
        }
        if (!mOn || !mShm || m.size > mCapacity) return -1;
        drain(0);
        const u32 flags = config ? AMEDIACODEC_BUFFER_FLAG_CODEC_CONFIG : 0;
        const int status = put(mShm, m.size, m.pts, flags, 2000);
        if (status == VS_BUSY) drain(2000);
        if (!status && head && head <= sizeof mParameters) {
            memcpy(mParameters, mShm, head);  // given again after a flush
            mParameterLength = head;
        }
        if (!status && !config) mFlying++;
        return status;
    }

    int decodeOut(VMsg& m, int fd) {
        if (!mOn) return m.eos ? VS_END : 0;
        if (m.eos && !mInputEnded &&
            !put(nullptr, 0, 0, AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM, 5000)) {
            mInputEnded = true;
        }
        drain(mHead != mTail ? 0 : m.wait || m.eos ? 4000 : 0);
        if (mHead == mTail) return mError ? -1 : mOutputEnded ? VS_END : 0;
        const auto& picture = mQueue[mTail % kPictures];
        if (m.w < picture.shape.w || m.h < picture.shape.h) {
            // HarmonyOS' picture is too small: the answer tells it the size.
            mShape.w = picture.shape.w;
            mShape.h = picture.shape.h;
            return 0;
        }
        const int status = copyOut(m, fd) ? VS_PIC : -1;
        m.pts = picture.info.presentationTimeUs;
        AMediaCodec_releaseOutputBuffer(mCodec, picture.index, false);
        mTail++;
        return status;
    }

    void decoder(VMsg& m, int fd) {
        int status = 0;
        if (m.op == V_SHM) {
            status = share(fd, m.size) ? 0 : -1;
        } else if (m.op == V_IN) {
            status = decodeIn(m);
        } else if (m.op == V_OUT) {
            status = decodeOut(m, fd);
        } else if (m.op == V_FLUSH && mOn) {
            const media_status_t e = AMediaCodec_flush(mCodec);
            mHead = mTail = mFlying = 0;
            mInputEnded = mOutputEnded = false;
            if (e != AMEDIA_OK) {
                mError = e;
                status = -1;
            } else if (mParameterLength) {
                put(mParameters, mParameterLength, 0, AMEDIACODEC_BUFFER_FLAG_CODEC_CONFIG, 20000);
            }
        }
        m.status = status;
        m.w = mShape.w;
        m.h = mShape.h;
        m.ready = mHead - mTail;
        // How many the driver may count as still inside: never so many that it stops feeding.
        const int most = m.ready < 11 ? 11 - m.ready : 0;
        m.inflight = mFlying > 11 - m.ready ? most : mFlying;
    }

    // --- encoding ---

    bool startEncoder(const VMsg& m) {
        mCodec = AMediaCodec_createEncoderByType(mime());
        if (!mCodec) return false;
        const bool ten = isTenBit(m.color);
        float rate = m.uv ? float(m.uv) / 65536 : 30;
        if (rate < 1 || rate > 240) rate = 30;
        AMediaFormat* f = AMediaFormat_new();
        auto set = [f](const char* key, int value) { AMediaFormat_setInt32(f, key, value); };
        AMediaFormat_setString(f, "mime", mime());
        set("width", m.w);
        set("height", m.h);
        set("color-format", ten ? kTenBit : kNv12);
        set("bitrate", m.size > 200000000 ? 200000000 : int(m.size));
        set("frame-rate", int(rate + .5f));
        AMediaFormat_setFloat(f, "i-frame-interval",
                              m.stride > 100000 ? -1.f : float(m.stride) / rate);
        set("bitrate-mode", m.wait == 2 ? 2 : 1);
        set("max-bframes", 0);
        set("priority", 0);
        if (ten) set("profile", mHevc ? 2 : 0);
        const int primaries = m.ready >> 16 & 255, transfer = m.ready >> 8 & 255;
        const bool wide = primaries == 9 || (ten && !primaries);
        set("color-range", m.ready >> 24 & 1 ? 1 : 2);
        set("color-standard", wide ? 6 : 1);
        set("color-transfer", transfer == 16 ? 6 : transfer == 18 || (ten && !transfer) ? 7 : 3);
        const bool ok = begin(f, AMEDIACODEC_CONFIGURE_FLAG_ENCODE);
        mShape = {m.w, m.h, 0, 0, m.w * (ten ? 2 : 1), m.h, ten ? kTenBit : kNv12};
        AMediaFormat* in = ok ? AMediaCodec_getInputFormat(mCodec) : nullptr;
        if (in) {
            AMediaFormat_getInt32(in, "stride", &mShape.stride);
            AMediaFormat_getInt32(in, "slice-height", &mShape.slice);
            AMediaFormat_delete(in);
        }
        ALOGI("film: %s %dx%d format %u, %llu bits/s, %.0f/s, key every %d: %d", mime(), m.w, m.h,
              m.color, static_cast<unsigned long long>(m.size), rate, m.stride, mError);
        return ok;
    }

    // Copies HarmonyOS' picture into the chip's memory.
    int copyIn(const VMsg& m, int fd) {
        const bool ten = mShape.format == kTenBit, swap = isSwapped(m.color);
        const int bytes = ten ? 2 : 1;
        if (ten != isTenBit(m.color)) {
            mError = -200;
            return -1;
        }
        const int w = m.w < mShape.w ? m.w : mShape.w, h = m.h < mShape.h ? m.h : mShape.h;
        const size_t from = size_t(m.stride), row = size_t(w & ~1) * bytes;
        if (m.stride < 0 || m.uv > m.size || from < row || m.uv < from * size_t(h) ||
            m.uv + from * size_t(h / 2) > m.size) {
            mError = -201;
            return -1;
        }
        const u8* s = map(fd, m.size);
        if (!s) {
            mError = -202;
            return -1;
        }
        const ssize_t i = AMediaCodec_dequeueInputBuffer(mCodec, 2000);
        if (i == AMEDIACODEC_INFO_TRY_AGAIN_LATER) return VS_BUSY;
        if (i < 0) {
            mError = int(i);
            return -1;
        }
        size_t room = 0;
        const size_t to = size_t(mShape.stride), uv = to * size_t(mShape.slice);
        u8* d = AMediaCodec_getInputBuffer(mCodec, size_t(i), &room);
        const size_t needed = uv + to * size_t(h / 2 - 1) + row;
        if (!d || needed > room || to < row) {
            ALOGW("film: %zu of %zu bytes", needed, room);
            AMediaCodec_queueInputBuffer(mCodec, size_t(i), 0, 0, uint64_t(m.pts), 0);
            mError = -203;
            return -1;
        }
        syncPicture(fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
        for (int y = 0; y < h; y++) memcpy(d + to * size_t(y), s + from * size_t(y), row);
        const u8* q = s + m.uv;
        u8* c = d + uv;
        for (int y = 0; y < h / 2; y++, q += from, c += to) copyChroma(c, q, row, ten, swap);
        syncPicture(fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
        const size_t whole = uv + to * size_t(h / 2);
        const media_status_t e = AMediaCodec_queueInputBuffer(
                mCodec, size_t(i), 0, whole <= room ? whole : needed, uint64_t(m.pts), 0);
        if (e != AMEDIA_OK) mError = e;
        return e == AMEDIA_OK ? 0 : -1;
    }

    // What comes out of the encoder goes into the shared memory.
    int encodeOut(VMsg& m) {
        if (m.eos && !mInputEnded &&
            !put(nullptr, 0, 0, AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM, 5000)) {
            mInputEnded = true;
        }
        for (;;) {
            AMediaCodecBufferInfo info;
            const ssize_t i =
                    AMediaCodec_dequeueOutputBuffer(mCodec, &info, m.wait || m.eos ? 4000 : 0);
            if (i == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED ||
                i == AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED) {
                continue;
            }
            if (i == AMEDIACODEC_INFO_TRY_AGAIN_LATER) return mOutputEnded ? VS_END : 0;
            if (i < 0) {
                mError = int(i);
                return -1;
            }
            if (info.flags & AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM) mOutputEnded = true;
            if (info.size <= 0) {
                AMediaCodec_releaseOutputBuffer(mCodec, size_t(i), false);
                if (mOutputEnded) return VS_END;
                continue;
            }
            size_t room = 0;
            const u8* b = AMediaCodec_getOutputBuffer(mCodec, size_t(i), &room);
            int status = VS_PIC;
            if (!b || size_t(info.size) > mCapacity) {
                mError = -204;
                status = -1;
            } else {
                memcpy(mShm, b + info.offset, size_t(info.size));
                m.size = u64(info.size);
                m.pts = info.presentationTimeUs;
                m.flags = (info.flags & AMEDIACODEC_BUFFER_FLAG_KEY_FRAME ? 1u : 0u) |
                          (info.flags & AMEDIACODEC_BUFFER_FLAG_CODEC_CONFIG ? 2u : 0u);
            }
            AMediaCodec_releaseOutputBuffer(mCodec, size_t(i), false);
            return status;
        }
    }

    void encoder(VMsg& m, int fd) {
        int status = 0;
        if (m.op == V_SET) {
            if (!mCodec) {
                status = startEncoder(m) ? 0 : -1;
            } else if (mOn) {
                AMediaFormat* f = AMediaFormat_new();
                AMediaFormat_setInt32(f, "video-bitrate", int(m.size));
                if (m.flags & 1) AMediaFormat_setInt32(f, "request-sync", 0);
                AMediaCodec_setParameters(mCodec, f);
                AMediaFormat_delete(f);
            }
        } else if (!mOn) {
            status = -1;
        } else if (m.op == V_IN) {
            status = copyIn(m, fd);
        } else if (m.op == V_OUT) {
            status = encodeOut(m);
        } else if (m.op == V_FLUSH) {
            AMediaCodec_flush(mCodec);
            mInputEnded = mOutputEnded = false;
        }
        m.status = status;
    }

    const bool mHevc, mEncodes;
    AMediaCodec* mCodec = nullptr;
    bool mOn = false, mInputEnded = false, mOutputEnded = false;
    int mError = 0;
    u8* mShm = nullptr;  // the bitstream
    size_t mCapacity = 0;
    Shape mShape;
    struct {
        size_t index;
        AMediaCodecBufferInfo info;
        Shape shape;
    } mQueue[kPictures] = {};
    int mHead = 0, mTail = 0, mFlying = 0;
    struct {
        ino_t inode;
        u8* p;
        size_t n;
    } mMap[kPictures] = {};
    int mMaps = 0;
    u8 mParameters[4096] = {};
    size_t mParameterLength = 0;
};

// A VMsg and the file that may come with it.
bool receive(int s, VMsg* m, int* fd) {
    iovec io{m, sizeof *m};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    msghdr h{};
    h.msg_iov = &io, h.msg_iovlen = 1;
    h.msg_control = control, h.msg_controllen = sizeof control;
    ssize_t n;
    do n = recvmsg(s, &h, MSG_CMSG_CLOEXEC);
    while (n < 0 && errno == EINTR);
    *fd = -1;
    const cmsghdr* c = n < 0 ? nullptr : CMSG_FIRSTHDR(&h);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
        memcpy(fd, CMSG_DATA(c), sizeof *fd);
    }
    return n == ssize_t(sizeof *m);
}

}  // namespace

void serveVideo(int s, const DMsg& first, int memory) {
    auto codec = std::make_unique<Codec>(first.fmt & 1, first.fmt & 2);
    const bool shared = codec->share(memory, first.size);
    DMsg answer = first;
    answer.n = !shared;
    if (!sendMessage(s, answer, D_HEAD) || !shared) return;
    for (;;) {
        VMsg m;
        int fd;
        const bool got = receive(s, &m, &fd);
        const bool last = got && m.op == V_CLOSE;
        if (got && !last) codec->handle(m, fd);
        if (fd >= 0) close(fd);
        if (!got) break;
        if (last) m.status = 0;
        if (send(s, &m, sizeof m, MSG_NOSIGNAL) != ssize_t(sizeof m) || last) break;
    }
}

}  // namespace hosnext
