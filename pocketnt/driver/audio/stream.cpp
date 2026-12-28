#include "stream.hpp"

#include <initguid.h>

#include <ks.h>
#include <ksmedia.h>
#include <math.h>
#include <string.h>

#include <algorithm>

using sound::Frame;

bool Format::parse(const WAVEFORMATEX* f) {
    if (!f) return false;
    WORD tag = f->wFormatTag;
    if (tag == WAVE_FORMAT_EXTENSIBLE) {
        if (f->cbSize < sizeof(WAVEFORMATEXTENSIBLE) - sizeof(WAVEFORMATEX)) return false;
        const GUID& sub = reinterpret_cast<const WAVEFORMATEXTENSIBLE*>(f)->SubFormat;
        if (IsEqualGUID(sub, KSDATAFORMAT_SUBTYPE_PCM)) tag = WAVE_FORMAT_PCM;
        else if (IsEqualGUID(sub, KSDATAFORMAT_SUBTYPE_IEEE_FLOAT)) tag = WAVE_FORMAT_IEEE_FLOAT;
    }
    real = tag == WAVE_FORMAT_IEEE_FLOAT;
    if (!real && tag != WAVE_FORMAT_PCM) return false;
    channels = f->nChannels, bits = f->wBitsPerSample, rate = f->nSamplesPerSec;
    align = static_cast<WORD>(channels * bits / 8);
    if (real ? bits != 32 && bits != 64 : bits != 8 && bits != 16 && bits != 24 && bits != 32) return false;
    return channels >= 1 && channels <= 16 && f->nBlockAlign == align && rate >= 1000 && rate <= 768000;
}

static float sample(const BYTE* p, WORD bits, bool real) {
    switch (bits) {
        case 8: return (p[0] - 128) / 128.0f;
        case 16: {
            INT16 v;
            memcpy(&v, p, 2);
            return v / 32768.0f;
        }
        case 24: return static_cast<INT32>(static_cast<UINT32>(p[0]) << 8 | static_cast<UINT32>(p[1]) << 16 | static_cast<UINT32>(p[2]) << 24) / 2147483648.0f;
        case 32: {
            if (real) {
                float v;
                memcpy(&v, p, 4);
                return v;
            }
            INT32 v;
            memcpy(&v, p, 4);
            return v / 2147483648.0f;
        }
        default: {
            double v;
            memcpy(&v, p, 8);
            return static_cast<float>(v);
        }
    }
}

void Format::decode(const BYTE* p, UINT32 frames, Frame* to) const {
    const WORD size = bits / 8;
    for (UINT32 i = 0; i < frames; ++i, p += align) {
        if (channels == 1) {
            to[i].left = to[i].right = sample(p, bits, real);
            continue;
        }
        float left = sample(p, bits, real), right = sample(p + size, bits, real);
        // Front left, front right, centre, bass, then pairs.
        for (WORD c = 2; c < channels; ++c) {
            float v = sample(p + c * size, bits, real) * 0.7071f;
            if (channels == 4 || c >= 4) (c & 1 ? right : left) += v;
            else if (c == 2) left += v, right += v;
        }
        to[i] = {left, right};
    }
}

static void put(BYTE* p, float v, WORD bits, bool real) {
    if (real) {
        double d = v;
        bits == 32 ? memcpy(p, &v, 4) : memcpy(p, &d, 8);
        return;
    }
    v = std::clamp(v, -1.0f, 1.0f);
    INT32 k = static_cast<INT32>(std::clamp(v * 2147483648.0, -2147483648.0, 2147483647.0));
    if (bits == 8) p[0] = static_cast<BYTE>((k >> 24) + 128);
    else memcpy(p, reinterpret_cast<BYTE*>(&k) + 4 - bits / 8, bits / 8);
}

void Format::encode(const Frame* from, UINT32 frames, BYTE* p) const {
    const WORD size = bits / 8;
    for (UINT32 i = 0; i < frames; ++i, p += align) {
        if (channels == 1) {
            put(p, (from[i].left + from[i].right) / 2, bits, real);
            continue;
        }
        put(p, from[i].left, bits, real);
        put(p + size, from[i].right, bits, real);
        for (WORD c = 2; c < channels; ++c) put(p + c * size, 0, bits, real);
    }
}

void Resampler::run(const Frame* in, size_t n, std::vector<Frame>& out) {
    if (same_) {
        out.insert(out.end(), in, in + n);
        return;
    }
    // The frames are those left over, then `in`; at_ counts from the first of them.
    const size_t before = last_.size();
    auto get = [&](size_t i) -> const Frame& { return i < before ? last_[i] : in[i - before]; };
    auto cubic = [](float a, float b, float c, float d, float t) {
        return b + 0.5f * t * (c - a + t * (2 * a - 5 * b + 4 * c - d + t * (3 * (b - c) + d - a)));
    };
    while (at_ + 2 < double(before + n)) {
        size_t i = static_cast<size_t>(at_);
        float t = static_cast<float>(at_ - double(i));
        const Frame &a = get(i - 1), &b = get(i), &c = get(i + 1), &d = get(i + 2);
        out.push_back({cubic(a.left, b.left, c.left, d.left, t), cubic(a.right, b.right, c.right, d.right, t)});
        at_ += step_;
    }
    size_t keep = std::min(before + n, static_cast<size_t>(at_) - 1);
    std::vector<Frame> rest;
    for (size_t i = keep; i < before + n; ++i) rest.push_back(get(i));
    last_.swap(rest);
    at_ -= double(keep);
}

bool Stream::control(uint32_t code, const sound::Request* r, void* out, DWORD out_len, DWORD* done) {
    static const sound::Request none{};
    DWORD n = 0;
    BOOL ok = DeviceIoControl(device_, code, const_cast<sound::Request*>(r ? r : &none), sizeof none, out, out_len, &n, nullptr);
    if (done) *done = n;
    return ok;
}

static HANDLE open_device() {
    return CreateFileW(L"\\\\.\\PntSound", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
}

bool Stream::open(bool recording, const Format& format) {
    close();
    device_ = open_device();
    if (device_ == INVALID_HANDLE_VALUE) return false;
    sound::Request r{recording ? 1ull : 0ull, 0, {}};
    if (!control(sound::kOpen, &r)) {
        close();
        return false;
    }
    recording_ = recording;
    format_ = format;
    if (recording) resampler_.set(sound::kRate, format.rate);
    else resampler_.set(format.rate, sound::kRate);
    written_ = taken_ = rate_written_ = rate_device_ = 0;
    rate_ = format.rate;
    ready_.clear();
    return true;
}

void Stream::close() {
    if (device_ != INVALID_HANDLE_VALUE) CloseHandle(device_);
    device_ = INVALID_HANDLE_VALUE;
}

void Stream::reset() {
    AcquireSRWLockExclusive(&lock_);
    control(sound::kReset);
    resampler_.reset();
    ready_.clear();
    written_ = taken_ = rate_written_ = rate_device_ = 0;
    ReleaseSRWLockExclusive(&lock_);
}

void Stream::rate(float hz) {
    AcquireSRWLockExclusive(&lock_);
    rate_written_ = written_;
    rate_device_ = status().written;
    rate_ = hz;
    resampler_.change(hz, sound::kRate);
    ReleaseSRWLockExclusive(&lock_);
}

void Stream::gain(float left, float right) {
    sound::Request r{0, 0, {left, right}};
    control(sound::kGain, &r);
}

sound::Status Stream::status() {
    sound::Status s{};
    control(sound::kStatus, nullptr, &s, sizeof s);
    return s;
}

float Stream::peak(int channel) { return status().peak[channel & 1]; }

void Stream::write(const BYTE* data, UINT32 frames) {
    AcquireSRWLockExclusive(&lock_);
    decoded_.assign(frames, Frame{});
    if (data) format_.decode(data, frames, decoded_.data());
    ready_.clear();
    resampler_.run(decoded_.data(), frames, ready_);
    DWORD n;
    DeviceIoControl(device_, sound::kWrite, ready_.data(), static_cast<DWORD>(ready_.size() * sizeof(Frame)), nullptr, 0, &n, nullptr);
    ready_.clear();
    written_ += frames;
    ReleaseSRWLockExclusive(&lock_);
}

UINT64 Stream::played() {
    AcquireSRWLockShared(&lock_);
    sound::Status s = status();
    // What the resampler holds back counts as played with the rest.
    double at = double(rate_written_) + (double(s.read) - double(rate_device_)) * rate_ / sound::kRate;
    UINT64 n = s.read >= s.written ? written_ : std::min<UINT64>(written_, static_cast<UINT64>(std::max(at, 0.0)));
    ReleaseSRWLockShared(&lock_);
    return n;
}

UINT32 Stream::latency() { return static_cast<UINT32>(UINT64(status().latency) * format_.rate / sound::kRate); }

UINT32 Stream::recorded() {
    AcquireSRWLockExclusive(&lock_);
    Frame piece[1024];
    DWORD n;
    while (DeviceIoControl(device_, sound::kRead, nullptr, 0, piece, sizeof piece, &n, nullptr) && n)
        resampler_.run(piece, n / sizeof(Frame), ready_);
    UINT32 there = static_cast<UINT32>(ready_.size());
    ReleaseSRWLockExclusive(&lock_);
    return there;
}

UINT32 Stream::read(BYTE* data, UINT32 frames) {
    AcquireSRWLockExclusive(&lock_);
    frames = std::min<UINT32>(frames, static_cast<UINT32>(ready_.size()));
    if (data) format_.encode(ready_.data(), frames, data);
    ready_.erase(ready_.begin(), ready_.begin() + frames);
    taken_ += frames;
    ReleaseSRWLockExclusive(&lock_);
    return frames;
}

void Stream::wait() {
    sound::Request r{~0ull, 0, {}};
    sound::Status s;
    if (!control(sound::kWait, &r, &s, sizeof s)) Sleep(10);
}

sound::Master master(const sound::Request* change) {
    static HANDLE device = open_device();
    static const sound::Request none{};
    sound::Master m{1, 0, {}};
    DWORD n;
    DeviceIoControl(device, sound::kMaster, const_cast<sound::Request*>(change ? change : &none), sizeof none, &m, sizeof m, &n, nullptr);
    return m;
}
