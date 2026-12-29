// The session's sound: a device that Windows' audio service finds, and behind it the memory in which our endpoint plugin
// (driver/speaker, in audiodg.exe) and the one who plays its frames meet (driver/common/sound.hpp).
#include "sound.hpp"

#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <thread>

#include "../../driver/common/sound.hpp"
#include "../deaths.hpp"
#include "../fs.hpp"
#include "../log.hpp"
#include "../registry.hpp"
#include "../vm.hpp"
#include "../win32k/session.hpp"
#include "../win32k/window.hpp"
#include "devices.hpp"

namespace pn {
namespace {

using sound::Frame, sound::Shared;

Shared* shared() {
    static Shared* s = [] {
        void* p = mmap(nullptr, sound::kSize, PROT_READ | PROT_WRITE, MAP_SHARED, win32k::kSoundFd, 0);
        return p == MAP_FAILED ? nullptr : static_cast<Shared*>(p);
    }();
    return s;
}

void wake(Shared* s) { syscall(SYS_futex, reinterpret_cast<u32*>(&s->turn), FUTEX_WAKE, 0x7FFFFFFF, nullptr, nullptr, 0); }

// Who played has ended without a word: the reader is not to wait for more.
void silence(const Death& d) {
    Shared* s = shared();
    u32 pid = d.pid;
    if (!s || !pid || !s->running.compare_exchange_strong(pid, 0)) return;
    s->turn.fetch_add(1);
    wake(s);
    win32k::display().ev.notify_all();
    PN_INFO("[sound] process %u played, and has ended", d.pid);
}

// POCKETNT_SOUND=FILE, for tests: what is played goes into that file, 16 bits, stereo, 48000 Hz, and without a head, at
// the pace of a loudspeaker. Here is the reader of the memory that the app is otherwise.
void write_down(const char* path) {
    Shared* s = shared();
    FILE* f = std::fopen(path, "wb");
    if (!s || !f) {
        PN_REFUSED("[sound] nothing can be written to %s", path);
        return;
    }
    auto now = [] {
        timespec t;
        clock_gettime(CLOCK_BOOTTIME, &t);
        return t.tv_sec * 1000000000ull + t.tv_nsec;
    };
    timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    u64 frames = 0, quiet = sound::kRate;  // in the file; without a sound at its end
    for (bool reads = false;;) {
        const u32 turn = s->turn;
        if (!s->running) {
            if (reads) s->reader = 0, reads = false, std::fflush(f);
            syscall(SYS_futex, reinterpret_cast<u32*>(&s->turn), FUTEX_WAIT, turn, nullptr, nullptr, 0);
            clock_gettime(CLOCK_MONOTONIC, &next);
            continue;
        }
        if (!reads || !s->reader) s->read_at = now(), s->reader = 1, reads = true;
        next.tv_nsec += 10'000'000;
        if (next.tv_nsec >= 1'000'000'000) next.tv_nsec -= 1'000'000'000, ++next.tv_sec;
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, nullptr);
        const sound::Piece p = sound::piece(s, sound::kRate / 100);
        for (u32 i = 0; i < p.frames;) {
            const u32 at = (p.at + i) % sound::kFrames, n = std::min(p.frames - i, sound::kFrames - at);
            const Frame* from = sound::ring(s) + at;
            std::fwrite(from, sizeof(Frame), n, f);
            for (u32 j = 0; j < n; ++j, ++frames) {
                if (!from[j].left && !from[j].right) {
                    ++quiet;
                    continue;
                }
                // Tests take the way through Windows from this: when the sound reaches the loudspeaker.
                if (std::exchange(quiet, 0) >= sound::kRate / 10) {
                    const u64 t = now() / 1000;
                    PN_INFO("[sound] frame %llu of the file is one with sound, taken out at %llu.%06llu s", (unsigned long long)frames,
                            (unsigned long long)(t / 1000000), (unsigned long long)(t % 1000000));
                }
            }
            i += n;
        }
        if (p.frames < sound::kRate / 100) s->missing.fetch_add(sound::kRate / 100 - p.frames);
        s->read = p.at + p.frames;
        s->read_at = now();
    }
}

// Where Audiosrv keeps the volume of what programs play, as a part of the full amplitude in 32 bits, and writes it with
// each step of a volume key. Ringing and notifications have a value of their own (SystemVolume).
constexpr char16_t kVolumes[] = u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Audio\\VolumeSettings\\Speaker";
constexpr char16_t kVolume[] = u"MediaPlusVolume";

}  // namespace

void value_was_set(const RegNode& key, const std::u16string& name, u32 type, const void* data, size_t size) {
    if (name.size() != std::size(kVolume) - 1 || upcase(name) != upcase(kVolume) || type != reg::REG_DWORD || size != 4 || !shared()) return;
    if (upcase(reg_path(key)) != upcase(kVolumes)) return;
    u32 v;
    std::memcpy(&v, data, 4);
    shared()->full = v == 0xFFFFFFFF;
}

bool volume_is_full() { return shared() && shared()->full; }

void sound_host_init() {
    on_death(silence);
    if (const char* path = std::getenv("POCKETNT_SOUND")) std::thread(write_down, path).detach();
}

bool sound_plays() { return shared() && shared()->running; }

NTSTATUS sound_ioctl(u32 code, u64 out, u32 out_len, u64& info) {
    if (!shared()) return st::NO_MEMORY;
    if (!devices::may_change_devices("the memory for sound")) return st::ACCESS_DENIED;
    if (code == sound::kTurn) {
        wake(shared());
        win32k::display().ev.notify_all();  // the host tells the app
        return st::SUCCESS;
    }
    if (code != sound::kMap) return st::INVALID_DEVICE_REQUEST;
    if (out_len < 8) return st::BUFFER_TOO_SMALL;
    u64 base = 0;
    const NTSTATUS s = AddressSpace::get().map_view(base, sound::kSize, MEM_MAPPED, PAGE_READWRITE, win32k::kSoundFd, 0, true, nullptr);
    if (!nt_success(s)) return s;
    *gp<u64>(out) = base;
    info = 8;
    return st::SUCCESS;
}

bool speaker_is_on_the_drive() { return access(path_on_c(u"\\Windows\\System32\\" + std::u16string(speaker::kFile)).c_str(), F_OK) == 0; }

// What a computer has that brings its own endpoint: a device with an interface of the class
// DEVINTERFACE_AUDIOENDPOINTPLUGIN, and in its properties the class of the plugin, the direction, and the format it
// starts with. Windows makes the endpoint "Speakers" from that. There is no such device for recording.
//
// Not before the image's apps are installed: the audio service and its processes come only when there is a device, and
// the first start has the most processes as it is.
void sound_init() {
    using namespace devices;
    if (!speaker_is_on_the_drive()) return;
    if (!apps_are_installed()) {
        PN_INFO("[sound] no sound in this start: the image's apps are still to be installed");
        return;
    }
    constexpr Guid kPluginInterface = guid("9f2f7b66-65ac-4fa6-8ae4-123c78b89313");
    constexpr Guid kPluginSet = guid("12d83bd7-cf12-46be-8540-812710d3021c");
    constexpr Key kFactory = {kPluginSet, 1}, kDirection = {kPluginSet, 2};
    constexpr Key kFormat = {guid("f19f064d-082c-4e27-bc73-6882a1bb8e4c"), 0};
    constexpr Key kFriendlyName = {guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 14};
    constexpr u32 kTypeBinary = 0x1003;
    constexpr Guid kPlugin = guid("5b6c2f5e-2c1b-4e0b-9c5a-7b1d9e1f4a10");
    struct [[gnu::packed]] {  // WAVEFORMATEXTENSIBLE
        u16 tag = 0xFFFE, channels = 2;
        u32 rate = sound::kRate, bytes_per_second = sound::kRate * 4;
        u16 block = 4, bits = 16, more = 22, valid_bits = 16;
        u32 speakers = 3;
        u8 kind[16] = {1, 0, 0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71};  // PCM
    } format;
    static_assert(sizeof format == 40);
    const u8* bytes = reinterpret_cast<const u8*>(&format);
    const std::u16string name = u"Phone";
    std::vector<u8> chars(name.size() * 2 + 2);
    std::memcpy(chars.data(), name.data(), name.size() * 2);
    announce(u"ROOT\\PNTSPEAKER\\0000", {}, kPluginInterface, u"",
                   {{kFriendlyName, kTypeString, chars}, {kFactory, kTypeGuid, {kPlugin.b, kPlugin.b + 16}}, {kDirection, kTypeUint32, {0, 0, 0, 0}},
                    {kFormat, kTypeBinary, {bytes, bytes + sizeof format}}}, true);
    {
        RegistryLock lk;
        std::shared_ptr<RegNode> key;  // not there before the volume was changed for the first time
        if (nt_success(reg_open(kVolumes, false, key))) {
            reg_load(*key);
            for (const RegValue& v : key->values) value_was_set(*key, v.name, v.type, v.data.data(), v.data.size());
        }
    }
    PN_INFO("[sound] there is a sound device");
}

}  // namespace pn
