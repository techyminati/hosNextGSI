// The phone's cameras (camera.hpp). There is one stream at a time, as with a camera that one program has opened.
#include "camera.hpp"

#include <fcntl.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <thread>

#include "../../driver/common/camera.hpp"
#include "../deaths.hpp"
#include "../file.hpp"
#include "../fs.hpp"
#include "../log.hpp"
#include "../registry.hpp"
#include "../vm.hpp"
#include "../win32k/session.hpp"
#include "../win32k/window.hpp"
#include "../wow/wow.hpp"
#include "devices.hpp"
#include "identity.hpp"
#include "token.hpp"

namespace pn {
namespace {

using namespace camera;
using win32k::UserGuard;

constexpr u64 kRest = 1500;  // ms without a program that waits for a picture, and the camera is closed
constexpr u64 kCheck = 1000;  // ms until it is looked again whether the user still allows it

struct Cameras {
    win32k::ShmEvent changed;  // for the host's thread
    std::atomic<u32> on_the_drive{0};  // our media source is there; the host itself cannot look
    bool announced = false;
    bool told = false;  // which cameras there are
    Description all[kMostCameras] = {};  // the one on the back, the one at the front; without a size it is not there
    bool allowed = false;         // Q
    u32 asked = 0, answered = 0;  // the questions to the user, by their numbers; one at a time
    u32 position = 0;    // O
    // The stream
    u32 stream = 0, last = 0;
    u64 pid = 0;
    Wish wish = {};
    State state = State::None;
    bool rests = false;  // nobody has asked for a picture for a while
    std::atomic<u64> wanted{0};  // when somebody last did
    u32 given = 0;       // the stream whose memory has been given back
};
Cameras& cameras() { return win32k::shared_state<Cameras>(win32k::SLOT_CAMERA); }

u64 now_ns() {
    timespec t;
    clock_gettime(CLOCK_BOOTTIME, &t);
    return t.tv_sec * 1000000000ull + t.tv_nsec;
}
u64 now() { return now_ns() / 1000000; }

Shared* shared() {
    static Shared* s = [] {
        void* p = mmap(nullptr, kSize, PROT_READ | PROT_WRITE, MAP_SHARED, win32k::kCameraFd, 0);
        return p == MAP_FAILED ? nullptr : static_cast<Shared*>(p);
    }();
    return s;
}
void wake() {
    Shared* s = shared();
    if (!s) return;
    s->turn.fetch_add(1);
    syscall(SYS_futex, reinterpret_cast<u32*>(&s->turn), FUTEX_WAKE, 0x7FFFFFFF, nullptr, nullptr, 0);
}
// Everybody who has to do with it looks again: the app through the composing thread, the host's thread, the program.
void tell_all() {
    cameras().changed.notify_all();
    win32k::display().ev.notify_all();
    wake();
}

// With the lock held.
void end_stream(Cameras& c) {
    PN_INFO("[camera] stream %u has ended", c.stream);
    c.stream = 0, c.pid = 0, c.state = State::None, c.rests = false;
}

// ---- for programs ---------------------------------------------------------------------------

// What a program holds with its handle.
struct Holder {
    std::mutex mu;
    u32 stream = 0, question = 0;
    u64 view = 0;
    std::atomic<u64> checked{0};  // when user_allows() last said yes
    void stop() {
        std::lock_guard lk(mu);
        if (stream) {
            {
                UserGuard g;
                Cameras& c = cameras();
                if (c.stream == stream) end_stream(c);
            }
            stream = 0;
            tell_all();
        }
        if (view) AddressSpace::get().unmap_view(view);
        view = 0;
    }
    ~Holder() { stop(); }
};

constexpr devices::Guid kVideoCamera = devices::guid("e5323777-f976-4f5b-9b55-b94699c46e44");  // KSCATEGORY_VIDEO_CAMERA

// The capability "webcam" of an app's manifest.
bool has_capability(const Identity& who) {
    static const Sid kWebcam(15, {3, 3845273463, 1331427702, 1186551195, 1148109977});
    for (const SidAndAttributes& c : who.capabilities)
        if (c.sid == kWebcam && (c.attributes & kGroupEnabled)) return true;
    PN_REFUSED("[camera] %s does not have the capability webcam", who.package.text().c_str());
    return false;
}
// What the user has said to Windows (Settings > Privacy > Camera, and the question when an app first wants a camera), from
// where Windows keeps it. Our media source asks Windows, too, but it is a part of the app, and an app could do without it.
// Only "Allow" is a yes, for all apps and for this one: what is missing or cannot be read is a no.
bool user_allows(const Identity& who) {
    const std::u16string answers = u"\\REGISTRY\\USER\\" + widen(who.user.text()) + u"\\Software\\Microsoft\\Windows\\CurrentVersion\\DeviceAccess\\";
    RegistryLock lk;
    auto allows = [&](const std::u16string& of) {
        std::shared_ptr<RegNode> n;
        if (!nt_success(reg_open(answers + of + u'\\' + widen(to_text(kVideoCamera)), false, n))) return false;
        const RegValue* v = reg_value(*n, u"Value");
        if (!v || v->type != reg::REG_SZ) return false;
        const std::u16string text(reinterpret_cast<const char16_t*>(v->data.data()), v->data.size() / 2);
        return text.substr(0, text.find(u'\0')) == u"Allow";
    };
    if (allows(u"Global") && allows(widen(who.package.text()))) return true;
    PN_REFUSED("[camera] the user does not allow %s the camera, or was not asked", who.package.text().c_str());
    return false;
}

// The policy Camera/AllowCamera of whoever manages the phone. It means every program; Windows itself asks for it only on the
// way through MediaCapture.
bool policy_allows() {
    RegistryLock lk;
    std::shared_ptr<RegNode> n;
    if (!nt_success(reg_open(u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\Camera", false, n))) return true;
    const RegValue* v = reg_value(*n, u"AllowCamera");
    if (!v) return true;
    u32 allow = 0;
    if (v->type == reg::REG_DWORD && v->data.size() == sizeof allow) std::memcpy(&allow, v->data.data(), sizeof allow);
    if (!allow) PN_REFUSED("[camera] the policy AllowCamera forbids it");
    return allow;
}

}  // namespace

NTSTATUS camera_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    constexpr NTSTATUS kBusy = 0xC0000043, kNoDevice = 0xC000000E, kNoStream = 0xC0000184;  // SHARING_VIOLATION, NO_SUCH_DEVICE, INVALID_DEVICE_STATE
    {
        std::lock_guard lk(f.mu);
        if (!f.state) f.state = std::make_shared<Holder>();
    }
    auto& mine = *static_cast<Holder*>(f.state.get());
    Cameras& c = cameras();
    auto answer = [&](const auto& v) {
        if (out_len < sizeof v) return st::BUFFER_TOO_SMALL;
        std::memcpy(gp<void>(out), &v, sizeof v);
        info = sizeof v;
        return st::SUCCESS;
    };
    const auto apps = apps_asking();  // programs in no app container need nothing, as on a computer
    if (!std::all_of(apps.begin(), apps.end(), [](const auto& who) { return has_capability(*who); })) return st::ACCESS_DENIED;
    auto allowed = [&] { return policy_allows() && std::all_of(apps.begin(), apps.end(), [](const auto& who) { return user_allows(*who); }); };
    if (code == kPosition) return answer(c.position);
    if (code == kStop) return mine.stop(), st::SUCCESS;
    if (code == kWait) {
        if (in_len < 8 || out_len < sizeof(News)) return st::INVALID_PARAMETER;
        const u64 seen = *gp<u64>(in);
        if (!mine.stream) return kNoStream;
        Shared* s = shared();
        // Who has taken it back in Settings means also the app that has the camera now. It loses the memory, too: the next
        // pictures in it are for another program.
        if (now() - mine.checked >= kCheck) {
            if (!allowed()) return mine.stop(), answer(News{seen, State::Denied, 0});
            mine.checked = now();
        }
        c.wanted = now();
        auto look = [&](bool& more) {
            UserGuard g;
            const bool ours = c.stream == mine.stream;
            if (ours && std::exchange(c.rests, false)) more = true;
            return News{s->written, ours ? c.state : State::Lost, 0};
        };
        const u32 turn = s->turn;
        bool again = false;
        News n = look(again);
        if (again) {
            PN_INFO("[camera] pictures are wanted again");
            win32k::display().ev.notify_all();
            c.changed.notify_all();
        }
        if (n.written <= seen && (n.state == State::Asked || n.state == State::Runs)) {
            const timespec most = {0, 100'000'000};
            syscall(SYS_futex, reinterpret_cast<u32*>(&s->turn), FUTEX_WAIT, turn, &most, nullptr, 0);
            n = look(again);
        }
        return answer(n);
    }
    if (in_len < 4) return st::INVALID_PARAMETER;
    const u32 which = *gp<u32>(in);
    if (which >= kMostCameras || !c.all[which].count) return kNoDevice;
    if (code == kDescribe) return answer(c.all[which]);
    if (code == kOpen) {
        // A refusal is the answer to those who have asked; who comes later asks anew, and Android decides whether the user
        // sees that.
        if (!allowed()) return st::ACCESS_DENIED;  // and Android is not asked
        if (!shared()) return st::NO_MEMORY;
        const u32 turn = shared()->turn;
        auto look = [&]() -> u32 {
            UserGuard g;
            if (c.allowed) return mine.question = 0, 1;
            if (!mine.question) mine.question = c.asked == c.answered ? ++c.asked : c.asked;
            return c.answered >= mine.question ? mine.question = 0, 2 : 0;
        };
        u32 may = look();
        if (!may) {
            win32k::display().ev.notify_all();
            c.changed.notify_all();
            const timespec most = {0, 100'000'000};
            syscall(SYS_futex, reinterpret_cast<u32*>(&shared()->turn), FUTEX_WAIT, turn, &most, nullptr, 0);
            may = look();
        }
        return may == 2 ? st::ACCESS_DENIED : answer(may);
    }
    if (code == kStart) {
        if (in_len < sizeof(Wish) || out_len < sizeof(Stream)) return st::INVALID_PARAMETER;
        const Wish w = *gp<Wish>(in);
        const Description& d = c.all[which];
        const bool has = std::any_of(d.sizes, d.sizes + d.count, [&](Size s) { return s.width == w.width && s.height == w.height; });
        if (!has || !w.rate || w.rate > 60) return st::INVALID_PARAMETER;
        mine.stop();
        if (!allowed()) return st::ACCESS_DENIED;
        if (!shared()) return st::NO_MEMORY;
        mine.checked = now();
        std::lock_guard lk(mine.mu);
        {
            UserGuard g;
            if (!c.allowed) return st::ACCESS_DENIED;
            if (c.stream) {
                PN_INFO("[camera] process %llu has the camera", (unsigned long long)c.pid);
                return kBusy;
            }
            c.stream = mine.stream = ++c.last;
            c.pid = process().pid, c.wish = w, c.state = State::Asked, c.rests = false;
            c.wanted = now();
        }
        PN_INFO("[camera] stream %u: camera %u, %ux%u, %u a second", mine.stream, w.camera, w.width, w.height, w.rate);
        u64 base = 0;
        const NTSTATUS s = AddressSpace::get().map_view(base, kSize, MEM_MAPPED, PAGE_READONLY, win32k::kCameraFd, 0, true, nullptr, wow::zero_bits());
        if (!nt_success(s)) {
            {
                UserGuard g;
                if (c.stream == mine.stream) end_stream(c);
            }
            mine.stream = 0;
            return s;
        }
        mine.view = base;
        tell_all();
        return answer(Stream{base, mine.stream, 0});
    }
    PN_REFUSED("[camera] request 0x%x not supported", code);
    return st::INVALID_DEVICE_REQUEST;
}

// ---- the devices ----------------------------------------------------------------------------

namespace {

using namespace devices;

constexpr const char16_t* kNames[kMostCameras] = {u"Back camera", u"Front camera"};
constexpr char16_t kClasses[] = u"SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\";

std::u16string instance(u32 n) { return u"ROOT\\PNTCAMERA\\000" + std::u16string(1, char16_t(u'0' + n)); }
constexpr char16_t kReference[] = u"GLOBAL";
std::u16string interface_of(u32 n) {
    std::u16string id = instance(n);
    std::replace(id.begin(), id.end(), u'\\', u'#');
    return u"\\\\?\\" + id + u'#' + widen(to_text(kVideoCamera)) + u'\\' + kReference;
}
Property text_property(const Key& k, const std::u16string& s) {
    Property p{k, kTypeString, std::vector<u8>(s.size() * 2 + 2)};
    std::memcpy(p.data.data(), s.data(), s.size() * 2);
    return p;
}

// Where it is in the phone, as the firmware of a computer says it (ACPI's _PLD). Windows takes the side and the angle from
// it. The angle is that between the long side of the picture and the long side of the phone: for the usual camera of a
// phone, whose picture has to be turned by 90 degrees, it is 0. That of the front camera counts as seen in a mirror.
Property place_property(const Description& d) {
    constexpr Key kPlace = {guid("540b947e-8b40-45bc-a8a2-6a0b894cbda2"), 9};
    constexpr u32 kTypeBinary = 0x1003, kFront = 4, kBack = 5;
    const u32 angle = (d.front ? 270 + 360 - d.turn : d.turn + 270) % 360;
    u32 pld[5] = {2 | 1 << 7, 0, 1 | (d.front ? kFront : kBack) << 3, angle / 45 << 19, 0xFFFFFFFF};
    Property p{kPlace, kTypeBinary, std::vector<u8>(sizeof pld)};
    std::memcpy(p.data.data(), pld, sizeof pld);
    return p;
}

// In the host, when the app has said which cameras there are. They stay until the session ends.
void announce(const Cameras& c) {
    constexpr Guid kNamesOfDevices = guid("a45c254e-df1c-4efd-8020-67d146a850e0");
    constexpr Key kDescription = {kNamesOfDevices, 2}, kClassOfDevice = {kNamesOfDevices, 9}, kFriendlyName = {kNamesOfDevices, 14};
    constexpr Key kInterfaceName = {guid("026e516e-b814-414b-83cd-856d6fef4822"), 2};
    for (u32 n = 0; n < kMostCameras; ++n) {
        if (!c.all[n].count) continue;
        const std::u16string name = kNames[n];
        const Property place = place_property(c.all[n]);
        devices::announce(instance(n), {text_property(kDescription, name), text_property(kFriendlyName, name), text_property(kClassOfDevice, u"Camera"), place},
                          kVideoCamera, kReference, {text_property(kInterfaceName, name), place});
        PN_INFO("[camera] %s: %s, turned by %u, up to %ux%u", narrow(interface_of(n)).c_str(), narrow(name).c_str(), c.all[n].turn, c.all[n].sizes[0].width, c.all[n].sizes[0].height);
    }
}

}  // namespace

std::u16string interface_key(const std::u16string& path) {
    // \\?\ROOT#PNTCAMERA#0000#{class}\reference -> {class}\##?#ROOT#PNTCAMERA#0000#{class}\#reference
    const size_t brace = path.rfind(u'{');
    if (!path.starts_with(u"\\\\?\\") || brace == path.npos || path.size() < brace + 38) return {};
    const std::u16string cls = path.substr(brace, 38), reference = path.size() > brace + 39 ? path.substr(brace + 39) : u"";
    return u"\\REGISTRY\\MACHINE\\" + std::u16string(kClasses) + cls + u"\\##?#" + path.substr(4, brace + 34) + u"\\#" + reference + u"\\Device Parameters";
}

void camera_registry() {
    if (access(path_on_c(u"\\Windows\\System32\\" + std::u16string(camera_source::kFile)).c_str(), F_OK) != 0) return;
    if (!cameras().on_the_drive.exchange(1)) cameras().changed.notify_all();
    auto key = [](const std::u16string& path) {  // with those above it
        std::shared_ptr<RegNode> n;
        bool made;
        for (size_t end = path.find(u'\\', std::size(u"\\REGISTRY\\MACHINE\\") - 1);; end = path.find(u'\\', end + 1)) {
            if (!nt_success(reg_create(path.substr(0, end), 0, u"", n, made))) return std::shared_ptr<RegNode>();
            if (end == path.npos) return n;
        }
    };
    auto set = [](const std::shared_ptr<RegNode>& n, const std::u16string& name, const std::u16string& s, u32 type = reg::REG_SZ) {
        if (n) reg_set_value(*n, name, type, reinterpret_cast<const u8*>(s.c_str()), s.size() * 2 + 2);
    };
    // 32-bit programs, Windows' own Camera among them, look for classes and settings in a part of the registry of their own.
    // The path is the same there: wow64.dll makes SysArm32 of System32.
    const bool arm32 = access(path_on_c(u"\\Windows\\SysArm32\\" + std::u16string(camera_source::kFile)).c_str(), F_OK) == 0;
    const std::u16string software = u"\\REGISTRY\\MACHINE\\SOFTWARE\\", node = u"WowAA32Node\\";
    for (const std::u16string& part : {std::u16string(), node}) {
        if (!part.empty() && !arm32) break;
        const auto cls = key(software + u"Classes\\" + part + u"CLSID\\" + camera_source::kClass + u"\\InprocServer32");
        set(cls, u"", u"%SystemRoot%\\System32\\" + std::u16string(camera_source::kFile), reg::REG_EXPAND_SZ);
        set(cls, u"ThreadingModel", u"Both");
    }
    // Media Foundation takes our source in the program itself and not through the service FrameServer, which would be one
    // more process and one more copy of each picture, and in which our source does not work. The phone's
    // LegacyCameraSecurity.exe chooses the service if nobody has said which, also when there is no camera: every drive that
    // was started before there was one has a 1 in its journal.
    const u32 no = 0;
    for (const std::u16string& part : {std::u16string(), node}) {
        if (!part.empty() && !arm32) break;
        const auto mf = key(software + part + u"Microsoft\\Windows Media Foundation\\Platform");
        if (mf) reg_set_value(*mf, u"EnableFrameServerMode", reg::REG_DWORD, reinterpret_cast<const u8*>(&no), sizeof no);
    }
    for (u32 n = 0; n < kMostCameras; ++n) {
        const auto k = key(interface_key(interface_of(n)));
        set(k, u"CustomCaptureSourceClsid", camera_source::kClass);
        set(k, u"FriendlyName", kNames[n]);
    }
}

// ---- in the host ----------------------------------------------------------------------------

namespace {

// Pictures that no camera has taken, for tests: four colours, as seen on the upright phone red and green above blue and
// white, and a black bar that goes down. One step of it is a picture.
struct Pattern {
    std::vector<u8> back;
    u32 width = 0, height = 0, turn = 0;

    void begin(const Wish& w, const Description& d) {
        width = w.width, height = w.height, turn = d.turn;
        back.resize(width * height * 3 / 2);
        for (u32 y = 0; y < height; ++y)
            for (u32 x = 0; x < width; ++x) {
                static constexpr u8 kColours[4][3] = {{81, 90, 240}, {145, 54, 34}, {41, 240, 110}, {235, 128, 128}};  // Y, U, V
                const auto [right, down] = upright(x, y);
                const u8* colour = kColours[(right >= 500) + 2 * (down >= 500)];
                back[y * width + x] = colour[0];
                if (!(y & 1)) back[width * height + y / 2 * width + x] = colour[1 + (x & 1)];
            }
    }
    // In thousandths of the upright picture, from its left and from above.
    std::pair<u32, u32> upright(u32 x, u32 y) const {
        const u32 h = x * 1000 / width, v = y * 1000 / height;
        switch (turn) {
            case 90: return {999 - v, h};
            case 180: return {999 - h, 999 - v};
            case 270: return {v, 999 - h};
        }
        return {h, v};
    }
    void draw(u8* to, u64 number) const {
        std::memcpy(to, back.data(), back.size());
        const u32 at = static_cast<u32>(number * 10 % 1000);
        if (turn == 90 || turn == 270) {
            const u32 x = (turn == 90 ? at : 999 - at) * width / 1000;
            for (u32 y = 0; y < height; ++y) std::memset(to + y * width + std::min(x, width - 8), 16, 8);
        } else {
            const u32 y = std::min((turn ? 999 - at : at) * height / 1000, height - 8);
            std::memset(to + y * width, 16, 8 * width);
        }
    }
};

// Puts a picture into its place, as crates/w10m-camera does.
template <typename Draw>
void put_picture(u32 stream, u32 width, u32 height, Draw&& draw) {
    Shared* s = shared();
    const u64 n = s->written + 1;
    Picture& p = s->pictures[n % kPlaces];
    p.number.store(0);
    std::atomic_thread_fence(std::memory_order_release);
    p.taken = now_ns() / 100, p.stream = stream, p.width = width, p.height = height, p.bytes = width * height * 3 / 2;
    draw(reinterpret_cast<u8*>(s) + place_of(n), n);
    p.number.store(n, std::memory_order_release);
    s->written.store(n, std::memory_order_release);
    wake();
}

bool g_pattern = false, g_refuse = false;

void pattern_thread() {
    Cameras& c = cameras();
    Pattern p;
    for (u32 drawn = 0;;) {
        const u32 seen = c.changed.seq;
        u32 stream;
        Wish w;
        bool asked;
        {
            UserGuard g;
            asked = c.asked != c.answered;
            stream = c.rests ? 0 : c.stream, w = c.wish;
            if (stream && c.state == State::Asked) c.state = State::Runs;
        }
        if (asked && g_refuse) camera_line("Q 2");
        if (!stream) {
            c.changed.wait(seen, 3'600'000);
            continue;
        }
        if (stream != std::exchange(drawn, stream)) p.begin(w, c.all[w.camera]);
        put_picture(stream, w.width, w.height, [&](u8* to, u64 n) { p.draw(to, n); });
        usleep(1'000'000 / w.rate);
    }
}

// Closes the camera while no program takes pictures, though it has a stream: one that is suspended, or has stopped to
// answer. And gives the memory back when a stream is over; whoever fills it does the same after its last picture.
// Before that it makes the devices.
void watch() {
    Cameras& c = cameras();
    for (;;) {
        const u32 seen = c.changed.seq;
        bool rest = false, over = false, runs = false, arrive = false;
        {
            UserGuard g;
            runs = c.stream && !c.rests;
            if (runs && now() - c.wanted > kRest) rest = c.rests = true, runs = false, c.state = c.state == State::Runs ? State::Asked : c.state;
            over = !c.stream && c.given != c.last;
            arrive = c.told && c.on_the_drive && !c.announced;
            c.announced |= arrive;
        }
        if (arrive) announce(c);
        if (rest) {
            PN_INFO("[camera] nobody takes the pictures: the camera rests");
            win32k::display().ev.notify_all();
        }
        if (over) {
            usleep(1'000'000);
            UserGuard g;
            if (!c.stream && shared()) madvise(reinterpret_cast<u8*>(shared()) + kPicturesAt, kSize - kPicturesAt, MADV_REMOVE), c.given = c.last;
            continue;
        }
        c.changed.wait(seen, runs ? 500 : 3'600'000);
    }
}

void program_ended(const Death& d) {
    if (!win32k::session_has(win32k::SLOT_CAMERA)) return;
    {
        UserGuard g;
        Cameras& c = cameras();
        if (!c.stream || c.pid != d.pid) return;
        end_stream(c);
    }
    tell_all();
}

}  // namespace

bool camera_line(const std::string& line) {
    if (line.size() < 2 || line[1] != ' ' || !std::strchr("CQOS", line[0])) return false;
    const char* at = line.c_str() + 2;
    Cameras& c = cameras();
    switch (line[0]) {
        case 'C': {
            // The devices are made once: another list of a later start of the app is the same phone's.
            Description all[kMostCameras] = {};
            bool some = false;
            while ((at = std::strchr(at, ';'))) {
                u32 front, turn, w, h;
                int used = 0;
                if (std::sscanf(++at, "%u %u%n", &front, &turn, &used) != 2 || front > 1 || turn % 90 || turn >= 360) return true;
                Description& d = all[front] = {front, turn, 0, {}};
                for (at += used; d.count < kMostSizes && std::sscanf(at, " %ux%u%n", &w, &h, &used) == 2; at += used)
                    if (w && h && !(w & 1) && !(h & 1) && u64{w} * h * 3 / 2 <= kPlace) d.sizes[d.count++] = {static_cast<u16>(w), static_cast<u16>(h)};
                some |= d.count != 0;
            }
            {
                UserGuard g;
                if (c.told || !some) return true;
                std::copy(std::begin(all), std::end(all), c.all);
                c.told = true;
            }
            c.changed.notify_all();
            return true;
        }
        case 'Q': {
            UserGuard g;
            c.allowed = *at == '1';
            if (*at != '0') c.answered = c.asked;
            break;
        }
        case 'O': {
            UserGuard g;
            c.position = static_cast<u32>(std::strtoul(at, nullptr, 10)) % 360 / 90 * 90;
            return true;
        }
        case 'S': {
            u32 stream, state;
            if (std::sscanf(at, "%u %u", &stream, &state) != 2 || !state || state > static_cast<u32>(State::Lost)) return true;
            UserGuard g;
            if (!c.stream || stream != c.stream) return true;
            c.state = static_cast<State>(state);
            break;
        }
    }
    PN_INFO("[camera] %s", line.c_str());
    tell_all();
    return true;
}

bool camera_news(CameraTold& told, std::string& line) {
    if (!win32k::session_has(win32k::SLOT_CAMERA) || g_pattern) return false;
    Cameras& c = cameras();
    const u32 stream = c.rests ? 0 : c.stream;
    if (told.stream != stream) {
        told.stream = stream;
        const Wish& w = c.wish;
        line = stream ? "c " + std::to_string(stream) + " " + std::to_string(w.camera) + " " + std::to_string(w.width) + " " + std::to_string(w.height) + " " + std::to_string(w.rate) : "c 0";
        return true;
    }
    if (c.asked != c.answered && told.asked != c.asked) {
        told.asked = c.asked;
        line = "c ask";
        return true;
    }
    return false;
}

void camera_host_init() {
    on_death(program_ended);
    Cameras& c = cameras();
    c.last = static_cast<u32>(now() & 0x3FFFFFFF);  // what the app says of a stream of an earlier session fits none of this one
    c.given = c.last;
    std::thread(watch).detach();
    // POCKETNT_CAMERA, for tests: "pattern" has two cameras with pictures of our own, "refused" too, but the user does not
    // allow them, and with "ask" nobody answers (a line "Q 1" or "Q 2" in POCKETNT_INPUT does).
    const char* test = std::getenv("POCKETNT_CAMERA");
    if (!test || !*test) return;
    g_pattern = true, g_refuse = !std::strcmp(test, "refused");
    std::thread(pattern_thread).detach();
    camera_line("C 2; 0 90 1920x1080 1280x960 1280x720 640x480; 1 270 1280x720 640x480");
    camera_line(std::strcmp(test, "pattern") ? "Q 0" : "Q 1");
}

}  // namespace pn
