// The raw input manager ("RIM") of Windows 10: how a program that is allowed to reads input devices itself.
//
// On the phone that is ISM.dll in dwm.exe. It registers for a type of device, is called back for each one that is there,
// asks for its properties and its HID description, and always has one read waiting. A touch screen's reads do not end with
// HID reports but with frames, which win32kbase has made of them: all fingers of a moment, with their numbers, flags and
// places on the screen. Which window a finger touches ISM finds out.
//
// Here there are three devices. One is a touch screen for ten fingers. Its frames come from the display (host.cpp) and wait
// in the session's memory; each manager reads them at its own pace. What is kept there is which fingers touch, not what
// changed: a reader that fell behind by more than the ring holds finds out by comparing, and no finger stays down for ever.
// The others are a keyboard and the phone's buttons: volume, Back, what a player has. No window of win32k has the focus in
// the phone's shell, so this is the only way for a key to get anywhere. They keep the strokes, since every one counts, and
// which keys are down, for a reader that fell behind. The buttons are a HID device as many headsets have one ("consumer
// control"), since ISM makes buttons of the phone from that, with which its shell works; the same keys of a keyboard would
// go to the program in front, which knows no Back. Neither is in the list of devices (nt/pnp.cpp): a phone with a real
// keyboard might not show the one on its screen.
// Mice, pens and touchpads can be registered for; there are none, and their reads wait.
//
// The numbers, sizes and layouts are those that ISM.dll 15254 passes and reads.
#include "rim.hpp"

#include <algorithm>
#include <bitset>
#include <cstdio>
#include <cstring>
#include <memory>
#include <thread>

#include <signal.h>

#include "../boot.hpp"
#include "../log.hpp"
#include "../nt/security.hpp"
#include "../syscall.hpp"
#include "internal.hpp"
#include "panel.hpp"
#include "window.hpp"

namespace pn::win32k {

namespace {

// ---- what the session keeps ---------------------------------------------------------------

struct Finger {
    u32 id = 0;       // the display's number for it, which it uses again
    u32 pointer = 0;  // Windows' number: another one each time it comes down
    i32 x = 0, y = 0;
};
struct Moment {
    u64 counter = 0;  // as QueryPerformanceCounter has it
    u32 count = 0;
    bool cancelled = false;  // who does not touch any more was not lifted: Android took the gesture away
    Finger fingers[kFingers];
};
using Keys = std::bitset<0x400>;
struct Stroke {
    u16 key;
    bool down;
};
// The keyboard, whose keys have the scan code as their number, and 0x80 more if it has the prefix 0xE0; or the buttons, which
// have their HID usage.
struct Keyboard {
    static constexpr u32 kRing = 256;
    std::atomic<u64> strokes{0};  // ever; the last ones are in the ring
    Stroke ring[kRing];
    Keys down;
};
struct Screen {
    static constexpr u32 kRing = 64;
    ShmEvent ev;
    std::atomic<u64> moments{0};  // ever; the last ones are in the ring
    Moment ring[kRing];
    Moment now;
    u32 pointers = 0;  // numbers given out
    Keyboard keyboard, buttons;  // their strokes set `ev` too
};
Screen& touch_screen() { return shared_state<Screen>(SLOT_RAW_INPUT); }

// ---- layouts ------------------------------------------------------------------------------

struct Contact {
    u64 unknown0;
    u16 pointer, unknown1[3];
    // From here on a POINTER_TOUCH_INFO
    u32 type, id, frame, flags;
    u64 device, window;
    i32 pixel[2], himetric[2], pixel_raw[2], himetric_raw[2];
    u32 time, history;
    i32 data;
    u32 keys;
    u64 counter;
    u32 button, pad;
    u32 touch_flags, touch_mask;
    Rect area, area_raw;
    u32 orientation, pressure;
    u32 unknown2, pad2;
};
static_assert(sizeof(Contact) == 0xA8);
struct Frame {
    u64 unknown0[3];
    u32 count, unknown1;
    u64 unknown2;
    u64 unknown3;  // handed on by ISM; what it says is not known
    u32 unknown4;
    u32 all_up;    // no finger touches any more. Read for a touchpad only
    u32 id, time;
    u64 counter;
    u64 unknown5[2];
    u64 contacts;  // where they are: after this
};
static_assert(sizeof(Frame) == 0x60);
struct KeyInput {  // KEYBOARD_INPUT_DATA
    u16 unit, scan, flags, reserved;
    u32 extra;
};
static_assert(sizeof(KeyInput) == 12);
enum : u16 { kKeyBreak = 1, kKeyE0 = 2 };
#pragma pack(push, 1)
struct Report {  // of the buttons: which are held
    u8 id;       // none
    u16 usages[3];
};
#pragma pack(pop)
static_assert(sizeof(Report) == 7);

// What hid.dll knows a device by (HIDP_PREPARSED_DATA): its usage and, of the buttons, the fields of their reports.
struct Preparsed {
    char magic[8] = {'H', 'i', 'd', 'P', ' ', 'K', 'D', 'R'};
    u16 usage = 0, page = 0;
    u32 reserved = 0;
    struct { u16 first, count, end, bytes; } reports[3] = {};  // input, output, feature: their fields, and the length
    u16 collections_at = 0;  // after the fields
    u16 collections = 0;
};
static_assert(sizeof(Preparsed) == 0x2C);
struct Field {
    u16 page;
    u8 report_id, bit;
    u16 bits, count, byte, all_bits;
    u32 item;  // of the descriptor: 0 is an array of absolute values
    u16 end, collection, collection_page, collection_usage;
    u32 flags;
    u32 unknown[8];
    u16 usages[2], strings[2], designators[2], data[2];
    i32 logical[2], unused[3];
    u32 units, exponent;
};
static_assert(sizeof(Field) == 0x68);
struct Collection {
    u16 usage, page, parent, children, next, first;
    u32 type;
};
struct Buttons : Preparsed {
    Field field{};
    Collection collection{1, 0xC, 0, 0, 0, 0, 1 /*application*/};
    Buttons() {
        usage = 1, page = 0xC;
        reports[0] = {0, 1, 1, sizeof(Report)};
        reports[1] = reports[2] = {1, 0, 1, 0};
        collections_at = sizeof field;
        collections = 1;
        field.page = field.collection_page = 0xC;
        field.collection_usage = 1;
        field.bits = 16, field.count = 3, field.all_bits = 48;
        field.byte = 1, field.end = sizeof(Report);
        field.flags = 4 | 8 | 16;  // buttons, absolute, a range; 1 would be: the next field belongs to the same array
        field.usages[0] = field.data[0] = 1, field.usages[1] = field.data[1] = 0x3FF;
        field.logical[0] = 1, field.logical[1] = 0x3FF;  // 0 is none
    }
};

enum : u32 { kNew = 1, kInRange = 2, kInContact = 4, kFirstButton = 0x10, kPrimary = 0x2000, kConfidence = 0x4000,
             kCanceled = 0x8000, kDown = 0x10000, kUpdate = 0x20000, kUp = 0x40000 };  // POINTER_FLAG_*

constexpr u32 kPtTouch = 2;  // PT_TOUCH
constexpr u32 kArrival = 2;  // 3 would be a removal
enum Which { kTouch, kKeys, kButtons, kDevices };
constexpr struct {
    u32 type;  // what is registered for: 1 mice, 2 keyboards, 4 pens, 8 touchpads, 0x10 touch, 0x20 other HID, by usage
    u32 kind;  // of device: 0 a mouse, 1 a keyboard, 2 HID
    u16 usage, page;
    std::u16string_view name;
    const char* label;
} kKnown[kDevices] = {
    {0x10, 2, 4, 0xD, kTouchInterface, "touch screen"},
    {2, 1, 6, 1, kKeyboardInterface, "keyboard"},
    {0x20, 2, 1, 0xC, kButtonsInterface, "buttons"},
};
constexpr NTSTATUS kShutDown = 0xC0000128;   // STATUS_FILE_CLOSED, for ISM the end of a manager's reads

// ---- managers -----------------------------------------------------------------------------

constexpr char kManager[] = "RawInputManager", kDevice[] = "RawInputDevice";

struct Device : pn::Object {
    explicit Device(Which w) : pn::Object(pn::ObjType::Other), which(w) { kind = kDevice; }
    const Which which;
};

struct Read {
    u64 buffer, device, type, iosb;  // where the answers go; `buffer` is what the program has there
    u32 size = 0;
    std::shared_ptr<pn::Event> event;
};

struct Manager : pn::Object {
    Manager() : pn::Object(pn::ObjType::Other) { kind = kManager; }
    bool wants[kDevices] = {};
    u64 context = 0, callback = 0;
    std::shared_ptr<pn::Event> changed;  // set when a device comes or goes
    u64 devices[kDevices] = {};      // handles, once it has been told of them
    std::unique_ptr<Read> read;      // the one that waits
    u64 seen = 0;                    // moments
    Moment last;                     // as the reader knows it
    u32 frames = 0;
    struct {
        u64 strokes = 0;  // seen
        Keys down;        // as the reader knows it
    } keys[kDevices];     // of the keyboard and the buttons
};

// The managers of this process, and what is in them. Whoever needs the user lock too takes that one first.
std::mutex g_mu;
std::vector<std::shared_ptr<Manager>> g_managers;

i32 himetric(i32 v, i32 pixels, u32 mm) { return pixels ? static_cast<i32>(i64(v) * mm * 100 / pixels) : 0; }

// The frame that leads from what the reader knows to `to`; its size, 0 when there is nothing to say.
u32 make_frame(Manager& m, const Moment& to, u64 at, u8* out) {
    auto find = [](const Moment& in, u32 pointer) -> const Finger* {
        for (u32 i = 0; i < in.count; ++i)
            if (in.fingers[i].pointer == pointer) return &in.fingers[i];
        return nullptr;
    };
    Frame f{};
    Contact contacts[kFingers] = {};
    auto add = [&](const Finger& finger, u32 flags) {
        Contact& c = contacts[f.count++];
        c.pointer = static_cast<u16>(finger.pointer);
        c.type = kPtTouch;
        c.id = finger.pointer;
        c.frame = f.id;
        c.flags = flags | kConfidence | (f.count == 1 ? kPrimary : 0);
        c.device = m.devices[kTouch];
        const i32 px[2] = {finger.x, finger.y}, size[2] = {screen_w(), screen_h()};
        const u32 mm[2] = {panel().width_mm, panel().height_mm};
        for (int i : {0, 1}) {
            c.pixel[i] = c.pixel_raw[i] = px[i];
            c.himetric[i] = c.himetric_raw[i] = himetric(px[i], size[i], mm[i]);
        }
        c.time = f.time;
        c.history = 1;
        c.counter = to.counter;
        c.area = c.area_raw = {px[0], px[1], px[0] + 1, px[1] + 1};
    };
    f.id = m.frames + 1;
    f.time = static_cast<u32>(to.counter / 10000);
    f.counter = to.counter;
    // Fingers that were lifted first: with ten down, a new one could only have come after that. The rest waits for the
    // next frame if there is no room.
    Moment then = to;
    for (u32 i = 0; i < m.last.count; ++i) {
        const Finger& old = m.last.fingers[i];
        if (const Finger* still = find(to, old.pointer)) add(*still, kInRange | kInContact | kFirstButton | kUpdate);
        else add(old, kUp | (to.cancelled ? u32(kCanceled) : 0));
    }
    then.count = 0;
    for (u32 i = 0; i < to.count; ++i) {
        const Finger& finger = to.fingers[i];
        if (!find(m.last, finger.pointer)) {
            if (f.count == kFingers) continue;
            add(finger, kNew | kInRange | kInContact | kFirstButton | kDown);
        }
        then.fingers[then.count++] = finger;
    }
    if (!f.count) return 0;
    f.all_up = then.count == 0;
    f.contacts = at + sizeof f;
    m.last = then;
    ++m.frames;
    std::memcpy(out, &f, sizeof f);
    std::memcpy(out + sizeof f, contacts, f.count * sizeof(Contact));
    return sizeof f + f.count * sizeof(Contact);
}

void finish(Manager& m, NTSTATUS status, u32 bytes) {
    *gp<u32>(m.read->iosb) = status;
    *gp<u64>(m.read->iosb + 8) = bytes;
    {
        std::lock_guard lk(wait_mutex());
        if (m.read->event) m.read->event->set(true);
    }
    m.read = nullptr;
}

// The next stroke the reader has not seen.
bool next_stroke(Manager& m, Which which, Stroke& out) {
    Keyboard& k = which == kKeys ? touch_screen().keyboard : touch_screen().buttons;
    auto& r = m.keys[which];
    auto take = [&](u32 key, bool down) {
        out = {static_cast<u16>(key), down};
        r.down[key] = down;
        return true;
    };
    if (k.strokes - r.strokes > Keyboard::kRing) {  // too far behind for each of them: what is different now
        const Keys other = k.down ^ r.down;
        for (u32 key = 0; key < other.size(); ++key)
            if (other[key]) return take(key, k.down[key]);
        r.strokes = k.strokes;
    }
    while (r.strokes < k.strokes) {
        const Stroke s = k.ring[r.strokes++ % Keyboard::kRing];
        if (s.down || r.down[s.key]) return take(s.key, s.down);
    }
    return false;
}

// What the reader has not seen of the keyboard or the buttons, as much as `out` takes; its size.
u32 make_strokes(Manager& m, Which which, u8* out, u32 room) {
    u32 n = 0;
    Stroke s;
    if (which == kKeys) {
        for (; n + sizeof(KeyInput) <= room && next_stroke(m, which, s); n += sizeof(KeyInput)) {
            const KeyInput in = {0, static_cast<u16>(s.key & 0x7F), static_cast<u16>((s.down ? 0 : kKeyBreak) | (s.key & 0x80 ? kKeyE0 : 0)), 0, 0};
            std::memcpy(out + n, &in, sizeof in);
        }
        return n;
    }
    for (; n + sizeof(Report) <= room && next_stroke(m, which, s); n += sizeof(Report)) {
        Report in{};
        const Keys& down = m.keys[which].down;
        for (u32 key = 0, i = 0; key < down.size() && i < std::size(in.usages); ++key)
            if (down[key]) in.usages[i++] = static_cast<u16>(key);
        std::memcpy(out + n, &in, sizeof in);
    }
    return n;
}

// Ends the read that waits, if there is something for it. The user lock and g_mu are held.
void go_on(Manager& m) {
    for (const Which which : {kKeys, kButtons}) {
        if (!m.read || !m.devices[which]) continue;
        u8 out[10 * sizeof(KeyInput)];  // ISM has room for ten keys
        Read& r = *m.read;
        const u32 bytes = make_strokes(m, which, out, std::min<u32>(r.size, sizeof out));
        if (!bytes) continue;
        std::memcpy(gp<void>(r.buffer), out, bytes);
        *gp<u64>(r.device) = m.devices[which];
        *gp<u32>(r.type) = kKnown[which].type;
        PN_TRACE("[rim] %u bytes of the %s", bytes, kKnown[which].label);
        finish(m, st::SUCCESS, bytes);
    }
    while (m.read && m.devices[kTouch]) {
        const Screen& s = touch_screen();
        const u64 ever = s.moments;
        if (m.seen == ever) return;
        if (ever - m.seen > Screen::kRing) m.seen = ever - Screen::kRing;
        const Moment next = s.ring[m.seen % Screen::kRing];
        u8 frame[sizeof(Frame) + kFingers * sizeof(Contact)];
        Read& r = *m.read;
        const u32 bytes = make_frame(m, next, r.buffer, frame);
        // A moment that had more in it than a frame can say is looked at once more.
        if (m.last.count == next.count) ++m.seen;
        if (!bytes) continue;
        if (bytes > r.size) {  // not from ISM, which leaves room for ten
            finish(m, st::BUFFER_TOO_SMALL, 0);
            return;
        }
        std::memcpy(gp<void>(r.buffer), frame, bytes);
        *gp<u64>(r.device) = m.devices[kTouch];
        *gp<u32>(r.type) = kKnown[kTouch].type;
        PN_TRACE("[rim] frame %u: %u fingers", m.frames, reinterpret_cast<Frame*>(frame)->count);
        finish(m, st::SUCCESS, bytes);
    }
}

// One thread hands the frames on to all managers of the process.
void follow() {
    block_signals();
    for (;;) {
        const u32 seen = touch_screen().ev.seq;
        {
            UserGuard g;  // before g_mu, as in the services: they are called with it
            std::lock_guard lk(g_mu);
            for (auto& m : g_managers) go_on(*m);
        }
        touch_screen().ev.wait(seen, 3600000);
    }
}

std::shared_ptr<Manager> manager(u64 handle, NTSTATUS& s) {
    auto o = ref_as<pn::Object>(handle, pn::ObjType::Other, s);
    if (o && o->kind == kManager) return std::static_pointer_cast<Manager>(o);
    if (o) s = st::OBJECT_TYPE_MISMATCH;
    return nullptr;
}

NTSTATUS check_device(u64 manager_handle, u64 handle, Which* which = nullptr) {
    NTSTATUS s;
    if (!manager(manager_handle, s)) return s;
    auto o = ref_as<pn::Object>(handle, pn::ObjType::Other, s);
    if (!o || o->kind != kDevice) return o ? st::OBJECT_TYPE_MISMATCH : s;
    if (which) *which = std::static_pointer_cast<Device>(o)->which;
    return st::SUCCESS;
}

// ---- what the touch screen does -----------------------------------------------------------

void push(Screen& s, bool cancelled) {
    s.now.counter = interrupt_time_100ns();
    s.now.cancelled = cancelled;
    s.ring[s.moments % Screen::kRing] = s.now;
    s.moments = s.moments + 1;
    s.ev.notify_all();
}

void lift(Moment& m, u32 id) {
    for (u32 i = 0; i < m.count; ++i)
        if (m.fingers[i].id == id) {
            std::copy(m.fingers + i + 1, m.fingers + m.count, m.fingers + i);
            --m.count;
            return;
        }
}

void put(Screen& s, u32 id, bool comes, i32 x, i32 y) {
    x = std::clamp(x, 0, screen_w() - 1);
    y = std::clamp(y, 0, screen_h() - 1);
    if (comes) lift(s.now, id);  // its last lifting got lost
    for (u32 i = 0; i < s.now.count; ++i)
        if (Finger& f = s.now.fingers[i]; f.id == id) {
            f.x = x, f.y = y;
            return;
        }
    if (s.now.count == kFingers) return;
    s.pointers = s.pointers % 0xFFFF + 1;
    s.now.fingers[s.now.count++] = {id, s.pointers, x, y};
}

}  // namespace

bool has_touch_screen() { return windows_mobile(); }

void touch_line(const char* text) {
    unsigned long long ms;
    unsigned count;
    int used;
    if (!has_touch_screen() || std::sscanf(text, "%llu %u%n", &ms, &count, &used) != 2 || count > kFingers) return;
    struct { unsigned id; char state; int x, y; } in[kFingers];
    for (unsigned i = 0; i < count; ++i) {
        text += used;
        auto& f = in[i];
        if (std::sscanf(text, " %u %c %d %d%n", &f.id, &f.state, &f.x, &f.y, &used) != 4 || !std::strchr("dmuc", f.state)) return;
    }
    UserGuard g;
    Screen& s = touch_screen();
    bool cancelled = false;
    // Who is not named does not touch any more
    for (u32 i = s.now.count; i--;) {
        const u32 id = s.now.fingers[i].id;
        if (std::none_of(in, in + count, [&](auto& f) { return f.id == id; })) lift(s.now, id);
    }
    for (unsigned i = 0; i < count; ++i) {
        if (in[i].state == 'd' || in[i].state == 'm') put(s, in[i].id, in[i].state == 'd', in[i].x, in[i].y);
        else lift(s.now, in[i].id);
        cancelled |= in[i].state == 'c';
    }
    push(s, cancelled);
}

void touch_single(i32 x, i32 y, bool down) {
    UserGuard g;
    Screen& s = touch_screen();
    if (!down && !s.now.count) return;  // a mouse that only passes
    if (down) put(s, 0, false, x, y);
    else s.now.count = 0;
    push(s, false);
}

// ---- what the keyboard and the buttons do --------------------------------------------------

static Keyboard& board_of(Key k) { return k.button ? touch_screen().buttons : touch_screen().keyboard; }
static u32 number_of(Key k) { return k.button ? k.code & 0x3FF : (k.code & 0x7F) | (k.code & 0xE000 ? 0x80 : 0); }

void stroke(Key key, bool down) {
    Keyboard& k = board_of(key);
    const u16 n = static_cast<u16>(number_of(key));
    if (down ? key.button && k.down[n] : !k.down[n]) return;  // the buttons say what is held, which knows no repetition
    k.down[n] = down;
    k.ring[k.strokes % Keyboard::kRing] = {n, down};
    k.strokes = k.strokes + 1;
    touch_screen().ev.notify_all();
}

bool is_down(Key key) { return board_of(key).down[number_of(key)]; }

// ---- services -----------------------------------------------------------------------------

// NtRIMRegisterForInput(types, 0, count, usages*, event for devices, two timers, context, callback, manager* out). The usages
// say which of the other HID devices are meant. The timers are for touchpads and pens that need to be watched; nothing here sets them.
NTSYS(NtRIMRegisterForInput) {
    const u32 types = c.arg32(0);
    if (types & ~0x3Fu || !c.arg(4) || !c.arg(9)) return st::INVALID_PARAMETER;
    NTSTATUS s = pn::may_read_input();
    if (!nt_success(s)) return s;
    auto changed = ref_as<pn::Event>(c.arg(4), pn::ObjType::Event, s);
    if (!changed) return s;
    auto m = std::make_shared<Manager>();
    m->context = c.arg(7);
    m->callback = c.arg(8);
    m->changed = changed;
    bool device = false;
    for (int i = 0; has_touch_screen() && i < kDevices; ++i) {
        const auto& d = kKnown[i];
        m->wants[i] = types & d.type;
        if (d.type == 0x20) {
            const u16* usages = gp<u16>(c.arg(3));  // each with its page
            bool named = false;
            for (u32 n = 0; m->wants[i] && usages && n < c.arg32(2); ++n) named |= usages[2 * n] == d.usage && usages[2 * n + 1] == d.page;
            m->wants[i] = named;
        }
        device |= m->wants[i];
    }
    if (device) {
        UserGuard g;
        m->seen = touch_screen().moments;
        m->keys[kKeys].strokes = touch_screen().keyboard.strokes;
        m->keys[kButtons].strokes = touch_screen().buttons.strokes;
    }
    *gp<u64>(c.arg(9)) = handles().insert(m, 0x1F0000);
    {
        std::lock_guard lk(g_mu);
        g_managers.push_back(m);
    }
    if (device) {
        static const bool once = (std::thread(follow).detach(), true);
        (void)once;
        std::lock_guard lk(wait_mutex());
        changed->set(true);
    }
    return st::SUCCESS;
}

NTSYS(NtRIMUnregisterForInput) {
    NTSTATUS s;
    auto m = manager(c.arg(0), s);
    if (!m) return s;
    {
        std::lock_guard lk(g_mu);
        std::erase(g_managers, m);
        if (m->read) finish(*m, kShutDown, 0);
    }
    return handles().close(c.arg(0));
}

// NtRIMOnPnpNotification(manager): the event for devices was seen; tells of the new ones through the callback
NTSYS(NtRIMOnPnpNotification) {
    NTSTATUS s;
    auto m = manager(c.arg(0), s);
    if (!m) return s;
    for (const Which which : {kTouch, kKeys, kButtons}) {
        const auto& d = kKnown[which];
        u64& device = m->devices[which];
        {
            std::lock_guard lk(g_mu);
            if (device || !m->wants[which]) continue;
            device = handles().insert(std::make_shared<Device>(which), 0x1F0000);
        }
        const struct {
            u64 manager, device;
            u32 what, kind, unknown;
            u16 usage, page;
            u64 context, callback;
        } in = {c.arg(0), device, kArrival, d.kind, 0, d.usage, d.page, m->context, m->callback};
        static_assert(sizeof in == 0x30);
        PN_INFO("[rim] %s %llx told to manager %llx", d.label, (unsigned long long)in.device, (unsigned long long)in.manager);
        s = user_callback(c, 2, &in, sizeof in);
        if (!nt_success(s)) return s;
    }
    return st::SUCCESS;
}

// NtRIMReadInput(manager, buffer**, size, event, device* out, type* out, IO_STATUS_BLOCK*). Windows gives another buffer
// when the program's is too small, which it is not for ten fingers.
NTSYS(NtRIMReadInput) {
    NTSTATUS s;
    auto m = manager(c.arg(0), s);
    if (!m) return s;
    auto event = ref_as<pn::Event>(c.arg(3), pn::ObjType::Event, s);
    if (!event) return s;
    std::lock_guard lk(g_mu);
    if (m->read) return st::SUCCESS;  // ISM asks again whenever a device has come; the first read goes on waiting
    m->read = std::make_unique<Read>(Read{*gp<u64>(c.arg(1)), c.arg(4), c.arg(5), c.arg(6), c.arg32(2), event});
    *gp<u32>(m->read->iosb) = st::PENDING;
    go_on(*m);
    return st::PENDING;
}

// There is never a buffer of its own to be given back.
NTSYS(NtRIMFreeInputBuffer) { return st::INVALID_PARAMETER; }
NTSYS(NtRIMOnTimerNotification) {
    NTSTATUS s;
    manager(c.arg(0), s);
    return s;
}

// NtRIMGetDeviceProperties(manager, device, properties*): {u32 what, ...}; what is 4 to ask for the name
NTSYS(NtRIMGetDeviceProperties) {
    Which which{};
    if (NTSTATUS s = check_device(c.arg(0), c.arg(1), &which); !nt_success(s)) return s;
    const u64 out = c.arg(2);
    if (*gp<u32>(out) == 4) {  // {4, u32 characters@8, name@0x10}
        const std::u16string_view name = kKnown[which].name;
        const u32 room = *gp<u32>(out + 8), need = static_cast<u32>(name.size() + 1);
        const u64 to = *gp<u64>(out + 0x10);
        if (!to) *gp<u32>(out + 8) = need;
        else if (room < need) return st::INVALID_PARAMETER;
        else std::memcpy(gp<void>(to), name.data(), need * 2);
        return st::SUCCESS;
    }
    if (which == kKeys) {  // nobody has asked so far
        PN_REFUSED("[rim] the properties of a keyboard are not known");
        return st::NOT_SUPPORTED;
    }
    *gp<u32>(out) = 3;                          // HID
    *gp<u64>(out + 8) = the_monitor();          // the one it lies on
    std::memset(gp<void>(out + 0x10), 0, 6);    // maker, product and version: none
    return st::SUCCESS;
}

// NtRIMGetDevicePreparsedData(manager, device, data* or 0, u32* size). ISM asks the touch screen's for the usage alone, so
// no fields are described there: its reports are never seen.
NTSYS(NtRIMGetDevicePreparsedData) {
    Which which{};
    if (NTSTATUS s = check_device(c.arg(0), c.arg(1), &which); !nt_success(s)) return s;
    if (which == kKeys) return st::INVALID_PARAMETER;  // no HID device
    Preparsed touch;
    touch.usage = kKnown[kTouch].usage, touch.page = kKnown[kTouch].page;
    const Buttons buttons;
    const u32 size = which == kTouch ? sizeof touch : sizeof buttons;
    if (c.arg(2)) std::memcpy(gp<void>(c.arg(2)), which == kTouch ? static_cast<const void*>(&touch) : &buttons, std::min(size, *gp<u32>(c.arg(3))));
    else *gp<u32>(c.arg(3)) = size;
    return st::SUCCESS;
}

// NtRIMGetPhysicalDeviceRect(manager, device, RECT*): in hundredths of a millimetre
NTSYS(NtRIMGetPhysicalDeviceRect) {
    if (NTSTATUS s = check_device(c.arg(0), c.arg(1)); !nt_success(s)) return s;
    *gp<Rect>(c.arg(2)) = {0, 0, static_cast<i32>(panel().width_mm * 100), static_cast<i32>(panel().height_mm * 100)};
    return st::SUCCESS;
}

// NtRIMGetSourceProcessId(manager, device, u32*): who made it up, for a device that InitializeTouchInjection makes
NTSYS(NtRIMGetSourceProcessId) {
    if (NTSTATUS s = check_device(c.arg(0), c.arg(1)); !nt_success(s)) return s;
    *gp<u32>(c.arg(2)) = 0;
    return st::SUCCESS;
}

}  // namespace pn::win32k
