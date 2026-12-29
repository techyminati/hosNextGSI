// The terminal manager ("TTM") of Windows 10 Mobile: which screens and input devices belong together.
//
// A terminal is a set of devices that is switched on and off as one: the phone itself is the default one, with the number
// 0, and a phone on a desk's screen (Continuum) has another. The kernel tells the shell of devices that come and go; the
// shell (terminalmanager.cpp in ShellChrome.dll) says which terminal a device goes to and switches terminals on and off.
// The desktop has none of this. All of it is one process' affair, dwm's, so it is not kept in the session.
//
// Here there are two devices, the phone's panel and its touch screen. The names, sizes and answers are those of ntoskrnl.exe 15254.
#include "ttm.hpp"

#include <cstring>
#include <deque>

#include "../log.hpp"
#include "../syscall.hpp"
#include "../win32k/panel.hpp"
#include "../win32k/rim.hpp"

namespace pn {

namespace {

constexpr u32 kNone = ~0u;

struct Device {
    u32 id;
    u32 kind;    // 1 a display, 2 input
    u32 detail;  // of input: what win32kbase calls the type of a raw input device. Of a display it is not known what it
                 // says; the shell ends itself when it is negative
    const char16_t* name;  // its interface
    u32 terminal = kNone;
};
Device g_devices[] = {{1, 1, 0, win32k::kMonitorInterface}, {2, 2, 0x10, win32k::kTouchInterface}};

struct Message {
    u32 what;
    u32 a = 0, b = 0;  // the device and its terminal; for Switched the terminal and its state
    u32 c = 0, d = 0;  // the device's kind and detail; for Switched the reason
    char16_t name[0x104] = {};
};
static_assert(sizeof(Message) == 0x21C);
enum What : u32 { Present = 0, AllPresent = 1, Switched = 2, Assigned = 4 };  // 3 arrived later, 5 gone

constexpr char kTerminal[] = "Terminal", kQueue[] = "TerminalEventQueue";
constexpr u32 kOff = 1, kOn = 3;  // 2 is dimmed

struct Terminal : Object {
    explicit Terminal(u32 id, u32 state) : Object(ObjType::Other), id(id), state(state) { kind = kTerminal; }
    const u32 id;
    u32 state;
};

// Signaled while there is something in it.
struct Queue : Object {
    Queue() : Object(ObjType::Other) { kind = kQueue; }
    bool waitable() const override { return true; }
    bool signaled(Thread*) const override { return !messages.empty(); }
    std::deque<Message> messages;
};

// All below with wait_mutex() held.
std::shared_ptr<Terminal> g_default;
std::vector<std::weak_ptr<Queue>> g_queues;
u32 g_terminals = 1;  // how many numbers have been given out

void put(Queue& q, const Message& m) {
    q.messages.push_back(m);
    wake_object(q);
}

void tell_all(const Message& m) {
    for (auto& weak : g_queues)
        if (auto q = weak.lock()) put(*q, m);
}

std::shared_ptr<Terminal> default_terminal() {
    if (!g_default) g_default = std::make_shared<Terminal>(0, kOn);
    return g_default;
}

template <typename T>
std::shared_ptr<T> find(u64 handle, const char* kind, NTSTATUS& s) {
    auto o = ref_as<Object>(handle, ObjType::Other, s);
    if (o && o->kind != kind) {
        s = st::OBJECT_TYPE_MISMATCH;
        return nullptr;
    }
    return std::static_pointer_cast<T>(o);
}

Message describe(const Device& d) {
    Message m{Present, d.id, d.terminal, d.kind, d.detail};
    std::u16string_view name = d.name;
    name.copy(m.name, std::size(m.name) - 1);
    return m;
}

}  // namespace

static NTSTATUS terminal_request(u32 what, u64 in, u32 in_len, u64 out, u32 out_len);

NTSTATUS power_internal(u32 what, u64 in, u32 in_len, u64 out, u32 out_len) {
    if (what >= 9 && what <= 0x11) return terminal_request(what, in, in_len, out, out_len);
    switch (what) {
        // Orders that Android sees to, and that nobody can tell from obeyed ones
        case 5:     // threads must run soon (MobileUI.dll, for a moment after a key is pressed)
        case 6:     // the network must stay up while the screen is off, or need not (bisrv.dll)
        case 0x1B:  // a mark in the record of how starting and stopping goes (wininit.exe, winsrv.dll)
            return st::SUCCESS;
        // Questions
        case 4: {  // whether the device notices that nobody is there (umpo.dll, a BOOLEAN): it does not
            if (!out || !out_len) return st::BUFFER_TOO_SMALL;
            *gp<u8>(out) = 0;
            return st::SUCCESS;
        }
        case 7: {  // a stop that did not end in order (umpoext.dll; bit 0 at 8 says that there was one): there was none
            if (!out || out_len < 0x20) return st::BUFFER_TOO_SMALL;
            std::memset(gp<void>(out), 0, 0x20);
            return st::SUCCESS;
        }
    }
    PN_REFUSED("[power] internal request 0x%x with %u bytes is not implemented", what, in_len);
    return st::NOT_SUPPORTED;  // as for a machine without that; bisrv.dll and others go on then
}

// in[2] is a terminal or a queue, but for the first, which asks for access.
static NTSTATUS terminal_request(u32 what, u64 in, u32 in_len, u64 out, u32 out_len) {
    enum : u32 { Open = 9, Create, Evacuate, CreateQueue, GetMessage, AssignByItself, Assign, Switch, Timeouts };
    static constexpr struct {
        u32 in, out;
    } kSizes[] = {{0xC, 8}, {0x18, 0x10}, {0x10, 0}, {0x10, 8}, {0x10, sizeof(Message)}, {0x18, 0}, {0x18, 0}, {0x18, 0}, {0x18, 0}};
    const auto& size = kSizes[what - Open];
    if (in_len < size.in || out_len < size.out || (size.out && !out)) return st::BUFFER_TOO_SMALL;

    if (what == Open) {
        std::shared_ptr<Terminal> t;
        {
            std::lock_guard<std::mutex> lock(wait_mutex());
            t = default_terminal();
        }
        *gp<u64>(out) = handles().insert(t, *gp<u32>(in + 8));
        return st::SUCCESS;
    }

    NTSTATUS s;
    if (what == GetMessage) {
        auto q = find<Queue>(*gp<u64>(in + 8), kQueue, s);
        if (!q) return s;
        std::lock_guard<std::mutex> lock(wait_mutex());
        if (q->messages.empty()) return st::NO_MORE_ENTRIES;
        std::memcpy(gp<void>(out), &q->messages.front(), sizeof(Message));
        q->messages.pop_front();
        return st::SUCCESS;
    }

    auto t = find<Terminal>(*gp<u64>(in + (what == Create ? 0x10 : 8)), kTerminal, s);
    if (!t) return s;
    // The first terminal stands for all of them where no particular one is meant, and cannot be emptied.
    const bool whole = what == Create || what == CreateQueue || what == AssignByItself, other = what == Evacuate || what == Timeouts;
    if ((whole && t->id) || (other && !t->id)) return st::OBJECT_TYPE_MISMATCH;

    switch (what) {
        case Create: {
            std::shared_ptr<Terminal> made;
            {
                std::lock_guard<std::mutex> lock(wait_mutex());
                made = std::make_shared<Terminal>(g_terminals++, kOff);
            }
            *gp<u64>(out) = handles().insert(made, *gp<u32>(in + 8));
            *gp<u32>(out + 8) = made->id;
            return st::SUCCESS;
        }
        case CreateQueue: {
            auto q = std::make_shared<Queue>();
            {
                std::lock_guard<std::mutex> lock(wait_mutex());
                for (auto& d : g_devices) put(*q, describe(d));
                put(*q, {AllPresent});
                g_queues.push_back(q);
            }
            *gp<u64>(out) = handles().insert(q, 0x1F0000);
            return st::SUCCESS;
        }
        case Assign: {
            std::lock_guard<std::mutex> lock(wait_mutex());
            for (auto& d : g_devices) {
                if (d.id != *gp<u32>(in + 0x10)) continue;
                d.terminal = t->id;
                tell_all({Assigned, d.id, d.terminal});
                return st::SUCCESS;
            }
            return st::NOT_FOUND;
        }
        case Switch: {  // {..., u8 on, u32 reason}
            const u32 state = *gp<u8>(in + 0x10) ? kOn : kOff, reason = *gp<u32>(in + 0x14);
            PN_INFO("[ttm] terminal %u is switched %s, reason 0x%x", t->id, state == kOn ? "on" : "off", reason);
            std::lock_guard<std::mutex> lock(wait_mutex());
            if (t->state == state) return st::SUCCESS;
            t->state = state;
            tell_all({Switched, t->id, state, reason});
            return st::SUCCESS;
        }
        case Evacuate: {
            std::lock_guard<std::mutex> lock(wait_mutex());
            for (auto& d : g_devices)
                if (d.terminal == t->id) d.terminal = kNone;
            return st::SUCCESS;
        }
        case AssignByItself:  // whether devices go to the first terminal without the shell: it always says no
            if (*gp<u8>(in + 0x10)) PN_REFUSED("[ttm] devices are to be assigned by the kernel: not supported");
            return st::SUCCESS;
        case Timeouts:  // when to dim another terminal and when to switch it off: Android does that for the phone
            PN_INFO("[ttm] terminal %u: the timeouts %u and %u do nothing", t->id, *gp<u32>(in + 0x10), *gp<u32>(in + 0x14));
            return st::SUCCESS;
    }
    return st::SUCCESS;
}

}  // namespace pn
