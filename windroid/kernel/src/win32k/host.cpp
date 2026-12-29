// The session host. It has no Windows code of its own: it composes the windows' surfaces
// into the frame buffer, feeds input in, and cleans up after processes that died.
//
// With a socket (--session NAME) it serves one display at a time over an abstract Unix
// stream socket, to the same user only. Everything is lines of text:
//
//   to the display:   f <width> <height> <stride> <header>   first, with the frame's descriptor
//                     d <x> <y> <width> <height>             this part of the frame is new
//                     i <x> <y> <width> <height>             where the caret is; zeros: none
//                     n <count>                              visible top-level windows
//                     p <text>                               the clipboard's text (\n, \\ escaped)
//                     a 1                                    a program records: the microphone is needed
//                     s <verb> <path or address>             Android is to open or share a file
//                     t <light> <accent>                     Windows' colours: 1 or 0, and 0xRRGGBB as a number
//                     x <restart>                            the session has ended
//   from it:          input lines (input.cpp), and
//                     r<TAB>program<TAB>argument...          starts a program
//                     X                                      Windows is to shut down, without asking the user
//
// Without one, input comes from the file or FIFO POCKETNT_INPUT, and the frame is also
// written to the BMP file POCKETNT_SCREEN when it has changed.
#include "host.hpp"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

#include "../boot.hpp"
#include "../budget.hpp"
#include "../dcomp/driver.hpp"
#include "../deaths.hpp"
#include "../fs.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../nls.hpp"
#include "../nt/camera.hpp"
#include "../nt/devices.hpp"
#include "../nt/sound.hpp"
#include "../nt/trace.hpp"
#include "../phone.hpp"
#include "draw.hpp"
#include "rim.hpp"
#include "window.hpp"

namespace pn::win32k {

Display& display() { return shared_state<Display>(SLOT_DISPLAY); }

namespace {

struct FrameHeader {
    u32 magic, width, height, stride;
    std::atomic<u64> frames;
};

u8* g_frame = nullptr;  // the screen's
i32 g_w = 0, g_h = 0;
std::mutex g_held_mu;
std::string g_held_clip;  // from outside, before there is a desktop to put it on
std::vector<std::string> g_args;

// What is being composed: the screen, or a view of one window.
struct Target {
    u32* pixels = nullptr;
    i32 w = 0, h = 0;
    u64 view = 0;
} g_to;
u32* frame_pixels() { return g_to.pixels; }

// Whether the Windows side has set the desktop up.
bool ready() { return session_has(SLOT_SHARED) && session_has(SLOT_WINDOWS) && session_has(SLOT_QUEUES); }

std::string numbers(char what, std::initializer_list<i32> v) {
    std::string s(1, what);
    for (i32 n : v) s += " " + std::to_string(n);
    return s;
}

// ---- who shows it -------------------------------------------------------------------------
//
// The display connects once for the desktop, and once more for each window it shows alone. It says
// what it is first:
//   z <width> <height>          the desktop; 0 0 when nobody sees it at the moment
//   v <hwnd> <width> <height>   a view of this window
// and again when it has another size. Then it may send what input.cpp describes, and
//   r<TAB>program<TAB>argument...   starts a program
//   T <ms> <count> {<finger> <state> <x> <y>}...   what the fingers do, for a phone (rim.cpp)
//   B, N, W, Z ...                  the phone's battery, network, Wi-Fi and time zone (phone.hpp)
//   f                               the input comes from here now
//   o <hwnd>                        asks for a window's icon
//   x <hwnd>                        asks a window to close
// It is told, by lines too:
//   f <width> <height> <bytes a row> <offset>   the picture, with its shared memory
//   d <x> <y> <width> <height>                  a part of it changed
//   i <x> <y> <w> <h> <x> <y> <w> <h>           the caret, and the window it is in
//   g <1|2> <x> <y>             what a finger that moves does there: 1 scroll, 2 drag
//   q <shape>                   the pointer (IDC_*), 0 for none
//   e | m                       a view's window is gone | was minimized
// and, for the desktop:
//   l <hwnd> <1 if minimized><TAB>program<TAB>title   a window, new or changed;  - <hwnd>   it is gone
//   w <hwnd>                    the window in front, 0 for none;  u <hwnd>   the same, but it has a view
//   o <hwnd> <size> <hex>       an icon, BGRA
//   h 1                         the shell is there, with its taskbar
//   n <windows>, p <text>, a 1 (a program records), s <verb> <path>, x <1 to start again>
//   W look                      somebody looks at the Wi-Fi networks around, so it is time to scan (nt/wifi.cpp)

struct Client {
    int fd = -1;
    bool known = false, gone = false, fresh = false;
    u64 view = 0;
    i32 w = 0, h = 0;  // what it asks for
    bool hidden = false;
    std::string pending;     // an icon asked for
    CameraTold camera;
    u64 colors = 0;          // as it was told
    int sound = -1;          // whether something plays, as it was told; -1: it does not have the memory for sound yet
    std::atomic<int> louder = 0;  // presses of "volume up" that Windows can do nothing with
    // Only the composing thread uses these.
    int memory = -1;
    u8* frame = nullptr;
    i32 frame_w = 0, frame_h = 0;
    Rect caret, caret_in;
    bool closed = false, minimized = false;
    i32 touch_x = -1, touch_y = -1;
    u32 touch = 0, shape = 1;
    ~Client() {
        if (frame) munmap(frame, kFrameHeader + size_t(frame_w) * frame_h * 4);
        if (memory >= 0) ::close(memory);
        if (fd >= 0) ::close(fd);
    }
};
std::mutex g_clients_mu;
std::vector<std::shared_ptr<Client>> g_clients;

std::vector<std::shared_ptr<Client>> clients() {
    std::lock_guard lk(g_clients_mu);
    std::erase_if(g_clients, [](auto& c) { return c->gone; });
    return g_clients;
}

// Only the composing thread writes to the display.
void say(Client& c, const std::string& line) {
    if (c.gone) return;
    std::string s = line + "\n";
    for (size_t at = 0; at < s.size();) {
        ssize_t n = ::send(c.fd, s.data() + at, s.size() - at, MSG_NOSIGNAL);
        if (n <= 0) {
            ::shutdown(c.fd, SHUT_RDWR);
            return;
        }
        at += static_cast<size_t>(n);
    }
}

void say(const std::string& line) {
    for (auto& c : clients())
        if (c->known && !c->view) say(*c, line);
}

// ---- composing ----------------------------------------------------------------------------

u32 mix(u32 s, u32 d, u32 a) {
    u32 rb = ((s & 0xFF00FF) * a + (d & 0xFF00FF) * (255 - a)) / 255 & 0xFF00FF;
    u32 g = ((s & 0xFF00) * a + (d & 0xFF00) * (255 - a)) / 255 & 0xFF00;
    return rb | g;
}

void copy_window(Window* w, const Rect& r0) {
    const Rect wr = w->rect();
    Rect r = intersect(r0, Rect{wr.left, wr.top, wr.left + w->surf_w, wr.top + w->surf_h});
    u32* out = frame_pixels();
    for (i32 y = r.top; y < r.bottom; ++y)
        std::memcpy(out + size_t(y) * g_to.w + r.left, w->surf + size_t(y - wr.top) * w->surf_w + (r.left - wr.left),
                    size_t(r.width()) * 4);
}

// Where a window's frame extends into its client area it is behind what the program drew, whose
// colours are multiplied by alpha.
void show_glass(Window* w, const Rect& r0) {
    const Rect wr = w->rect();
    for (const Rect& s : glass_region(w)) {
        Rect r = intersect(intersect(r0, s), Rect{wr.left, wr.top, wr.left + w->surf_w, wr.top + w->surf_h});
        if (r.empty()) continue;
        Painter p(frame_pixels(), g_to.w, g_to.h, r);
        draw_glass(p, w);
        r = intersect(r, w->client());
        for (i32 y = r.top; y < r.bottom; ++y) {
            const u32* from = w->surf + size_t(y - wr.top) * w->surf_w - wr.left;
            u32* to = frame_pixels() + size_t(y) * g_to.w;
            for (i32 x = r.left; x < r.right; ++x) {
                u32 f = from[x], back = mix(0, to[x], f >> 24), out = 0;
                for (int sh : {16, 8, 0}) out |= std::min<u32>(255, (f >> sh & 0xFF) + (back >> sh & 0xFF)) << sh;
                to[x] = out;
            }
        }
    }
}

// A window without a bitmap of its own (WS_EX_NOREDIRECTIONBITMAP) shows what is behind it where its
// children have drawn nothing: the desktop's icons are such a layer.
bool see_through(Window* w) { return (w->exstyle() & 0x200000) && !w->overlays; }

void blend_window(Window* w, const Rect& r0) {
    const Rect wr = w->rect();
    Rect r = intersect(r0, Rect{wr.left, wr.top, wr.left + w->surf_w, wr.top + w->surf_h});
    u32* out = frame_pixels();
    for (i32 y = r.top; y < r.bottom; ++y) {
        const u32* from = w->surf + size_t(y - wr.top) * w->surf_w - wr.left;
        u32* to = out + size_t(y) * g_to.w;
        for (i32 x = r.left; x < r.right; ++x) {
            u32 s = from[x];
            if ((w->layered & 1) && (s & 0xFFFFFF) == w->colorkey) continue;
            if ((w->layered & 4) || see_through(w)) {  // premultiplied, with a constant on top
                u32 a = (s >> 24) * w->alpha / 255, d = to[x];
                auto ch = [&](int sh) { return std::min<u32>(255, (s >> sh & 0xFF) * w->alpha / 255 + (d >> sh & 0xFF) * (255 - a) / 255) << sh; };
                to[x] = ch(16) | ch(8) | ch(0);
            } else {
                to[x] = w->alpha == 255 ? s : mix(s, to[x], w->alpha);
            }
        }
    }
}

// What DirectComposition shows on top of a window and the windows in it.
void lay_over(Window* w, const Rect& r0) {
    Rect r = intersect(r0, w->client());
    if (r.empty() || !w->visible()) return;
    const Rect at = w->client();
    if (w->over)
        for (i32 y = r.top; y < std::min(r.bottom, at.top + w->over_h); ++y) {
            const u32* from = w->over + size_t(y - at.top) * w->over_w - at.left;
            u32* to = frame_pixels() + size_t(y) * g_to.w;
            for (i32 x = r.left; x < std::min(r.right, at.left + w->over_w); ++x) {
                u32 s = from[x], a = s >> 24;
                if (a == 255) to[x] = s;
                else if (s) {
                    u32 d = to[x], k = 256 - a - (a >> 7);
                    to[x] = s + (((d & 0xFF00FF) * k >> 8 & 0xFF00FF) | ((d >> 8 & 0xFF00FF) * k & 0xFF00FF00));
                }
            }
        }
    std::vector<Window*> kids;
    for (Window* k = w->first_child(); k; k = k->next()) kids.push_back(k);
    for (size_t i = kids.size(); i-- > 0;) lay_over(kids[i], r);
}

void compose(const Rect& dirty) {
    Rects left{dirty};
    struct Later { Window* w; Rects r; };
    std::vector<Later> later;
    if (ready()) {
        for (Window* w = desktop()->first_child(); w && !left.empty(); w = w->next()) {
            if (!w->visible() || !w->surf || w->destroying || view_of(w) != g_to.view) continue;
            if (w->layered && !(w->layered & 8)) continue;  // not told how to look yet
            Rects mine = intersect_with(left, w->rect());
            if (mine.empty()) continue;
            if (w->has_shape) mine = intersect_all(mine, shifted(Rects(w->shape.begin(), w->shape.end()), w->rect().left, w->rect().top));
            if ((w->layered & ~0x88 && !((w->layered & 7) == 2 && w->alpha == 255)) || see_through(w)) {
                later.push_back({w, mine});
                continue;
            }
            for (const Rect& r : mine) {
                copy_window(w, r);
                if (w->glass) show_glass(w, r);
                if (w->overlays) lay_over(w, r);
                subtract(left, r);
            }
        }
    }
    const u32* bg = g_to.view ? nullptr : reinterpret_cast<const u32*>(display().background);
    for (const Rect& r : left)
        for (i32 y = r.top; y < r.bottom; ++y) {
            u32* to = frame_pixels() + size_t(y) * g_to.w;
            if (bg) std::memcpy(to + r.left, bg + size_t(y) * g_to.w + r.left, size_t(r.width()) * 4);
            else std::fill(to + r.left, to + r.right, 0x00202020);
        }
    for (size_t i = later.size(); i-- > 0;)
        for (const Rect& r : later[i].r) {
            blend_window(later[i].w, r);
            if (later[i].w->overlays) lay_over(later[i].w, r);
        }
    if (ready()) draw_caret(frame_pixels(), g_to.w, g_to.h, dirty);
}

void write_bmp(const std::string& path) {
    std::string tmp = path + ".tmp";
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    u8 h[54] = {'B', 'M'};
    auto p32 = [&](int at, u32 v) { std::memcpy(h + at, &v, 4); };
    u32 bytes = static_cast<u32>(g_w * g_h * 4);
    p32(2, 54 + bytes);
    p32(10, 54);
    p32(14, 40);
    p32(18, static_cast<u32>(g_w));
    p32(22, static_cast<u32>(-g_h));
    p32(26, 1 | 32 << 16);
    p32(34, bytes);
    bool ok = ::write(fd, h, 54) == 54;
    const u8* p = g_frame + kFrameHeader;
    for (u32 left = bytes; ok && left;) {
        ssize_t n = ::write(fd, p, left);
        if (n <= 0) ok = false;
        else {
            p += n;
            left -= static_cast<u32>(n);
        }
    }
    ::close(fd);
    if (ok) ::rename(tmp.c_str(), path.c_str());
}

std::string escape(const std::u16string& s) {
    std::string out;
    for (char ch : cp_from_utf16(65001, s)) {
        if (ch == '\r') continue;
        if (ch == '\n') out += "\\n";
        else if (ch == '\\') out += "\\\\";
        else out += ch;
    }
    return out;
}


// Tells the desktop's display what else changed: the clipboard and the windows.
struct Outside {
    struct Known {
        bool minimized;
        sstring title;
    };
    u32 clip = 0;
    i32 count = -1;
    bool shell = false;
    std::map<u64, Known> windows;
    void look(std::vector<std::string>& out) {
        if (!ready()) return;
        if (session_has(SLOT_CLIPBOARD) && clipboard_sequence() != clip) {
            clip = clipboard_sequence();
            std::u16string s;
            if (clipboard_text(s) && s.size() < 100000) out.push_back("p " + escape(s));
        }
        i32 n = 0;
        std::map<u64, Known> now;
        for (Window* w = desktop()->first_child(); w; w = w->next()) {
            if (w->visible() && !w->server_proc && w->rect().width() > 1) ++n;
            if (!main_window(w)) continue;
            Known k{(w->style() & WS_MINIMIZE) != 0, w->text};
            auto old = windows.find(w->hwnd);
            if (old == windows.end() || old->second.minimized != k.minimized || old->second.title != k.title) {
                std::u16string title = w->title(), program = str(w->program);
                if (program.starts_with(u"\\??\\")) program.erase(0, 4);
                for (char16_t& ch : title)
                    if (ch < 0x20) ch = u' ';
                out.push_back(numbers('l', {static_cast<i32>(w->hwnd), k.minimized}) + "\t" + cp_from_utf16(65001, program) + "\t" + cp_from_utf16(65001, title));
            }
            now.emplace(w->hwnd, std::move(k));
        }
        for (auto& [h, k] : windows)
            if (!now.contains(h)) out.push_back(numbers('-', {static_cast<i32>(h)}));
        windows = std::move(now);
        if (n != count) {
            count = n;
            out.push_back(numbers('n', {n}));
        }
        if (!shell && shell_shown()) {
            shell = true;
            out.push_back(numbers('h', {1}));
        }
    }
};

// What each connection is told of its own part.
void look_at(Client& c, std::vector<std::string>& out) {
    if (!ready()) return;
    if (c.view) {
        Window* w = window(c.view);
        if (!w || !w->visible()) {
            if (!c.closed) out.push_back("e");
            c.closed = true;
            return;
        }
        const bool minimized = (w->style() & WS_MINIMIZE) != 0;
        if (minimized && !c.minimized) out.push_back("m");
        c.minimized = minimized;
    }
    Rect k, in;
    if (!caret_position(k, &in)) k = in = Rect{};
    if (std::memcmp(&k, &c.caret, sizeof k) != 0 || std::memcmp(&in, &c.caret_in, sizeof in) != 0) {
        c.caret = k;
        c.caret_in = in;
        out.push_back(numbers('i', {k.left, k.top, k.width(), k.height(), in.left, in.top, in.width(), in.height()}));
    }
    if (!session_has(SLOT_INPUT)) return;
    Input& now = input_state();
    if (now.touch && (now.touch != c.touch || now.touch_x != c.touch_x || now.touch_y != c.touch_y)) {
        c.touch = now.touch;
        c.touch_x = now.touch_x;
        c.touch_y = now.touch_y;
        out.push_back(numbers('g', {static_cast<i32>(c.touch), c.touch_x, c.touch_y}));
    }
    if (u32 shape = cursor_shape(now.cursor); shape != c.shape) {
        c.shape = shape;
        out.push_back(numbers('q', {static_cast<i32>(shape)}));
    }
    std::string asked;
    {
        std::lock_guard lk(g_clients_mu);
        std::swap(asked, c.pending);
    }
    if (asked.empty()) return;
    const u64 h = std::strtoull(asked.c_str(), nullptr, 10);
    std::vector<u32> px;
    i32 size = 0;
    if (Window* w = window(h))
        for (u64 icon : {w->icon, w->cls ? w->cls->icon : 0, w->icon_small, w->cls ? w->cls->icon_small : 0})
            if (icon && !size) size = icon_pixels(icon, px);
    if (!size) return;
    std::string line = numbers('o', {static_cast<i32>(h), size}) + " ";
    static const char kHex[] = "0123456789abcdef";
    for (u32 v : px)
        for (int sh = 28; sh >= 0; sh -= 4) line += kHex[v >> sh & 15];
    out.push_back(std::move(line));
}

bool send_frame(Client& c, int memory, i32 w, i32 h);
bool send_memory(Client& c, int memory, const std::string& line);

// "a 1" when Windows begins to play, "a 0" when it stops. With the first one comes the memory (driver/common/sound.hpp).
// "a +": the user wants it louder, and Windows is at its top.
void tell_sound(Client& c) {
    for (int n = c.louder.exchange(0); n > 0; --n) say(c, "a +");
    const int plays = sound_plays();
    if (c.sound == plays) return;
    const std::string line = numbers('a', {plays});
    if (c.sound < 0) send_memory(c, kSoundFd, line);
    else say(c, line);
    c.sound = plays;
}

// What the app has to do about its cameras (nt/camera.hpp). With the first pictures wanted comes the memory for them.
void tell_camera(Client& c) {
    std::string line;
    while (camera_news(c.camera, line))
        if (c.camera.stream && !std::exchange(c.camera.memory, true)) send_memory(c, kCameraFd, line);
        else say(c, line);
}

// Light or dark, and the accent colour (nt/colors.hpp).
void tell_colors(Client& c) {
    const u64 now = display().colors;
    if (std::exchange(c.colors, now) != now) say(c, numbers('t', {static_cast<i32>(now >> 24 & 1), static_cast<i32>(now & 0xFFFFFF)}));
}

// Gives the screen and the views the sizes they are to have.
void arrange(std::vector<std::shared_ptr<Client>>& all) {
    static std::vector<std::shared_ptr<Client>> before;
    if (!ready()) {
        for (auto& c : all)  // nothing has drawn yet
            if (c->known && !c->view && c->fresh) {
                c->fresh = false;
                if (c->w > 0) resize_screen(c->w, c->h);
                g_w = screen_w(), g_h = screen_h();
                send_frame(*c, kFrameFd, g_w, g_h);
            }
        return;
    }
    for (auto& c : before)  // a view that ended: its window is on the desktop again
        if (c->gone && c->view)
            if (Window* w = window(c->view);
                w && std::none_of(all.begin(), all.end(), [&](auto& o) { return o->view == c->view; }))
                set_view(w, 0, 0);
    before = all;
    i32 sw = 0, sh = 0;
    for (auto& c : all) {
        if (!c->known) continue;
        if (!c->view) {
            if (c->hidden || c->w <= 0) continue;
        } else if (Window* w = window(c->view)) {
            // One that cannot be sized may need more.
            const bool fixed = !(w->style() & (WS_THICKFRAME | WS_MINIMIZE));
            const i32 vw = std::min(kScreenMost, std::max(c->w, fixed ? w->rect().width() : 0));
            const i32 vh = std::min(kScreenMost, std::max(c->h, fixed ? w->rect().height() : 0));
            if (vw <= 0 || vh <= 0) continue;
            if (vw != c->frame_w || vh != c->frame_h || !c->frame) {
                if (c->frame) munmap(c->frame, kFrameHeader + size_t(c->frame_w) * c->frame_h * 4);
                if (c->memory >= 0) ::close(c->memory);
                const size_t size = kFrameHeader + size_t(vw) * vh * 4;
                c->memory = static_cast<int>(syscall(SYS_memfd_create, "pocketnt-view", 1 /*MFD_CLOEXEC*/));
                c->frame = nullptr;
                c->frame_w = vw;
                c->frame_h = vh;
                if (c->memory < 0 || ftruncate(c->memory, static_cast<off_t>(size)) != 0) continue;
                void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, c->memory, 0);
                if (p == MAP_FAILED) continue;
                c->frame = static_cast<u8*>(p);
                c->fresh = true;
                set_view(w, vw, vh);
            } else if (!w->view_w) {
                set_view(w, vw, vh);
            }
            sw = std::max(sw, vw);
            sh = std::max(sh, vh);
            continue;
        } else {
            continue;
        }
        sw = std::max(sw, c->w);
        sh = std::max(sh, c->h);
    }
    if (sw > 0 && sh > 0) resize_screen(std::min(sw, kScreenMost), std::min(sh, kScreenMost));
    const bool other = g_w != screen_w() || g_h != screen_h();
    g_w = screen_w(), g_h = screen_h();
    for (auto& c : all) {
        if (!c->known) continue;
        if (!c->view && (c->fresh || other)) send_frame(*c, kFrameFd, g_w, g_h);
        if (c->view && c->fresh && c->frame) send_frame(*c, c->memory, c->frame_w, c->frame_h);
        if (c->fresh || (other && !c->view)) display().dirty = Rect{0, 0, g_w, g_h};
        c->fresh = false;
    }
}

pid_t run_program(const std::string& line, bool service = false);

std::atomic<bool> g_busy{true};  // something was drawn within the last two seconds

bool signalled(const char16_t* event) {
    std::lock_guard lk(wait_mutex());
    ke::Guard g;
    ke::Cell* cell = ke::find_name(event);
    return cell && cell->state;
}

[[noreturn]] void compose_loop(bool write_file) {
    const char* path = write_file ? std::getenv("POCKETNT_SCREEN") : nullptr;
    auto* h = reinterpret_cast<FrameHeader*>(g_frame);
    u64 written = 0, last_drawn = 0;
    pid_t loader = -1, lsass = -1, logon = -1;
    bool unwritten = false;
    Outside outside;
    Client* desk = nullptr;
    u64 front = 0;
    Rect unseen;
    ShmEvent* ev;
    {
        UserGuard g;
        ev = &display().ev;
    }
    if (g_config.phone_boot) display().services = 1;
    for (;;) {
        u32 seen = ev->seq.load();
        Rect dirty;
        std::vector<std::string> lines;
        std::vector<std::shared_ptr<Client>> all = clients();
        std::map<Client*, std::vector<std::string>> own;
        bool seen_by_nobody = false;
        {
            UserGuard g;
            arrange(all);
            std::swap(dirty, display().dirty);
            dirty = intersect(dirty, Rect{0, 0, g_w, g_h});
            // Views first, then the screen: it is not composed while nobody looks.
            for (auto& c : all) {
                if (!c->known) continue;
                if (!c->view && !c->fresh) tell_sound(*c);
                if (!c->view && !c->fresh) tell_camera(*c);
                if (!c->view && !c->fresh) tell_colors(*c);
                Rect part = c->view ? intersect(dirty, Rect{0, 0, c->frame_w, c->frame_h}) : dirty;
                if (c->view && c->frame && !part.empty()) {
                    g_to = {reinterpret_cast<u32*>(c->frame + kFrameHeader), c->frame_w, c->frame_h, c->view};
                    compose(part);
                    own[c.get()].push_back(numbers('d', {part.left, part.top, part.width(), part.height()}));
                }
                look_at(*c, own[c.get()]);
                if (!c->view) {
                    if (c.get() != desk) outside = Outside{};
                    desk = c.get();
                    seen_by_nobody = c->hidden;
                    outside.look(lines);
                    // The user brought a window up that has a view.
                    if (ready()) {
                        Queue* q = find_queue(foreground_thread());
                        Window* w = q && !display().front ? window(q->active) : nullptr;
                        while (w && !main_window(w) && w->owner()) w = w->owner()->top();
                        u64 v = w && main_window(w) ? w->hwnd : 0;
                        if (v != front) lines.push_back(numbers(w && w->view_w ? 'u' : 'w', {static_cast<i32>(v)}));
                        front = v;
                    }
                }
            }
            if (seen_by_nobody && !display().reading) {
                unseen = unite(unseen, dirty);
                dirty = Rect{};
            } else {
                dirty = intersect(unite(dirty, unseen), Rect{0, 0, g_w, g_h});
                unseen = Rect{};
                display().reading = 0;
            }
            g_to = {reinterpret_cast<u32*>(g_frame + kFrameHeader), g_w, g_h, 0};
            if (!dirty.empty() && !display().flips) compose(dirty);
        }
        for (auto& c : all)
            for (auto& l : own[c.get()]) say(*c, l);
        if (!dirty.empty()) {
            h->width = static_cast<u32>(g_w);
            h->height = static_cast<u32>(g_h);
            h->stride = static_cast<u32>(g_w * 4);
            h->frames.fetch_add(1, std::memory_order_release);
            say(numbers('d', {dirty.left, dirty.top, dirty.width(), dirty.height()}));
            unwritten = true;
        }
        for (auto& l : lines) say(l);
        if (display().said) {
            say(std::string("s ") + display().message);
            display().said = 0;
        }
        if (u32 how = display().ending) {
            say(numbers('x', {how == 2}));
            if (path) write_bmp(path);
            ke::end_all();
            _exit(0);
        }
        u64 t = now_ms();
        if (path && unwritten && t - written >= 200) {
            write_bmp(path);
            written = now_ms();
            unwritten = false;
        }
        if (!dirty.empty()) last_drawn = t;
        g_busy = t - last_drawn < 2000;
        if (g_config.phone_boot && display().services == 1) {
            display().services = 2;
            setenv("POCKETNT_ACCOUNTS", "1", 1);
            lsass = run_program("r\t--no-console\t--system\tlsass.exe", true);
            unsetenv("POCKETNT_ACCOUNTS");
        } else if (g_config.phone_boot && display().services == 2) {
            if (!ke::present(lsass)) {  // the databases are there; the rest is wininit's work
                display().accounts = kAccountsReady;
                display().services = 3;
                run_program("r\t--no-console\t--system\twininit.exe", true);
            }
        } else if (display().services == 1) {
            display().services = 2;
            lsass = run_program("r\t--no-console\t--system\tlsass.exe", true);
        } else if (display().services == 2) {
            if (!ke::present(lsass)) {  // it has made its databases (nt/accounts.cpp), or cannot run
                if (display().accounts.exchange(0) != kAccountsMaking) display().accounts = kAccountsReady;
                else lsass = run_program("r\t--no-console\t--system\tlsass.exe", true);
                if (display().accounts == kAccountsReady) display().services = 3;
            } else if (display().accounts != kAccountsMaking && signalled(u"\\SAM_SERVICE_STARTED")) {
                display().services = 3;
                logon = run_program("r\t--no-console\t--system\tpntshell.exe\tlogon", true);
                run_program("r\t--no-console\t--system\tservices.exe", true);
            }
        }
        // Its process ends at once if the services it calls are not there yet.
        if (display().event_log == 1 && display().services == 3 && signalled(u"\\BaseNamedObjects\\SC_AutoStartComplete")) {
            display().event_log = 2;
            run_program("r\t--no-console\t--system\tsc.exe\tstart\tEventLog", true);
        }
        if (logon > 0 && kill(logon, 0) != 0) {
            logon = -1;
            display().accounts = kAccountsReady;
        }
        if (display().theme == 1) {
            display().theme = 2;
            setenv("POCKETNT_THEME_LOADER", "1", 1);
            loader = run_program("r\t--no-console\trundll32.exe\tUXInit.dll,ThemesOnEarlyCreateSession", true);
            unsetenv("POCKETNT_THEME_LOADER");
        } else if (display().theme == 2 && (loader < 0 || kill(loader, 0) != 0)) {
            display().theme = 3;
        }
        // At most about 120 frames a second.
        if (!dirty.empty()) ::usleep(6000);
        ev->wait(seen, display().theme == 2 || display().services == 2 || logon > 0 ? 10 : unwritten && path ? 50 : 250);
    }
}

// ---- input --------------------------------------------------------------------------------

// service: one that does not keep the session alive.
pid_t run_program(const std::string& line, bool service) {
    std::vector<std::string> args = {"pocketnt"};
    args.insert(args.end(), g_args.begin(), g_args.end());
    for (size_t at = line.find('\t'); at != std::string::npos;) {
        size_t next = line.find('\t', at + 1);
        args.push_back(line.substr(at + 1, next == std::string::npos ? next : next - at - 1));
        at = next;
    }
    if (args.size() == g_args.size() + 1) return -1;
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    pid_t pid = budget::fork();
    if (pid) return pid;
    for (int s : {SIGCHLD, SIGPIPE}) signal(s, SIG_DFL);
    int null = ::open("/dev/null", O_RDONLY);
    dup2(null, 0);
    if (service) {
        ::close(kLivenessFd);
        prctl(PR_SET_PDEATHSIG, SIGKILL);  // the host normally ends the services; this is for when it cannot
    }
    execv("/proc/self/exe", argv.data());
    _exit(127);
}

// A key that was held when the last display went out of sight will not be let go of there.
void keys_up_unless_seen() {
    {
        std::lock_guard lk(g_clients_mu);
        for (auto& c : g_clients)
            if (c->known && !c->gone && !c->hidden) return;
    }
    release_keys();
}

// As Windows' own program does it: the apps and services are told and have their time, and at the end "x 0" comes, as whenever
// Windows shuts down. Where no services run there is nobody to tell.
void shut_down() {
    static std::atomic<bool> begun{false};
    if (begun.exchange(true)) return;
    PN_INFO("[system] Windows is to shut down");
    if (display().services != 3 || run_program("r\t--no-console\t--system\tshutdown.exe\t/s\t/f\t/t\t0", true) < 0) end_session(false);
}

void take_line(const std::string& line, Client* from = nullptr) {
    if (line.empty()) return;
    if (line == "X") {
        shut_down();
        return;
    }
    if (line[0] == 'r') {
        run_program(line);
        return;
    }
    if (phone_line(line) || camera_line(line)) return;
    if (line[0] == 'z' || line[0] == 'v') {
        if (!from) {  // for tests
            i32 w = 0, h = 0;
            if (line == "z 0 0") release_keys();
            UserGuard g;
            if (std::sscanf(line.c_str(), "z %d %d", &w, &h) == 2 && w >= 200 && h >= 200) resize_screen(std::min(w, kScreenMost), std::min(h, kScreenMost));
            g_w = screen_w(), g_h = screen_h();
            return;
        }
        unsigned long long hwnd = 0;
        i32 w = 0, h = 0;
        if (line[0] == 'z' ? std::sscanf(line.c_str(), "z %d %d", &w, &h) != 2 : std::sscanf(line.c_str(), "v %llu %d %d", &hwnd, &w, &h) != 3) return;
        {
            std::lock_guard lk(g_clients_mu);
            from->hidden = w <= 0 || h <= 0;
            if (!from->hidden) {
                from->w = std::clamp(w, 200, kScreenMost);
                from->h = std::clamp(h, 200, kScreenMost);
            }
            from->view = hwnd;
            if (!from->known) from->known = from->fresh = true;
        }
        if (from->hidden) keys_up_unless_seen();
        display().ev.notify_all();
        return;
    }
    if (from && line[0] == 'o') {
        std::lock_guard lk(g_clients_mu);
        from->pending = line.substr(1);
        display().ev.notify_all();
        return;
    }
    if (from && line == "k 175 1" && sound_plays() && volume_is_full()) {  // Windows gets it, too, and shows its volume
        ++from->louder;
        display().ev.notify_all();
    }
    if (has_touch_screen() && std::strchr("Tmk", line[0])) {  // needs no windows of ours
        input_line(line);
        return;
    }
    if (!ready()) {
        if (line[0] == 'p') {
            std::lock_guard lk(g_held_mu);
            g_held_clip = line;
        }
        return;
    }
    std::string held;
    {
        std::lock_guard lk(g_held_mu);
        std::swap(held, g_held_clip);
    }
    if (!held.empty() && line[0] != 'p') input_line(held);
    if (line[0] == 'x') {
        UserGuard g;
        if (Window* w = window(std::strtoull(line.c_str() + 1, nullptr, 10))) post_message(w, 0x112 /*WM_SYSCOMMAND*/, 0xF060 /*SC_CLOSE*/, 0);
        return;
    }
    // The input goes where the user is.
    if (from && std::strchr("fkctmwh", line[0])) {
        UserGuard g;
        if (line[0] == 'f') {
            if (Window* w = window(from->view); w && (w->style() & WS_MINIMIZE)) fit_later(w);
            bring_to_front(from->view);
        } else if (display().front != from->view) {
            if (line[0] == 'm' && line.ends_with(" 0")) return;  // a mouse that only passes
            bring_to_front(from->view);
        }
    }
    if (line[0] != 'f') input_line(line);
}

void follow_input_file(std::string p) {
    off_t pos = 0;  // for a plain file: what has been read; it is followed as it grows
    for (;;) {
        int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            ::usleep(200000);
            continue;
        }
        struct stat st {};
        bool plain = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
        if (plain) ::lseek(fd, pos, SEEK_SET);
        std::string line;
        char buf[512];
        ssize_t n;
        while ((n = ::read(fd, buf, sizeof buf)) > 0)
            for (ssize_t i = 0; i < n; ++i) {
                if (plain) ++pos;
                if (buf[i] == '\n') {
                    take_line(line);
                    line.clear();
                } else {
                    line.push_back(buf[i]);
                }
            }
        ::close(fd);
        if (!line.empty()) {
            if (plain) pos -= static_cast<off_t>(line.size());  // its end is still to come
            else take_line(line);
        }
        ::usleep(30000);
    }
}

bool send_frame(Client& c, int memory, i32 w, i32 h) {
    return send_memory(c, memory, numbers('f', {w, h, w * 4, static_cast<i32>(kFrameHeader)}));
}

bool send_memory(Client& c, int memory, const std::string& line) {
    std::string s = line + "\n";
    iovec io{s.data(), s.size()};
    char ctl[CMSG_SPACE(sizeof(int))] = {};
    msghdr m{};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = ctl;
    m.msg_controllen = sizeof ctl;
    cmsghdr* k = CMSG_FIRSTHDR(&m);
    k->cmsg_level = SOL_SOCKET;
    k->cmsg_type = SCM_RIGHTS;
    k->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(k), &memory, sizeof memory);
    if (::sendmsg(c.fd, &m, MSG_NOSIGNAL) == static_cast<ssize_t>(s.size())) return true;
    ::shutdown(c.fd, SHUT_RDWR);  // as say(): without the memory it is no use to it, and it may come again
    return false;
}

void serve(std::shared_ptr<Client> c) {
    std::string line;
    char buf[4096];
    ssize_t k;
    while ((k = ::recv(c->fd, buf, sizeof buf, 0)) > 0)
        for (ssize_t i = 0; i < k; ++i) {
            if (buf[i] == '\n') {
                take_line(line, c.get());
                line.clear();
            } else {
                line.push_back(buf[i]);
            }
        }
    {
        std::lock_guard lk(g_clients_mu);
        c->gone = true;
    }
    keys_up_unless_seen();
    display().ev.notify_all();
}

void accept_all(int listener) {
    for (;;) {
        int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) {
            ::usleep(100000);
            continue;
        }
        ucred who{};
        socklen_t n = sizeof who;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &who, &n) != 0 || who.uid != getuid()) {
            ::close(fd);
            continue;
        }
        auto c = std::make_shared<Client>();
        c->fd = fd;
        {
            std::lock_guard lk(g_clients_mu);
            g_clients.push_back(c);
        }
        std::thread(serve, c).detach();
    }
}

}  // namespace

bool want_services() {
    if (fcntl(kLivenessFd, F_GETFD) < 0) return false;
    u32 none = 0;
    if (display().services.compare_exchange_strong(none, 1)) display().ev.notify_all();
    return true;
}

void want_event_log() {
    u32 none = 0;
    if (display().event_log.compare_exchange_strong(none, 1)) display().ev.notify_all();
}

bool tell_display(const std::string& text) {
    if (text.size() >= sizeof display().message) return false;
    for (int tries = 0; display().said; ++tries) {
        if (tries > 200) return false;
        ::usleep(5000);
    }
    UserGuard g;
    if (display().said) return false;
    std::memcpy(display().message, text.c_str(), text.size() + 1);
    display().said = 1;
    display().ev.notify_all();
    return true;
}

bool end_session(bool restart) {
    u32 none = 0;
    const bool first = display().ending.compare_exchange_strong(none, restart ? 2 : 1);
    display().ev.notify_all();
    return first;
}

bool theme_loader() { return std::getenv("POCKETNT_THEME_LOADER") != nullptr; }

void want_theme() {
    if (fcntl(kLivenessFd, F_GETFD) < 0) return;  // the loader itself, or a service
    for (auto* f : {u"\\SystemRoot\\System32\\UXInit.dll", u"\\SystemRoot\\System32\\rundll32.exe",
                    u"\\SystemRoot\\Resources\\Themes\\aero\\aero.msstyles"}) {
        ResolvedPath rp;
        if (!nt_success(resolve_nt_path(f, rp)) || !rp.exists) return;
    }
    u32 none = 0;
    if (display().theme.compare_exchange_strong(none, 1)) display().ev.notify_all();
    u64 until = now_ms() + 15000;
    while (display().theme != 3 && now_ms() < until) ::usleep(4000);
}

void host_main(int liveness, int liveness_write, int w, int h, const std::string& socket,
               const std::vector<std::string>& kernel_args) {
    signal(SIGPIPE, SIG_IGN);
    reap_children(log_fd());
    signal(SIGINT, SIG_IGN);
    trap_host_init();
    dcomp::host_init();
    navigation_host_init();
    trace_host_init();
    camera_host_init();
    devices::host_init();
    sound_host_init();
    watch_deaths();
    g_w = w;
    g_h = h;
    g_args = kernel_args;
    g_frame = static_cast<u8*>(mmap(nullptr, kFrameSize, PROT_READ | PROT_WRITE, MAP_SHARED, kFrameFd, 0));
    if (g_frame == MAP_FAILED) fatal("cannot map the frame: %s", strerror(errno));
    auto* fh = reinterpret_cast<FrameHeader*>(g_frame);
    fh->magic = 0x46544E50;  // 'PNTF'
    fh->width = static_cast<u32>(w);
    fh->height = static_cast<u32>(h);
    fh->stride = static_cast<u32>(w * 4);
    std::thread([] { keep_time(g_busy); }).detach();
    if (!socket.empty()) {
        // Programs inherit the write end of the liveness pipe; this host stays for the display.
        if (liveness_write != kLivenessFd) {
            dup2(liveness_write, kLivenessFd);
            ::close(liveness_write);
        }
        fcntl(liveness, F_SETFD, FD_CLOEXEC);
        int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        std::strncpy(a.sun_path + 1, socket.c_str(), sizeof a.sun_path - 2);
        socklen_t len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + std::min(socket.size(), sizeof a.sun_path - 2));
        if (s < 0 || ::bind(s, reinterpret_cast<sockaddr*>(&a), len) != 0 || ::listen(s, 4) != 0)
            fatal("session socket %s: %s", socket.c_str(), strerror(errno));
        std::thread(accept_all, s).detach();
        compose_loop(false);
    }
    if (const char* in = std::getenv("POCKETNT_INPUT")) std::thread(follow_input_file, std::string(in)).detach();
    std::thread([liveness, launcher = getppid()] {
        char b;
        while (::read(liveness, &b, 1) < 0 && errno == EINTR) {}
        // The first program and all it started are gone. What the services started for the user
        // stays as long as it shows a window, and has a while to come up with one. On a phone all is started by services.
        for (u64 until = now_ms() + 10000; !g_config.phone_boot && now_ms() < until; ::usleep(100000)) {
            std::vector<u32> left = ke::user_programs();
            if (left.empty() || getppid() != launcher) break;
            UserGuard g;
            for (Window* w = desktop()->first_child(); w; w = w->next())
                if (w->visible() && std::find(left.begin(), left.end(), w->pid) != left.end()) until = now_ms() + 10000;
        }
        ke::end_all();  // the services
        _exit(0);
    }).detach();
    compose_loop(true);
}

}  // namespace pn::win32k
