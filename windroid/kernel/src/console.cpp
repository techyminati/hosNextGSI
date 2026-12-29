#include "console.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <deque>
#include <mutex>

#include "boot.hpp"
#include "log.hpp"
#include "nls.hpp"
#include "nt/condrv.hpp"
#include "registry.hpp"
#include "thread.hpp"
#include "vm.hpp"

namespace pn {

namespace {

// ---- constants -------------------------------------------------------------------------------

constexpr u32 IOCTL_CONDRV_ISSUE_USER_IO = 0x500016;
constexpr u32 IOCTL_CONDRV_GET_SERVER_PID = 0x500023;

constexpr u32 ENABLE_PROCESSED_INPUT = 0x1, ENABLE_LINE_INPUT = 0x2, ENABLE_ECHO_INPUT = 0x4;
constexpr u32 ENABLE_PROCESSED_OUTPUT = 0x1, ENABLE_WRAP_AT_EOL_OUTPUT = 0x2, ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x4;

constexpr u32 LEFT_CTRL_PRESSED = 0x8, SHIFT_PRESSED = 0x10, ENHANCED_KEY = 0x100;

// Console API numbers: layer << 24 | index.
enum Api : u32 {
    GetCP = 0x01000000, GetMode, SetMode, GetNumberOfInputEvents, GetConsoleInput, ReadConsole, WriteConsole,
    NotifyLastClose, GetLangId, MapBitmap,
    FillConsoleOutput = 0x02000000, GenerateCtrlEvent, SetActiveScreenBuffer, FlushInputBuffer, SetCP,
    GetCursorInfo, SetCursorInfo, GetScreenBufferInfo, SetScreenBufferInfo, SetScreenBufferSize,
    SetCursorPosition, GetLargestWindowSize, ScrollScreenBuffer, SetTextAttribute, SetWindowInfo,
    ReadConsoleOutputString, WriteConsoleInput, WriteConsoleOutput, WriteConsoleOutputString,
    ReadConsoleOutput, GetTitle, SetTitle,
};

struct Cell {
    char16_t ch = u' ';
    u16 attr = 7;
};

struct InputRecord {  // KEY_EVENT_RECORD as an INPUT_RECORD
    u16 vk = 0, scan = 0;
    char16_t ch = 0;
    u32 state = 0;
    bool down = true;
};

// FillConsoleOutput and Read/WriteConsoleOutputString element types.
constexpr u32 kAscii = 1, kUnicode = 2, kAttribute = 3;  // 4, "false Unicode", is treated as Unicode

// ---- the console ---------------------------------------------------------------------------

struct Host {
    std::recursive_mutex mu;
    int in_fd = 0, out_fd = 1;
    bool in_tty = false, out_tty = false;
    u32 in_cp = 437, out_cp = 437;
    u32 in_mode = 0x1F7, out_mode = ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT;
    int w = 80, h = 25;
    std::vector<Cell> grid;
    int cx = 0, cy = 0;
    u16 attr = 7;
    u16 emitted_attr = 7;
    u32 cursor_size = 25;
    bool cursor_visible = true;
    std::u16string title = u"PocketNT", original_title = u"PocketNT";
    std::deque<InputRecord> input;
    std::u16string pending_line;   // cooked input not yet handed out
    std::string pending_bytes;     // raw terminal bytes not yet parsed
    std::string out_partial;       // an incomplete multibyte character from WriteFile
    termios saved{};
    bool saved_ok = false;
    bool raw = false;

    Cell& at(int x, int y) { return grid[static_cast<size_t>(y) * w + x]; }
};

Host& host() {
    static Host h;
    return h;
}

bool g_enabled = false;
bool g_forced = false;
std::atomic<bool> g_interrupt{false};
std::atomic<int64_t> g_last_interrupt{0};

void out(const std::string& s) {
    Host& c = host();
    size_t off = 0;
    while (off < s.size()) {
        ssize_t n = ::write(c.out_fd, s.data() + off, s.size() - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return;
        }
        off += static_cast<size_t>(n);
    }
}

// East Asian wide characters take two cells, as in a CJK console.
int width_of(char16_t ch) {
    if (ch >= 0x1100 && (ch <= 0x115F || ch == 0x2329 || ch == 0x232A || (ch >= 0x2E80 && ch <= 0xA4CF && ch != 0x303F) ||
                         (ch >= 0xAC00 && ch <= 0xD7A3) || (ch >= 0xF900 && ch <= 0xFAFF) ||
                         (ch >= 0xFE30 && ch <= 0xFE4F) || (ch >= 0xFF00 && ch <= 0xFF60) ||
                         (ch >= 0xFFE0 && ch <= 0xFFE6)))
        return 2;
    return 1;
}

std::string sgr(u16 a) {
    // Windows colors are BGR bits plus intensity; ANSI colors are RGB bits.
    auto ansi = [](int v) { return ((v & 4) ? 1 : 0) | ((v & 2) ? 2 : 0) | ((v & 1) ? 4 : 0); };
    int fg = a & 0xF, bg = (a >> 4) & 0xF;
    char b[48];
    std::snprintf(b, sizeof(b), "\x1b[0;%d;%dm", (fg & 8 ? 90 : 30) + ansi(fg), (bg & 8 ? 100 : 40) + ansi(bg));
    return b;
}

void emit_attr(std::string& s, u16 a) {
    Host& c = host();
    if (a == c.emitted_attr) return;
    s += a == 7 ? std::string("\x1b[0m") : sgr(a);
    c.emitted_attr = a;
}

std::string cup(int x, int y) {
    char b[32];
    std::snprintf(b, sizeof(b), "\x1b[%d;%dH", y + 1, x + 1);
    return b;
}

void scroll_up() {
    Host& c = host();
    std::memmove(c.grid.data(), c.grid.data() + c.w, sizeof(Cell) * c.w * (c.h - 1));
    for (int x = 0; x < c.w; ++x) c.at(x, c.h - 1) = Cell{u' ', c.attr};
}

void newline(std::string& s, bool emit) {
    Host& c = host();
    c.cx = 0;
    if (++c.cy >= c.h) {
        c.cy = c.h - 1;
        scroll_up();
    }
    // A bare LF: the tty's output processing adds the CR, and Windows text already has one.
    if (emit) s += "\n";
}

// Redraws rows [y0, y1] from the grid, then puts the terminal cursor back.
void repaint(int y0, int y1) {
    Host& c = host();
    if (!c.out_tty && !g_forced) return;
    std::string s;
    for (int y = std::max(0, y0); y <= std::min(c.h - 1, y1); ++y) {
        s += cup(0, y);
        // Trailing blanks in one attribute become an erase to the end of the line.
        int end = c.w;
        u16 tail = c.at(c.w - 1, y).attr;
        while (end > 0 && (c.at(end - 1, y).ch == u' ' || c.at(end - 1, y).ch < 0x20) && c.at(end - 1, y).attr == tail &&
               c.at(end - 1, y).ch != 0)
            --end;
        std::u16string row;
        for (int x = 0; x < end; ++x) {
            Cell& cell = c.at(x, y);
            if (cell.ch == 0) continue;  // the right half of a wide character
            if (cell.attr != c.emitted_attr) {
                s += cp_from_utf16(65001, row);
                row.clear();
                emit_attr(s, cell.attr);
            }
            row += cell.ch < 0x20 ? u' ' : cell.ch;
        }
        s += cp_from_utf16(65001, row);
        if (end < c.w) {
            emit_attr(s, tail);
            s += "\x1b[K";
        }
    }
    emit_attr(s, c.attr);
    s += cup(c.cx, c.cy);
    out(s);
}

// Writes text at the cursor as WriteConsole does. emit=false only updates the grid
// (for text the terminal itself already showed, such as echoed input).
void write_text(const std::u16string& text, bool emit) {
    Host& c = host();
    std::string s;
    bool vt = c.out_mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    bool processed = c.out_mode & ENABLE_PROCESSED_OUTPUT;
    std::u16string run;
    auto flush = [&] {
        if (!run.empty() && emit) s += cp_from_utf16(65001, run);
        run.clear();
    };
    for (size_t i = 0; i < text.size(); ++i) {
        char16_t ch = text[i];
        if (vt && ch == 0x1B) {
            // Pass an escape sequence through whole; it does not move our idea of the cursor.
            flush();
            size_t j = i + 1;
            if (j < text.size() && text[j] == u'[') {
                ++j;
                while (j < text.size() && !(text[j] >= 0x40 && text[j] <= 0x7E)) ++j;
            } else if (j < text.size() && text[j] == u']') {
                while (j < text.size() && text[j] != 7 && !(text[j] == 0x1B && j + 1 < text.size() && text[j + 1] == u'\\')) ++j;
                if (j < text.size() && text[j] == 0x1B) ++j;
            }
            std::u16string seq = text.substr(i, j - i + 1);
            if (emit) s += cp_from_utf16(65001, seq);
            // Track the common ones that move the cursor or clear the screen.
            if (seq == u"\x1b[H" || seq == u"\x1b[1;1H") c.cx = c.cy = 0;
            if (seq == u"\x1b[2J") for (auto& cell : c.grid) cell = Cell{u' ', c.attr};
            i = j;
            continue;
        }
        if (processed && ch < 0x20) {
            flush();
            switch (ch) {
                case u'\r': c.cx = 0; if (emit) s += '\r'; continue;
                case u'\n': newline(s, emit); continue;
                case u'\b': if (c.cx > 0) { --c.cx; if (emit) s += '\b'; } continue;
                case u'\t': {
                    int n = 8 - (c.cx % 8);
                    for (int k = 0; k < n && c.cx < c.w; ++k) {
                        c.at(c.cx++, c.cy) = Cell{u' ', c.attr};
                        if (emit) s += ' ';
                    }
                    if (c.cx >= c.w) newline(s, emit);
                    continue;
                }
                case 7: if (emit) s += '\a'; continue;
                default: break;
            }
        }
        int wd = width_of(ch);
        if (c.cx + wd > c.w) {
            flush();
            newline(s, emit);
        }
        if (run.empty()) {
            if (emit) emit_attr(s, c.attr);
        }
        c.at(c.cx, c.cy) = Cell{ch, c.attr};
        if (wd == 2 && c.cx + 1 < c.w) c.at(c.cx + 1, c.cy) = Cell{0, c.attr};
        c.cx += wd;
        run += ch;
        if (c.cx >= c.w && (c.out_mode & ENABLE_WRAP_AT_EOL_OUTPUT)) {
            flush();
            newline(s, emit);
        }
    }
    flush();
    if (emit && !s.empty()) out(s);
}

// ---- terminal input ----------------------------------------------------------------------------

void set_raw(bool raw, bool echo) {
    Host& c = host();
    if (!c.in_tty || !c.saved_ok) return;
    termios t = c.saved;
    if (raw) {
        t.c_lflag &= ~(ICANON | ECHO | IEXTEN);
        t.c_iflag &= ~(ICRNL | IXON);
        t.c_cc[VMIN] = 1;
        t.c_cc[VTIME] = 0;
    } else if (!echo) {
        t.c_lflag &= ~ECHO;
    }
    tcsetattr(c.in_fd, TCSANOW, &t);
    c.raw = raw;
}

bool input_ready(int timeout_ms) {
    pollfd p{host().in_fd, POLLIN, 0};
    return poll(&p, 1, timeout_ms) > 0;
}

// Reads what the terminal has (blocking for at least one byte when wait).
bool fill_bytes(bool wait) {
    Host& c = host();
    if (!wait && !input_ready(0)) return false;
    char buf[256];
    for (;;) {
        ssize_t n = ::read(c.in_fd, buf, sizeof(buf));
        if (n > 0) {
            c.pending_bytes.append(buf, static_cast<size_t>(n));
            return true;
        }
        if (n < 0 && errno == EINTR && !g_interrupt) continue;
        return false;
    }
}

void push_key(u16 vk, char16_t ch, u32 state) {
    Host& c = host();
    c.input.push_back({vk, 0, ch, state, true});
    c.input.push_back({vk, 0, ch, state, false});
}

// Turns raw terminal bytes into key events: UTF-8 text, control keys and VT key sequences.
void parse_keys() {
    Host& c = host();
    std::string& b = c.pending_bytes;
    size_t i = 0;
    while (i < b.size()) {
        unsigned char ch = static_cast<unsigned char>(b[i]);
        if (ch == 0x1B) {
            if (i + 1 >= b.size()) {
                // A lone Escape, unless more bytes follow at once.
                if (input_ready(20)) {
                    fill_bytes(false);
                    continue;
                }
                push_key(0x1B, 0x1B, 0);
                ++i;
                continue;
            }
            if (b[i + 1] == '[' || b[i + 1] == 'O') {
                size_t j = i + 2;
                while (j < b.size() && !(b[j] >= 0x40 && b[j] <= 0x7E)) ++j;
                if (j >= b.size()) break;  // incomplete
                std::string seq = b.substr(i + 2, j - i - 2);
                char fin = b[j];
                u16 vk = 0;
                switch (fin) {
                    case 'A': vk = 0x26; break;
                    case 'B': vk = 0x28; break;
                    case 'C': vk = 0x27; break;
                    case 'D': vk = 0x25; break;
                    case 'H': vk = 0x24; break;
                    case 'F': vk = 0x23; break;
                    case 'P': vk = 0x70; break;
                    case 'Q': vk = 0x71; break;
                    case 'R': vk = 0x72; break;
                    case 'S': vk = 0x73; break;
                    case '~': {
                        int n = std::atoi(seq.c_str());
                        static const struct { int n; u16 vk; } map[] = {
                            {1, 0x24}, {2, 0x2D}, {3, 0x2E}, {4, 0x23}, {5, 0x21}, {6, 0x22}, {15, 0x74}, {17, 0x75},
                            {18, 0x76}, {19, 0x77}, {20, 0x78}, {21, 0x79}, {23, 0x7A}, {24, 0x7B}};
                        for (auto& m : map)
                            if (m.n == n) vk = m.vk;
                        break;
                    }
                }
                if (vk) push_key(vk, 0, ENHANCED_KEY);
                i = j + 1;
                continue;
            }
            // Alt+key arrives as ESC key.
            push_key(0x1B, 0x1B, 0);
            ++i;
            continue;
        }
        if (ch == '\r' || ch == '\n') { push_key(0x0D, u'\r', 0); ++i; continue; }
        if (ch == 0x7F || ch == 0x08) { push_key(0x08, 0x08, 0); ++i; continue; }
        if (ch == '\t') { push_key(0x09, u'\t', 0); ++i; continue; }
        if (ch < 0x20) { push_key(static_cast<u16>('A' + ch - 1), ch, LEFT_CTRL_PRESSED); ++i; continue; }
        size_t n = cp_char_len(65001, reinterpret_cast<const unsigned char*>(b.data() + i), b.size() - i);
        if (i + n > b.size()) break;
        std::u16string u = widen(b.substr(i, n));
        for (char16_t uc : u) {
            u16 vk = 0;
            u32 st = 0;
            if (uc >= u'a' && uc <= u'z') vk = static_cast<u16>(uc - 32);
            else if (uc >= u'A' && uc <= u'Z') { vk = uc; st = SHIFT_PRESSED; }
            else if (uc >= u'0' && uc <= u'9') vk = uc;
            else if (uc == u' ') vk = 0x20;
            push_key(vk, uc, st);
        }
        i += n;
    }
    b.erase(0, i);
}

// A line of cooked input, "\r\n" terminated, or empty at end of input.
std::u16string read_line(bool echo) {
    Host& c = host();
    set_raw(false, echo);
    std::string line;
    for (;;) {
        size_t nl = c.pending_bytes.find('\n');
        if (nl != std::string::npos) {
            line = c.pending_bytes.substr(0, nl);
            c.pending_bytes.erase(0, nl + 1);
            break;
        }
        g_interrupt = false;
        if (!fill_bytes(true)) {
            if (g_interrupt) {  // Ctrl+C: the line is abandoned
                g_interrupt = false;
                c.pending_bytes.clear();
                // The terminal already echoed ^C; finish the line.
                if (c.in_tty && echo) {
                    write_text(u"^C", false);
                    write_text(u"\r\n", true);
                } else {
                    write_text(u"^C\r\n", true);
                }
                return u"\r\n";
            }
            line = c.pending_bytes;  // end of input
            c.pending_bytes.clear();
            if (line.empty()) return u"";
            break;
        }
    }
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::u16string u = widen(line);
    // The terminal echoed the line and the newline; mirror that in the grid.
    if (echo && c.in_tty) write_text(u + u"\r\n", false);
    else if (echo) write_text(u + u"\r\n", true);
    return u + u"\r\n";
}

void on_sigint(int) {
    g_interrupt = true;
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now = ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    // Twice within a second while nothing reads the console ends the process, like an unhandled Ctrl+C.
    if (now - g_last_interrupt < 1000) {
        console_shutdown();
        _exit(0xC000013A & 0xFF);
    }
    g_last_interrupt = now;
}

// ---- message plumbing ----------------------------------------------------------------------

struct Msg {
    u32 api = 0;
    std::vector<u8> desc;
    std::vector<std::pair<u64, u64>> in, out;  // extra data buffers: {address, size}
    u64 out_data_written = 0;

    template <typename T>
    T get(size_t off) const {
        T v{};
        if (off + sizeof(T) <= desc.size()) std::memcpy(&v, desc.data() + off, sizeof(T));
        return v;
    }
    template <typename T>
    void set(size_t off, T v) {
        if (off + sizeof(T) <= desc.size()) std::memcpy(desc.data() + off, &v, sizeof(T));
    }
    std::string in_bytes(size_t i) const {
        if (i >= in.size()) return {};
        return std::string(gp<char>(in[i].first), in[i].second);
    }
    void put_out(size_t i, const void* p, size_t n) {
        if (i >= out.size()) return;
        n = std::min<size_t>(n, out[i].second);
        std::memcpy(gp<void>(out[i].first), p, n);
        if (i == 0) out_data_written = n;
    }
};

u16 lo16(u32 v) { return static_cast<u16>(v & 0xFFFF); }

std::string to_out_cp(const std::u16string& s, bool unicode, u32 cp) {
    if (unicode) return std::string(reinterpret_cast<const char*>(s.data()), s.size() * 2);
    return cp_from_utf16(cp, s);
}

std::u16string from_in(const std::string& bytes, bool unicode, u32 cp) {
    if (unicode) return std::u16string(reinterpret_cast<const char16_t*>(bytes.data()), bytes.size() / 2);
    return cp_to_utf16(cp, bytes);
}

void write_record(u8* p, const InputRecord& r, bool unicode, u32 cp) {
    std::memset(p, 0, 20);
    *reinterpret_cast<u16*>(p) = 1;  // KEY_EVENT
    *reinterpret_cast<u32*>(p + 4) = r.down;
    *reinterpret_cast<u16*>(p + 8) = 1;
    *reinterpret_cast<u16*>(p + 10) = r.vk;
    *reinterpret_cast<u16*>(p + 12) = r.scan;
    if (unicode) {
        *reinterpret_cast<u16*>(p + 14) = r.ch;
    } else {
        std::string b = cp_from_utf16(cp, std::u16string(1, r.ch));
        p[14] = b.empty() ? 0 : static_cast<u8>(b[0]);
    }
    *reinterpret_cast<u32*>(p + 16) = r.state;
}

NTSTATUS dispatch(File& target, Msg& m) {
    Host& c = host();
    std::lock_guard lk(c.mu);
    bool is_input = target.part == static_cast<u8>(ConKind::Input) || target.part == static_cast<u8>(ConKind::CurrentIn);
    switch (m.api) {
        case GetCP:  // {CodePage, Output}
            m.set<u32>(0, m.get<u8>(4) ? c.out_cp : c.in_cp);
            return st::SUCCESS;
        case SetCP:
            if (m.get<u8>(4)) c.out_cp = m.get<u32>(0);
            else c.in_cp = m.get<u32>(0);
            return st::SUCCESS;
        case GetMode:
            m.set<u32>(0, is_input ? c.in_mode : c.out_mode);
            return st::SUCCESS;
        case SetMode:
            if (is_input) c.in_mode = m.get<u32>(0);
            else c.out_mode = m.get<u32>(0);
            return st::SUCCESS;
        case GetLangId:
            m.set<u16>(0, static_cast<u16>(g_config.lcid));
            return st::SUCCESS;
        case GetNumberOfInputEvents: {
            if (c.in_tty) {
                set_raw(true, false);
                if (fill_bytes(false)) parse_keys();
            }
            m.set<u32>(0, static_cast<u32>(c.input.size()));
            return st::SUCCESS;
        }
        case GetConsoleInput: {  // {NumRecords, Flags (1 no remove, 2 no wait), Unicode}
            u16 flags = m.get<u16>(4);
            bool unicode = m.get<u8>(6);
            u32 cap = m.out.empty() ? 0 : static_cast<u32>(m.out[0].second / 20);
            set_raw(true, false);
            while (c.input.empty()) {
                if (!c.pending_bytes.empty()) parse_keys();
                if (!c.input.empty()) break;
                if (flags & 2) {
                    if (!fill_bytes(false)) break;
                } else if (!fill_bytes(true)) {
                    break;
                }
                parse_keys();
            }
            u32 n = std::min<u32>(cap, static_cast<u32>(c.input.size()));
            std::vector<u8> buf(static_cast<size_t>(n) * 20);
            for (u32 i = 0; i < n; ++i) write_record(buf.data() + 20 * i, c.input[i], unicode, c.in_cp);
            m.put_out(0, buf.data(), buf.size());
            if (!(flags & 1)) c.input.erase(c.input.begin(), c.input.begin() + n);
            m.set<u32>(0, n);
            return st::SUCCESS;
        }
        case WriteConsoleInput: {  // {NumRecords, Unicode, Append}
            std::string b = m.in_bytes(0);
            bool unicode = m.get<u8>(4);
            if (!m.get<u8>(5)) c.input.clear();
            for (size_t i = 0; i + 20 <= b.size(); i += 20) {
                const u8* p = reinterpret_cast<const u8*>(b.data() + i);
                if (*reinterpret_cast<const u16*>(p) != 1) continue;
                InputRecord r;
                r.down = *reinterpret_cast<const u32*>(p + 4);
                r.vk = *reinterpret_cast<const u16*>(p + 10);
                r.ch = unicode ? *reinterpret_cast<const u16*>(p + 14) : p[14];
                r.state = *reinterpret_cast<const u32*>(p + 16);
                c.input.push_back(r);
            }
            m.set<u32>(0, static_cast<u32>(b.size() / 20));
            return st::SUCCESS;
        }
        case ReadConsole: {
            // {Unicode (u8), ProcessControlZ (u8), ExeNameLength (u16), InitialNumBytes, CtrlWakeupMask,
            //  ControlKeyState, NumBytes}
            bool unicode = m.get<u8>(0);
            u32 cap = m.out.empty() ? 0 : static_cast<u32>(m.out[0].second);
            std::u16string text;
            if (!c.pending_line.empty()) {
                text = c.pending_line;
            } else if (c.in_mode & ENABLE_LINE_INPUT) {
                text = read_line(c.in_mode & ENABLE_ECHO_INPUT);
            } else {
                // Character input: whatever keys are there, at least one.
                set_raw(true, false);
                while (c.input.empty()) {
                    if (c.pending_bytes.empty() && !fill_bytes(true)) break;
                    parse_keys();
                }
                while (!c.input.empty()) {
                    InputRecord r = c.input.front();
                    c.input.pop_front();
                    if (r.down && r.ch) text += r.ch;
                }
                if (c.in_mode & ENABLE_ECHO_INPUT) write_text(text, true);
            }
            // Hand out what fits; keep the rest for the next read.
            std::string bytes;
            size_t take = text.size();
            for (;;) {
                bytes = to_out_cp(text.substr(0, take), unicode, c.in_cp);
                if (bytes.size() <= cap || take == 0) break;
                --take;
            }
            c.pending_line = text.substr(take);
            m.put_out(0, bytes.data(), bytes.size());
            m.set<u32>(16, static_cast<u32>(bytes.size()));
            return st::SUCCESS;
        }
        case WriteConsole: {  // {NumBytes, Unicode}
            bool unicode = m.get<u8>(4);
            std::string b;
            for (size_t i = 0; i < m.in.size(); ++i) b += m.in_bytes(i);
            write_text(from_in(b, unicode, c.out_cp), true);
            m.set<u32>(0, static_cast<u32>(b.size()));
            return st::SUCCESS;
        }
        case NotifyLastClose:
        case MapBitmap:
        case SetActiveScreenBuffer:
        case GenerateCtrlEvent:
            return st::SUCCESS;
        case FlushInputBuffer:
            c.input.clear();
            c.pending_line.clear();
            if (c.in_tty) tcflush(c.in_fd, TCIFLUSH);
            c.pending_bytes.clear();
            return st::SUCCESS;
        case GetCursorInfo:  // {CursorSize, Visible}
            m.set<u32>(0, c.cursor_size);
            m.set<u8>(4, c.cursor_visible);
            return st::SUCCESS;
        case SetCursorInfo:
            c.cursor_size = m.get<u32>(0);
            c.cursor_visible = m.get<u8>(4);
            out(c.cursor_visible ? "\x1b[?25h" : "\x1b[?25l");
            return st::SUCCESS;
        case GetScreenBufferInfo: {
            // {Size, CursorPosition, ScrollPosition, Attributes, CurrentWindowSize, MaximumWindowSize,
            //  PopupAttributes, FullscreenSupported, ColorTable[16]}
            auto coord = [](int x, int y) { return static_cast<u32>(lo16(x)) | (static_cast<u32>(lo16(y)) << 16); };
            m.set<u32>(0x00, coord(c.w, c.h));
            m.set<u32>(0x04, coord(c.cx, c.cy));
            m.set<u32>(0x08, 0);
            m.set<u16>(0x0C, c.attr);
            m.set<u32>(0x0E, coord(c.w, c.h));
            m.set<u32>(0x12, coord(c.w, c.h));
            m.set<u16>(0x16, 0xF5);
            m.set<u8>(0x18, 0);
            static const u32 colors[16] = {0x0C0C0C, 0xDA3700, 0x0EA113, 0xDD963A, 0x1F0FC5, 0x981788, 0x009CC1, 0xCCCCCC,
                                           0x767676, 0xFF783B, 0x0CC616, 0xD6D661, 0x5648E7, 0x9E00B4, 0xA5F1F9, 0xF2F2F2};
            for (int i = 0; i < 16; ++i) m.set<u32>(0x1C + 4 * i, colors[i]);
            return st::SUCCESS;
        }
        case SetScreenBufferInfo:
            c.attr = m.get<u16>(0x0C);
            return st::SUCCESS;
        case SetScreenBufferSize:
        case SetWindowInfo:
            return st::SUCCESS;  // the terminal decides its size
        case GetLargestWindowSize:
            m.set<u32>(0, static_cast<u32>(lo16(c.w)) | (static_cast<u32>(lo16(c.h)) << 16));
            return st::SUCCESS;
        case SetCursorPosition: {
            int x = static_cast<int16_t>(m.get<u16>(0)), y = static_cast<int16_t>(m.get<u16>(2));
            if (x < 0 || y < 0 || x >= c.w || y >= c.h) return st::INVALID_PARAMETER;
            c.cx = x;
            c.cy = y;
            out(cup(x, y));
            return st::SUCCESS;
        }
        case SetTextAttribute:
            c.attr = m.get<u16>(0);
            return st::SUCCESS;
        case FillConsoleOutput: {  // {WriteCoord, ElementType, Element, Length}
            int x = static_cast<int16_t>(m.get<u16>(0)), y = static_cast<int16_t>(m.get<u16>(2));
            u32 type = m.get<u32>(4);
            u16 elem = m.get<u16>(8);
            u32 len = m.get<u32>(12);
            if (x < 0 || y < 0 || x >= c.w || y >= c.h) return st::INVALID_PARAMETER;
            char16_t ch = type == kAscii ? cp_to_utf16(c.out_cp, std::string(1, static_cast<char>(elem)))[0] : elem;
            u32 done = 0;
            int y0 = y;
            for (; done < len && y < c.h; ++done) {
                Cell& cell = c.at(x, y);
                if (type == kAttribute) cell.attr = elem;
                else cell.ch = ch;
                if (++x >= c.w) { x = 0; ++y; }
            }
            m.set<u32>(12, done);
            repaint(y0, y);
            return st::SUCCESS;
        }
        case ScrollScreenBuffer: {
            // {ScrollRectangle, ClipRectangle, Clip, Unicode, DestinationOrigin, Fill {Char, Attributes}}
            auto rect = [&](size_t off, int& l, int& t, int& r, int& b) {
                l = static_cast<int16_t>(m.get<u16>(off));
                t = static_cast<int16_t>(m.get<u16>(off + 2));
                r = static_cast<int16_t>(m.get<u16>(off + 4));
                b = static_cast<int16_t>(m.get<u16>(off + 6));
            };
            int l, t, r, b, cl, ct, cr, cb;
            rect(0, l, t, r, b);
            rect(8, cl, ct, cr, cb);
            if (!m.get<u8>(16)) { cl = 0; ct = 0; cr = c.w - 1; cb = c.h - 1; }
            int dx = static_cast<int16_t>(m.get<u16>(18)), dy = static_cast<int16_t>(m.get<u16>(20));
            bool unicode = m.get<u8>(17);
            u16 fch = m.get<u16>(22), fattr = m.get<u16>(24);
            Cell fill{unicode ? static_cast<char16_t>(fch) : cp_to_utf16(c.out_cp, std::string(1, static_cast<char>(fch)))[0], fattr};
            l = std::max(l, 0); t = std::max(t, 0); r = std::min(r, c.w - 1); b = std::min(b, c.h - 1);
            std::vector<Cell> src(c.grid);
            auto inside_clip = [&](int x, int y) { return x >= cl && x <= cr && y >= ct && y <= cb && x >= 0 && y >= 0 && x < c.w && y < c.h; };
            for (int y = t; y <= b; ++y)
                for (int x = l; x <= r; ++x)
                    if (inside_clip(x, y)) c.at(x, y) = fill;
            for (int y = t; y <= b; ++y)
                for (int x = l; x <= r; ++x) {
                    int nx = dx + (x - l), ny = dy + (y - t);
                    if (inside_clip(nx, ny)) c.at(nx, ny) = src[static_cast<size_t>(y) * c.w + x];
                }
            repaint(std::min(t, dy), std::max(b, dy + (b - t)));
            return st::SUCCESS;
        }
        case WriteConsoleOutput: {  // {CharRegion, Unicode}: CHAR_INFO cells in, region written out
            int l = static_cast<int16_t>(m.get<u16>(0)), t = static_cast<int16_t>(m.get<u16>(2));
            int r = static_cast<int16_t>(m.get<u16>(4)), b = static_cast<int16_t>(m.get<u16>(6));
            bool unicode = m.get<u8>(8);
            std::string data = m.in_bytes(0);
            int cols = r - l + 1;
            size_t k = 0;
            for (int y = t; y <= b; ++y)
                for (int x = l; x <= l + cols - 1; ++x, ++k) {
                    if ((k + 1) * 4 > data.size()) break;
                    if (x < 0 || y < 0 || x >= c.w || y >= c.h) continue;
                    u16 ch = *reinterpret_cast<const u16*>(data.data() + 4 * k);
                    u16 a = *reinterpret_cast<const u16*>(data.data() + 4 * k + 2);
                    c.at(x, y) = Cell{unicode ? static_cast<char16_t>(ch) : cp_to_utf16(c.out_cp, std::string(1, static_cast<char>(ch)))[0], a};
                }
            repaint(t, b);
            return st::SUCCESS;
        }
        case ReadConsoleOutput: {
            int l = static_cast<int16_t>(m.get<u16>(0)), t = static_cast<int16_t>(m.get<u16>(2));
            int r = static_cast<int16_t>(m.get<u16>(4)), b = static_cast<int16_t>(m.get<u16>(6));
            bool unicode = m.get<u8>(8);
            std::vector<u8> buf;
            for (int y = t; y <= b; ++y)
                for (int x = l; x <= r; ++x) {
                    Cell cell = (x >= 0 && y >= 0 && x < c.w && y < c.h) ? c.at(x, y) : Cell{};
                    u16 ch = cell.ch ? cell.ch : u' ';
                    if (!unicode) {
                        std::string s = cp_from_utf16(c.out_cp, std::u16string(1, ch));
                        ch = s.empty() ? ' ' : static_cast<u8>(s[0]);
                    }
                    buf.insert(buf.end(), reinterpret_cast<u8*>(&ch), reinterpret_cast<u8*>(&ch) + 2);
                    buf.insert(buf.end(), reinterpret_cast<u8*>(&cell.attr), reinterpret_cast<u8*>(&cell.attr) + 2);
                }
            m.put_out(0, buf.data(), buf.size());
            return st::SUCCESS;
        }
        case WriteConsoleOutputString:  // {WriteCoord, StringType, NumRecords}
        case ReadConsoleOutputString: {
            int x = static_cast<int16_t>(m.get<u16>(0)), y = static_cast<int16_t>(m.get<u16>(2));
            u32 type = m.get<u32>(4);
            if (x < 0 || y < 0 || x >= c.w || y >= c.h) return st::INVALID_PARAMETER;
            int y0 = y;
            if (m.api == WriteConsoleOutputString) {
                std::string data = m.in_bytes(0);
                std::u16string chars;
                if (type == kAscii) chars = cp_to_utf16(c.out_cp, data);
                else chars.assign(reinterpret_cast<const char16_t*>(data.data()), data.size() / 2);
                u32 n = 0;
                for (char16_t v : chars) {
                    if (y >= c.h) break;
                    if (type == kAttribute) c.at(x, y).attr = v;
                    else c.at(x, y).ch = v;
                    ++n;
                    if (++x >= c.w) { x = 0; ++y; }
                }
                m.set<u32>(8, n);
                repaint(y0, y);
            } else {
                u32 want = m.get<u32>(8);
                std::u16string chars;
                for (u32 n = 0; n < want && y < c.h; ++n) {
                    Cell& cell = c.at(x, y);
                    chars += type == kAttribute ? static_cast<char16_t>(cell.attr) : (cell.ch ? cell.ch : u' ');
                    if (++x >= c.w) { x = 0; ++y; }
                }
                std::string bytes = type == kAscii ? cp_from_utf16(c.out_cp, chars)
                                              : std::string(reinterpret_cast<const char*>(chars.data()), chars.size() * 2);
                m.put_out(0, bytes.data(), bytes.size());
                m.set<u32>(8, static_cast<u32>(chars.size()));
            }
            return st::SUCCESS;
        }
        case GetTitle: {  // {TitleLength, Unicode, Original}
            bool unicode = m.get<u8>(4);
            const std::u16string& t = m.get<u8>(5) ? c.original_title : c.title;
            std::string b = to_out_cp(t, unicode, c.out_cp);
            u32 cap = m.out.empty() ? 0 : static_cast<u32>(m.out[0].second);
            std::string z = b;
            z.append(unicode ? 2 : 1, '\0');
            m.put_out(0, z.data(), std::min<size_t>(z.size(), cap));
            m.set<u32>(0, static_cast<u32>(unicode ? t.size() : b.size()));
            return st::SUCCESS;
        }
        case SetTitle: {  // {Unicode}
            bool unicode = m.get<u8>(0);
            c.title = from_in(m.in_bytes(0), unicode, c.out_cp);
            while (!c.title.empty() && c.title.back() == 0) c.title.pop_back();
            if (c.out_tty) out("\x1b]0;" + cp_from_utf16(65001, c.title) + "\x07");
            return st::SUCCESS;
        }
        default:
            // Layer 3 (fonts, history, aliases, selection, window handles...): nothing to report.
            PN_INFO("[console] api %08x not handled", m.api);
            std::fill(m.desc.begin(), m.desc.end(), 0);
            return st::SUCCESS;
    }
}

}  // namespace

bool console_enabled() { return g_enabled; }
bool console_forced() { return g_forced; }

static void start(const ConsoleState* inherited);

void console_init(bool force, const ConsoleState* inherited) {
    g_forced = force;
    g_enabled = force || isatty(0) || isatty(1);
    if (!g_enabled) return;
    Host& c = host();
    if (!force) {
        // One of the two is not the terminal: the console is the other one, for both.
        auto usable = [](int fd) { return isatty(fd) && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDWR; };
        if (!isatty(0)) c.in_fd = usable(1) ? 1 : ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (!isatty(1)) c.out_fd = usable(0) ? 0 : ::open("/dev/null", O_WRONLY | O_CLOEXEC);
    }
    start(inherited);
}

void console_init_hidden(const ConsoleState* inherited) {
    if (g_enabled) return;
    g_enabled = true;
    host().in_fd = host().out_fd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    start(inherited);
}

bool console_broker() {
    static const bool yes = [] {
        RegistryLock lk;
        std::shared_ptr<RegNode> key;
        if (!nt_success(reg_open(u"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\SubSystems", false, key))) return false;
        const RegValue* v = reg_value(*key, u"Windows");
        return v && std::u16string(reinterpret_cast<const char16_t*>(v->data.data()), v->data.size() / 2).find(u"ServerDll=conkbd:") != std::u16string::npos;
    }();
    return yes;
}

static void start(const ConsoleState* inherited) {
    Host& c = host();
    c.in_tty = isatty(c.in_fd);
    c.out_tty = isatty(c.out_fd);
    c.in_cp = c.out_cp = g_config.oemcp;
    winsize ws{};
    if (c.out_tty && ioctl(c.out_fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col && ws.ws_row) {
        c.w = ws.ws_col;
        c.h = ws.ws_row;
    } else {
        c.w = 120;
        c.h = 30;
    }
    c.grid.assign(static_cast<size_t>(c.w) * c.h, Cell{});
    if (c.in_tty && tcgetattr(c.in_fd, &c.saved) == 0) c.saved_ok = true;
    if (inherited) {
        if (inherited->in_cp) c.in_cp = inherited->in_cp;
        if (inherited->out_cp) c.out_cp = inherited->out_cp;
        if (inherited->in_mode) c.in_mode = inherited->in_mode;
        if (inherited->out_mode) c.out_mode = inherited->out_mode;
        c.attr = c.emitted_attr = inherited->attr;
        if (!inherited->title.empty()) c.title = inherited->title;
        if (inherited->cx >= 0) {
            c.cx = std::min(inherited->cx, c.w - 1);
            c.cy = std::min(inherited->cy, c.h - 1);
        }
    }
    // Where the terminal's cursor is, so absolute positions line up with the screen.
    if (c.in_tty && c.out_tty && !inherited) {
        set_raw(true, false);
        out("\x1b[6n");
        std::string resp;
        while (input_ready(300)) {
            char ch;
            if (::read(c.in_fd, &ch, 1) != 1) break;
            resp += ch;
            if (ch == 'R') break;
        }
        int row = 0, col = 0;
        size_t esc = resp.find("\x1b[");
        if (esc != std::string::npos && std::sscanf(resp.c_str() + esc + 2, "%d;%dR", &row, &col) == 2) {
            c.cy = std::min(std::max(row - 1, 0), c.h - 1);
            c.cx = std::min(std::max(col - 1, 0), c.w - 1);
        } else {
            c.pending_bytes += resp;  // keystrokes typed meanwhile
        }
        set_raw(false, true);
    }
    struct sigaction sa{};
    sa.sa_handler = on_sigint;  // no SA_RESTART: a blocked terminal read returns
    sigaction(SIGINT, &sa, nullptr);
}

ConsoleState console_state() {
    Host& c = host();
    std::lock_guard lk(c.mu);
    ConsoleState s;
    s.cx = c.cx;
    s.cy = c.cy;
    s.attr = c.attr;
    s.in_cp = c.in_cp;
    s.out_cp = c.out_cp;
    s.in_mode = c.in_mode;
    s.out_mode = c.out_mode;
    s.title = c.title;
    return s;
}

void console_set_cursor(int x, int y) {
    Host& c = host();
    std::lock_guard lk(c.mu);
    if (x < 0 || y < 0) return;
    c.cx = std::min(x, c.w - 1);
    c.cy = std::min(y, c.h - 1);
}

void console_shutdown() {
    Host& c = host();
    if (!g_enabled) return;
    if (c.emitted_attr != 7) out("\x1b[0m");
    if (c.saved_ok) tcsetattr(c.in_fd, TCSANOW, &c.saved);
}

std::shared_ptr<File> console_file(ConKind kind) {
    auto f = std::make_shared<File>();
    f->dev = Device::Console;
    f->part = static_cast<u8>(kind);
    f->owns_fd = false;
    f->fd = kind == ConKind::Input || kind == ConKind::CurrentIn ? host().in_fd : host().out_fd;
    static const char16_t* names[] = {u"", u"\\Reference", u"\\Connect", u"\\Input", u"\\Output", u"\\Server",
                                      u"\\CurrentIn", u"\\CurrentOut"};
    f->nt_path = std::u16string(u"\\Device\\ConDrv") + names[static_cast<int>(kind)];
    return f;
}

bool is_console_path(const std::u16string& up) { return up.rfind(u"\\DEVICE\\CONDRV", 0) == 0; }

NTSTATUS console_open(const std::u16string& path, u32 access, u32 options, u64 ea, u32 ea_len, std::shared_ptr<File>& out) {
    std::u16string up = upcase(path);
    std::u16string last = up.substr(up.find_last_of(u'\\') + 1);
    ConKind k = ConKind::None;
    if (last == u"CONNECT") k = ConKind::Connect;
    else if (last == u"INPUT") k = ConKind::Input;
    else if (last == u"OUTPUT") k = ConKind::Output;
    else if (last == u"REFERENCE") k = ConKind::Reference;
    else if (last == u"CURRENTIN") k = ConKind::CurrentIn;
    else if (last == u"CURRENTOUT") k = ConKind::CurrentOut;
    else if (last == u"SERVER") k = ConKind::Server;
    PN_TRACE("    console open %s", narrow(path).c_str());
    if (!g_enabled && k == ConKind::Connect && console_broker()) {
        // kernelbase.dll has seen in the shared page (SharedDataFlags) that there is a broker, and asks it for a console.
        if (!has_attribute(ea, ea_len, "broker")) return st::INVALID_HANDLE;  // "attach": to that of a process that has none
        PN_INFO("[console] one that nobody sees");
        console_init_hidden(nullptr);
    }
    if (k == ConKind::None || !g_enabled) return st::OBJECT_NAME_NOT_FOUND;
    out = console_file(k);
    out->options = options;
    out->access = access;
    return st::SUCCESS;
}

NTSTATUS console_ioctl(Call& c, File& f, u32 code, u64 in, u32 in_len, u64 outp, u32 out_len, u64& info) {
    info = 0;
    if (code == IOCTL_CONDRV_GET_SERVER_PID) {
        if (outp && out_len >= 8) *gp<u64>(outp) = process().pid;
        info = 8;
        return st::SUCCESS;
    }
    if (code != IOCTL_CONDRV_ISSUE_USER_IO) {
        PN_INFO("[console] ioctl %x not handled", code);
        return st::SUCCESS;
    }
    // CD_USER_DEFINED_IO {Client (object handle, 0 = this one), InputCount, OutputCount, CD_IO_BUFFER[]}
    if (in_len < 16) return st::INVALID_PARAMETER;
    u64 client = *gp<u64>(in);
    u32 nin = *gp<u32>(in + 8), nout = *gp<u32>(in + 12);
    if (!nin || 16 + 16ull * (nin + nout) > in_len) return st::INVALID_PARAMETER;
    auto buf = [&](u32 i) { return std::pair<u64, u64>(*gp<u64>(in + 24 + 16ull * i), *gp<u64>(in + 16 + 16ull * i)); };
    auto [hdr, hdr_len] = buf(0);
    if (hdr_len < 8) return st::INVALID_PARAMETER;
    Msg m;
    m.api = *gp<u32>(hdr);
    u32 dsize = *gp<u32>(hdr + 4);
    m.desc.assign(gp<u8>(hdr + 8), gp<u8>(hdr + 8) + std::min<u64>(dsize, hdr_len - 8));
    m.desc.resize(dsize);
    for (u32 i = 1; i < nin; ++i) m.in.push_back(buf(i));
    // The first output buffer receives the descriptor; any further ones are data.
    u64 desc_out = 0, desc_out_len = 0;
    for (u32 i = 0; i < nout; ++i) {
        auto b = buf(nin + i);
        if (i == 0) {
            desc_out = b.first;
            desc_out_len = b.second;
        } else {
            m.out.push_back(b);
        }
    }
    File* target = &f;
    std::shared_ptr<Object> keep;
    if (client) {
        keep = handles().get(client);
        if (!keep || keep->type != ObjType::File) return st::INVALID_HANDLE;
        target = static_cast<File*>(keep.get());
        if (target->dev != Device::Console) return st::INVALID_HANDLE;  // a pipe or a file: "not a console" is how programs tell
    }
    if (g_verbose >= 2) {
        std::string d;
        char b[4];
        for (u8 v : m.desc) { std::snprintf(b, sizeof(b), "%02x ", v); d += b; }
        logf("    console api %08x on kind %u: %s(in %zu, out %zu)", m.api, target->part, d.c_str(), m.in.size(), m.out.size());
    }
    NTSTATUS s = dispatch(*target, m);
    if (desc_out && desc_out_len) std::memcpy(gp<void>(desc_out), m.desc.data(), std::min<u64>(desc_out_len, m.desc.size()));
    info = m.out_data_written;
    return s;
}

NTSTATUS console_read(Call& c, File& f, u64 buf, u32 len, u64& done) {
    // ReadFile on console input: ReadConsoleA in the input code page.
    Msg m;
    m.api = ReadConsole;
    m.desc.assign(20, 0);
    m.out.push_back({buf, len});
    NTSTATUS s = dispatch(f, m);
    done = m.get<u32>(16);
    if (nt_success(s) && done == 0 && len) return st::END_OF_FILE;
    return s;
}

NTSTATUS console_write(Call& c, File& f, u64 buf, u32 len, u64& done) {
    // WriteFile on console output: bytes in the output code page. A lead byte at the end waits for
    // its trail byte in the next write.
    Host& h = host();
    std::lock_guard lk(h.mu);
    std::string bytes = h.out_partial + std::string(gp<char>(buf), len);
    h.out_partial.clear();
    size_t i = 0, end = bytes.size();
    while (i < end) {
        size_t n = cp_char_len(h.out_cp, reinterpret_cast<const unsigned char*>(bytes.data() + i), end - i);
        size_t want = h.out_cp == 65001 ? n : (n == 2 || i + 1 >= end ? n : 1);
        (void)want;
        if (h.out_cp != 65001 && n == 2 && i + 1 >= end) break;
        if (h.out_cp == 65001) {
            unsigned char b0 = static_cast<unsigned char>(bytes[i]);
            size_t need = b0 < 0x80 ? 1 : (b0 >> 5) == 6 ? 2 : (b0 >> 4) == 14 ? 3 : (b0 >> 3) == 30 ? 4 : 1;
            if (i + need > end) break;
            n = need;
        }
        i += n;
    }
    h.out_partial = bytes.substr(i);
    write_text(cp_to_utf16(h.out_cp, bytes.substr(0, i)), true);
    done = len;
    return st::SUCCESS;
}

}  // namespace pn
