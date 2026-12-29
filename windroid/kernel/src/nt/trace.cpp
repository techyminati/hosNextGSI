// Event Tracing for Windows: sessions, the providers that write to them, and the programs that read them as they come.
//
// Windows' services do not only log with it. The broker that starts services on a trigger (dab.dll, in DcomLaunch)
// keeps the session "UBPM" and reads there that somebody wants an RPC interface nobody offers yet, for example.
//
// A provider registers (0xF) and writes events with its handle (NtTraceEvent). A session enables providers (0x11), which
// every process that registered them hears of through the one event it has for that (0x1B, then 0x10). ntdll drops what no
// session wants, by the level and the keywords of all sessions together; here each session gets its own part. A reader
// (0xB) hands over memory of its own and a list: buffers full of events are put there by a thread of its process.
//
// What is not there: files (a session that only writes one gets no events at all, and the log says so), the kernel's own
// events, those of the older interfaces (TraceEvent, TraceMessage), and what a session can have added to each event, like
// the user or the call stack. The layouts are those of ntdll and sechost of 15254, and phnt's ntwmi.h.
#include "trace.hpp"

#include <pthread.h>
#include <signal.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>

#include "../boot.hpp"
#include "../deaths.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "../vm.hpp"
#include "identity.hpp"
#include "token.hpp"

namespace pn {

using namespace win32k;

namespace {

constexpr NTSTATUS kNoSuchSession = 0xC0000296;  // STATUS_WMI_INSTANCE_NOT_FOUND
constexpr const char* kRegistration = "EtwRegistration";
constexpr const char* kConsumer = "EtwConsumer";

struct Guid {
    u64 a = 0, b = 0;
    bool operator==(const Guid&) const = default;
};
using Bytes = svector<u8>;

// ---- what the session keeps ---------------------------------------------------------------

struct Enabled {  // a provider, for one trace session
    Guid provider;
    u8 level = 0;  // 0: all
    u32 property = 0;
    u64 any = 0, all = 0;
    Bytes filters;  // descriptors and data as they came: for the provider
    u32 filter_count = 0;
};
struct TraceSession {
    u16 id = 0;
    sstring name, file;
    Guid guid;
    u32 clock = 1, buffer_kb = 64, least = 2, most = 32, mode = 0, flush = 0, flags = 0;
    u32 lost = 0, written = 0;
    svector<Enabled> enabled;
    svector<Bytes> waiting;  // events, until somebody reads
    u64 waiting_bytes = 0;
    bool said = false;  // that events are dropped
};
struct Reader {
    u32 id = 0;
    u16 session = 0;
    u64 pid = 0;
    svector<Bytes> events;
    u64 bytes = 0;
    u32 lost = 0;
    bool over = false;  // the session has ended
};
// A 32-bit program has two ntdlls. Each registers its providers and has its own event for notices: `wow` is the 32-bit one.
struct Registered {
    u64 pid = 0;
    bool wow = false;
    Guid provider;
    u32 count = 0;
};
struct Notice {
    u64 pid = 0;
    bool wow = false;
    Bytes packet;
};
struct Shared {
    svector<TraceSession> sessions;
    svector<Reader> readers;
    svector<Registered> registered;
    svector<Notice> notices;
    u32 next_reader = 1;
    ShmEvent news;  // for the readers
};
Shared& tracing() { return shared_state<Shared>(SLOT_TRACE); }  // the ke lock guards it; call before taking that

constexpr u32 kFirstSession = 3, kSessions = 64;  // 1 and 2 are the kernel's own on Windows
constexpr u64 kMostWaiting = 1 << 20;
constexpr u32 kRealTime = 0x100;  // of a session's mode

TraceSession* session_by(Shared& sh, u16 id, const std::u16string& name) {
    for (TraceSession& t : sh.sessions)
        if (name.empty() ? t.id == id : upcase(str(t.name)) == upcase(name)) return &t;
    return nullptr;
}

// ---- WMI_LOGGER_INFORMATION ----------------------------------------------------------------

constexpr u32 kInfoSize = 0xB0;
struct LoggerInfo {
    u32 size, provider_id;
    u64 session;  // its id; the handle of a new one
    i64 time;
    Guid guid;
    u32 clock, node_flags;
    u32 buffer_kb, least, most, file_mb, mode, flush, flags;
    i32 age;
    u64 options, log_file_handle;
    u32 buffers, free_buffers, events_lost, buffers_written, log_buffers_lost, real_time_lost;
    u64 thread;
    UnicodeString file, name;
    // a checksum and other fields up to kInfoSize
};
static_assert(offsetof(LoggerInfo, buffer_kb) == 0x30 && offsetof(LoggerInfo, buffers) == 0x60 && offsetof(LoggerInfo, name) == 0x90);

void put_name(UnicodeString& to, const std::u16string& s) {
    const size_t n = s.size() * 2;
    if (!to.Buffer || to.MaximumLength < n) return;
    std::memcpy(gp<void>(to.Buffer), s.data(), n);
    if (to.MaximumLength >= n + 2) gp<u16>(to.Buffer)[s.size()] = 0;
    to.Length = static_cast<u16>(n);
}
void describe(const TraceSession& t, LoggerInfo& w) {
    w.session = t.id;
    w.guid = t.guid;
    w.clock = t.clock;
    w.buffer_kb = t.buffer_kb, w.least = t.least, w.most = t.most;
    w.mode = t.mode, w.flush = t.flush, w.flags = t.flags;
    w.buffers = w.free_buffers = t.least;
    w.events_lost = t.lost, w.buffers_written = t.written;
    w.log_buffers_lost = w.real_time_lost = 0;
    put_name(w.name, str(t.name));
    put_name(w.file, str(t.file));
}

// ---- for debugging: POCKETNT_ETW=GUID,... has these providers write everything, into the log ---------------------------

std::string text_of(const Guid& g) {
    u8 b[16];
    std::memcpy(b, &g, 16);
    char t[40];
    std::snprintf(t, sizeof t, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[3], b[2], b[1], b[0], b[5], b[4],
                  b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return t;
}

bool logged(const Guid& provider) {
    static const char* wanted = std::getenv("POCKETNT_ETW");
    return wanted && strcasestr(wanted, text_of(provider).c_str());
}

struct Piece {  // EVENT_DATA_DESCRIPTOR
    u64 at;
    u32 size;
    u8 type, reserved[3];  // not 0 for what describes the event (1 the event's names, 2 the provider's); decoders do without
};

// One field: as text when it looks like one, else as numbers.
std::string field_text(const u8* p, u32 size) {
    if (size >= 4 && size % 2 == 0 && p[size - 1] == 0 && p[size - 2] == 0) {
        std::u16string t(size / 2 - 1, 0);
        std::memcpy(t.data(), p, size - 2);
        const char16_t end = size > 8 ? 0xFFFF : 0x7F;  // what is short, and strange as a text, is a number or an address
        if (!t.empty() && std::all_of(t.begin(), t.end(), [&](char16_t c) { return c >= 0x20 && c < end; })) return '"' + narrow(t) + '"';
    }
    const u32 length = size && !p[size - 1] ? size - 1 : size;
    if (length > 4 && std::all_of(p, p + length, [](u8 c) { return (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t'; }))
        return '"' + std::string(p, p + length) + '"';
    u64 v = 0;
    std::string r;
    for (u32 i = 0; i < size && i < 32; i += 8) {
        char t[24];
        v = 0;
        std::memcpy(&v, p + i, std::min(size - i, 8u));
        std::snprintf(t, sizeof t, "%s%llx", i ? "'" : "", (unsigned long long)v);
        r += t;
    }
    return r;
}

void log_event(const Guid& provider, const u8* descriptor, u64 keyword, const Piece* piece, u32 pieces) {
    std::string line, name;
    for (u32 i = 0; i < pieces; ++i) {
        const u8* p = gp<u8>(piece[i].at);
        if (!piece[i].type) line += (line.empty() ? "" : ", ") + field_text(p, piece[i].size);
        if (piece[i].type != 1) continue;
        u32 at = 2;  // {u16 size; tags, the last without its top bit; the name; the fields' names and types}
        while (at < piece[i].size && p[at++] & 0x80) {}
        while (at < piece[i].size && p[at]) name += static_cast<char>(p[at++]);
    }
    u16 id;
    std::memcpy(&id, descriptor, 2);
    logf("[etw] %.8s event %u level %u keyword %llx %s(%s)", text_of(provider).c_str(), id, descriptor[4], (unsigned long long)keyword, name.c_str(),
         line.c_str());
}

// ---- telling providers ---------------------------------------------------------------------

// ETW_ENABLE_NOTIFICATION_PACKET
struct EnablePacket {
    u32 type, size, offset, reply_requested, timeout, told;
    u32 registration, reserved;  // which of the process's, or all with this GUID
    u32 to, from;
    Guid provider, source;
    u32 enabled;  // 0 no, 1 yes, 2 say once more how you are
    u8 level, reserved1;
    u16 session;
    u32 property, reserved2;
    u64 any, all;
    u16 reply_session;
    u8 reply_level, reply_source;
    u32 reply_property, filter_count, padding;
};
static_assert(sizeof(EnablePacket) == 0x78 && offsetof(EnablePacket, provider) == 0x28 && offsetof(EnablePacket, any) == 0x58);
constexpr u32 kTypeEnable = 3, kEveryRegistration = ~0u;
constexpr u32 kKeywordZero = 0x40, kNotKeywordZero = 0x10;  // events without a keyword are wanted, or not

EnablePacket& packet_in(Bytes& b) { return *reinterpret_cast<EnablePacket*>(b.data()); }

// What all sessions together want of a provider: that is what it goes by. Lock held.
Bytes together(Shared& sh, const Guid& provider) {
    EnablePacket p{};
    const Enabled* only = nullptr;
    int n = 0;
    p.type = kTypeEnable;
    p.registration = kEveryRegistration;
    p.provider = provider;
    p.all = ~0ull;
    for (const TraceSession& t : sh.sessions)
        for (const Enabled& e : t.enabled) {
            if (e.provider != provider) continue;
            if (!n++) p.level = e.level, p.session = t.id, only = &e;
            else p.level = p.level && e.level ? std::max(p.level, e.level) : 0, only = nullptr;
            p.any |= e.any, p.all &= e.all, p.property |= e.property;
        }
    if (logged(provider)) ++n, p.level = 0xFF, p.any = ~0ull, p.all = 0, p.property |= kKeywordZero;
    if (!n) p.all = 0;
    p.enabled = n != 0;
    Bytes out(sizeof p);
    if (only && only->filter_count) {
        p.filter_count = only->filter_count;
        out.insert(out.end(), only->filters.begin(), only->filters.end());
    }
    p.size = static_cast<u32>(out.size());
    packet_in(out) = p;
    return out;
}

bool registered_by(Shared& sh, u64 pid, bool wow, const Guid& provider) {
    return std::any_of(sh.registered.begin(), sh.registered.end(),
                       [&](const Registered& r) { return r.pid == pid && r.wow == wow && r.provider == provider; });
}

std::shared_ptr<Event>& own_event(bool wow) {
    static auto* e = new std::shared_ptr<Event>[2];
    return e[wow];
}

// Puts a packet in the queue of every process that has registered its provider. Lock held. Says how many, and in
// `self` whether this process is one of them: it sets its own event when the lock is free again.
u32 tell(Shared& sh, const Guid& provider, const Bytes& packet, bool& self) {
    u32 told = 0;
    for (ke::Cell* p : ke::processes()) for (const bool wow : {false, true}) {
        ke::Cell* event = p->trace_event[wow];
        if (!event || !registered_by(sh, p->pid, wow, provider)) continue;
        ++told;
        sh.notices.push_back({p->pid, wow, packet});
        EnablePacket& head = packet_in(sh.notices.back().packet);
        head.to = static_cast<u32>(p->pid);
        head.from = static_cast<u32>(process().pid);
        head.registration = kEveryRegistration;  // the sender's is 0, and ntdll drops what is for a registration that there is not
        if (p->host_pid == getpid()) {
            self = true;
        } else {
            event->state = true;
            ++event->times_set;
            ke::changed(event);
        }
    }
    return told;
}
void notify_self() {
    std::shared_ptr<Event> events[2];
    {
        ke::Guard g;
        events[0] = own_event(false), events[1] = own_event(true);
    }
    std::lock_guard lk(wait_mutex());
    for (auto& e : events)
        if (e) e->set(true);  // one without a notice finds that there is none
}

struct Registration : Object {
    Registration(const Guid& g, bool w) : Object(ObjType::Other), provider(g), wow(w) { kind = kRegistration; }
    ~Registration() override {
        Shared& sh = tracing();
        ke::Guard g;
        for (auto it = sh.registered.begin(); it != sh.registered.end(); ++it)
            if (it->pid == process().pid && it->wow == wow && it->provider == provider) {
                if (!--it->count) sh.registered.erase(it);
                return;
            }
    }
    const Guid provider;
    const bool wow;
};

NTSTATUS register_provider(u64 in, u32 in_len, u64 out, u32 out_len, u32& done, bool wow) {
    constexpr u32 kSize = 0xA0, kHandle = 0x18, kPacket = 0x28;
    if (!in || !out || in_len < sizeof(Guid) || out_len < kSize) return st::BUFFER_TOO_SMALL;
    const Guid provider = *gp<Guid>(in);
    Shared& sh = tracing();
    Bytes now;
    {
        ke::Guard g;
        now = together(sh, provider);
        done = std::max<u32>(kSize, kPacket + static_cast<u32>(now.size()));
        if (done > out_len) return st::BUFFER_TOO_SMALL;
        auto it = std::find_if(sh.registered.begin(), sh.registered.end(),
                               [&](const Registered& o) { return o.pid == process().pid && o.wow == wow && o.provider == provider; });
        if (it != sh.registered.end()) ++it->count;
        else sh.registered.push_back({process().pid, wow, provider, 1});
    }
    if (out != in) std::memmove(gp<void>(out), gp<void>(in), std::min(in_len, kSize));
    if (packet_in(now).enabled) std::memcpy(gp<void>(out + kPacket), now.data(), now.size());
    else std::memset(gp<void>(out + kPacket), 0, sizeof(EnablePacket));
    *gp<u64>(out + kHandle) = handles().insert(std::make_shared<Registration>(provider, wow), 0x1F0003);
    return st::SUCCESS;
}

// The oldest packet for this process.
NTSTATUS next_notice(u64 out, u32 out_len, u32& done, bool wow) {
    Shared& sh = tracing();
    ke::Guard g;
    const u64 pid = process().pid;
    auto mine = [&](const Notice& n) { return n.pid == pid && n.wow == wow; };
    auto it = std::find_if(sh.notices.begin(), sh.notices.end(), mine);
    if (it == sh.notices.end()) return st::NO_MORE_ENTRIES;
    done = static_cast<u32>(it->packet.size());
    if (done > out_len) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(out), it->packet.data(), done);
    it = sh.notices.erase(it);
    return std::any_of(it, sh.notices.end(), mine) ? st::MORE_ENTRIES : st::SUCCESS;
}

// EtwSendDataBlock: a session enables a provider; or anything else that registered programs say to each other.
NTSTATUS send_block(u64 in, u32 in_len, u64 out, u32 out_len, u32& done) {
    constexpr u32 kHeader = 0x48;
    if (!in || in_len < kHeader || (out && out_len < kHeader)) return st::BUFFER_TOO_SMALL;
    EnablePacket p{};
    std::memcpy(&p, gp<void>(in), std::min<size_t>(in_len, sizeof p));
    const bool answers = p.reply_requested & 0xFF;
    Shared& sh = tracing();
    bool self = false;
    u32 told = 0;
    if (p.type == kTypeEnable) {
        if (in_len < sizeof p) return st::BUFFER_TOO_SMALL;
        // 0 means all keywords; an event without one passes unless the session does not want those.
        Enabled e;
        e.provider = p.provider, e.level = p.level, e.any = p.any ? p.any : ~0ull, e.all = p.all;
        e.property = p.property | (p.property & kNotKeywordZero ? 0 : kKeywordZero);
        if (p.filter_count) {
            e.filter_count = p.filter_count;
            e.filters.assign(gp<u8>(in + sizeof p), gp<u8>(in + in_len));
        }
        ke::Guard g;
        TraceSession* t = session_by(sh, p.session, u"");
        if (!t) return kNoSuchSession;
        PN_INFO("[trace] session '%s': provider %08x-%04x %s, level %u, keywords %llx/%llx, property %x, %u filters",
                narrow(str(t->name)).c_str(), static_cast<u32>(p.provider.a), static_cast<u32>(p.provider.a >> 32) & 0xFFFF,
                p.enabled == 2 ? "says how it is" : p.enabled ? "on" : "off", p.level, (unsigned long long)p.any, (unsigned long long)p.all,
                p.property, p.filter_count);
        if (p.enabled != 2) std::erase_if(t->enabled, [&](const Enabled& o) { return o.provider == p.provider; });
        if (p.enabled == 1) t->enabled.push_back(e);
        Bytes packet = together(sh, p.provider);
        if (p.enabled == 2) packet_in(packet).enabled = 2, packet_in(packet).session = t->id;
        told = tell(sh, p.provider, packet, self);
    } else if (answers) {
        PN_INFO("[trace] a notice of type %u that asks for an answer: nobody gets it", p.type);
    } else {
        Bytes packet(gp<u8>(in), gp<u8>(in + in_len));
        ke::Guard g;
        told = tell(sh, p.provider, packet, self);
    }
    if (self) notify_self();
    if (out) {
        if (out != in) std::memmove(gp<void>(out), gp<void>(in), kHeader);
        gp<EnablePacket>(out)->told = answers ? 0 : told;  // else it waits for so many answers
        done = kHeader;
    }
    return st::SUCCESS;
}

// ---- sessions ------------------------------------------------------------------------------

NTSTATUS control_session(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u32& done) {
    if (!in || !out || in_len < kInfoSize || out_len < kInfoSize) return st::BUFFER_TOO_SMALL;
    if (out != in) std::memmove(gp<void>(out), gp<void>(in), kInfoSize);
    LoggerInfo& w = *gp<LoggerInfo>(out);
    const std::u16string name = read_ustr(in + offsetof(LoggerInfo, name)), file = read_ustr(in + offsetof(LoggerInfo, file));
    Shared& sh = tracing();
    bool self = false;
    done = kInfoSize;
    {
        ke::Guard g;
        TraceSession* t = session_by(sh, static_cast<u16>(w.session), name);
        if (code == 1) {
            if (name.empty()) return st::INVALID_PARAMETER;
            if (t) return st::OBJECT_NAME_COLLISION;
            u16 id = kFirstSession;
            while (id < kSessions && session_by(sh, id, u"")) ++id;
            if (id == kSessions) return st::INSUFFICIENT_RESOURCES;
            t = &sh.sessions.emplace_back();
            t->id = id;
            t->name = sstr(name), t->file = sstr(file);
            t->guid = w.guid;
            t->clock = w.clock ? w.clock : 1;
            t->mode = w.mode, t->flush = w.flush, t->flags = w.flags;
            if (w.buffer_kb) t->buffer_kb = w.buffer_kb;
            if (w.least) t->least = w.least;
            t->most = std::max(w.most, t->least + 20);
            PN_INFO("[trace] session %u '%s' starts, mode %x%s", id, narrow(name).c_str(), t->mode,
                    t->mode & kRealTime ? "" : ": it only writes a file, which is not done here");
        }
        if (!t) return kNoSuchSession;
        if (code == 4) {  // update
            if (w.most) t->most = std::max(w.most, t->least);
            if (w.flush) t->flush = w.flush;
            if (w.mode) t->mode = w.mode;
            if (!file.empty()) t->file = sstr(file);
        }
        describe(*t, w);
        if (code == 2) {
            PN_INFO("[trace] session %u '%s' ends", t->id, narrow(str(t->name)).c_str());
            const svector<Enabled> had = std::move(t->enabled);
            for (Reader& r : sh.readers)
                if (r.session == t->id) r.over = true;
            sh.sessions.erase(sh.sessions.begin() + (t - sh.sessions.data()));
            for (const Enabled& e : had) tell(sh, e.provider, together(sh, e.provider), self);
            sh.news.notify_all();
        }
    }
    if (self) notify_self();
    return st::SUCCESS;
}

// ---- events --------------------------------------------------------------------------------

struct EventHeader {  // of the record in a buffer
    u16 size;
    u8 type = 0x13, marker = 0xC0;  // an event with this header, for 64 bits
    u16 flags = 0x40, property = 0;
    u32 thread, process;
    u64 time;
    Guid provider;
    u8 descriptor[16];
    u64 processor_time = 0;
    Guid activity;
};
static_assert(sizeof(EventHeader) == 0x50);

bool wants(const TraceSession& t, const Guid& provider, u8 level, u64 keyword) {
    for (const Enabled& e : t.enabled) {
        if (e.provider != provider) continue;
        if (level && e.level && level > e.level) return false;
        if (!keyword) return e.property & kKeywordZero;
        return (keyword & e.any) && (keyword & e.all) == e.all;
    }
    return false;
}

// fields: what ntdll's EtwEventWrite passes
NTSTATUS write_event(const Guid& provider, u64 fields, u64 tid) {
    constexpr u32 kMost = 0xFFF0;
    const u8* descriptor = gp<u8>(fields + 0x28);
    const u8 level = descriptor[4];
    const u64 keyword = *gp<u64>(fields + 0x30);
    const u32 pieces = *gp<u32>(fields + 0x54);
    const Piece* piece = gp<Piece>(*gp<u64>(fields + 0x58));
    if (pieces > 128) return st::INVALID_PARAMETER;
    if (logged(provider)) log_event(provider, descriptor, keyword, piece, pieces);
    Shared& sh = tracing();
    {
        ke::Guard g;
        if (std::none_of(sh.sessions.begin(), sh.sessions.end(), [&](const TraceSession& t) { return wants(t, provider, level, keyword); }))
            return st::SUCCESS;
    }
    std::vector<u8> record(sizeof(EventHeader));
    for (u32 i = 0; i < pieces; ++i) {
        if (piece[i].type || !piece[i].size) continue;
        if (record.size() + piece[i].size > kMost) return st::BUFFER_OVERFLOW;
        const u8* p = gp<u8>(piece[i].at);
        record.insert(record.end(), p, p + piece[i].size);
    }
    EventHeader h;
    h.size = static_cast<u16>(record.size());
    h.property = *gp<u16>(fields + 6);
    h.thread = static_cast<u32>(tid), h.process = static_cast<u32>(process().pid);
    h.provider = provider;
    std::memcpy(h.descriptor, descriptor, sizeof h.descriptor);
    h.activity = *gp<Guid>(fields + 0x40);
    record.resize((record.size() + 7) & ~size_t{7});

    ke::Guard g;
    for (TraceSession& t : sh.sessions) {
        if (!wants(t, provider, level, keyword)) continue;
        if (!(t.mode & kRealTime)) {
            if (!t.said) PN_INFO("[trace] the events of session '%s' are for a file: not kept", narrow(str(t.name)).c_str());
            t.said = true;
            ++t.lost;
            continue;
        }
        h.time = t.clock == 2 ? system_time_100ns() : interrupt_time_100ns();
        std::memcpy(record.data(), &h, sizeof h);
        const Bytes b(record.begin(), record.end());
        bool read = false;
        for (Reader& r : sh.readers) {
            if (r.session != t.id || r.over) continue;
            read = true;
            if (r.bytes + b.size() > kMostWaiting) {
                ++r.lost, ++t.lost;
                continue;
            }
            r.events.push_back(b);
            r.bytes += b.size();
        }
        if (read) {
            ++t.written;
            sh.news.notify_all();
        } else if (t.waiting_bytes + b.size() <= kMostWaiting) {
            t.waiting.push_back(b);
            t.waiting_bytes += b.size();
        } else {
            ++t.lost;
        }
    }
    return st::SUCCESS;
}

// ---- readers -------------------------------------------------------------------------------

// ETW_REALTIME_CONNECT_INFORMATION
struct Connect {
    u32 session, space_size;
    u64 space, bitmap;
    u64 disconnected, data;  // events
    u64 list, count;         // the head of the list of buffers, and how many there are
    u64 events_lost, buffers_lost;
    u64 handle;
    u64 system_time, counter;  // the same moment in both clocks
};
static_assert(sizeof(Connect) == 0x60);

struct BufferHeader {  // WMI_BUFFER_HEADER
    u32 size, saved_offset, current_offset, references;
    u64 time, sequence, next;
    u8 processor, alignment;
    u16 session;
    u32 state, offset;
    u16 flag, type;
    u64 system_time, counter;
};
static_assert(sizeof(BufferHeader) == 0x48);
constexpr u16 kFlushMarker = 1;
constexpr u32 kStateFlush = 3, kUnit = 0x1000;  // a bit of the bitmap stands for a page

struct Connection {
    u32 id = 0, clock = 1;
    Connect at{};
    std::shared_ptr<Event> disconnected, data;
    std::mutex mu;        // while the thread writes to the program's memory,
    bool closed = false;  // which it must not when this is set
    u64 sequence = 0;
};

// Room for a buffer: in the program's space as long as there is any there, else memory that it frees itself.
u64 room_for(Connection& c, u32 size) {
    const u32 pages = (size + kUnit - 1) / kUnit;
    if (c.at.space && c.at.bitmap) {
        const u32 bits = std::min(*gp<u32>(c.at.bitmap), c.at.space_size / kUnit);
        u32* words = gp<u32>(*gp<u64>(c.at.bitmap + 8));
        // Only this thread sets bits; the program clears them.
        for (u32 first = 0, run = 0, bit = 0; bit < bits; ++bit) {
            if (__atomic_load_n(&words[bit / 32], __ATOMIC_ACQUIRE) >> bit % 32 & 1) {
                run = 0, first = bit + 1;
                continue;
            }
            if (++run < pages) continue;
            for (u32 k = first; k <= bit; ++k) __atomic_fetch_or(&words[k / 32], 1u << k % 32, __ATOMIC_ACQ_REL);
            return c.at.space + static_cast<u64>(first) * kUnit;
        }
    }
    u64 base = 0, bytes = static_cast<u64>(pages) * kUnit;
    return nt_success(AddressSpace::get().allocate(base, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)) ? base : 0;
}

// Hands a buffer to the program. It gives events out only up to the last flush marker.
bool hand_over(Connection& c, const std::vector<u8>& events, u16 flag) {
    const u32 used = static_cast<u32>(sizeof(BufferHeader) + events.size());
    const u64 at = room_for(c, used);
    if (!at) return false;
    BufferHeader h{};
    h.size = (used + kUnit - 1) & ~(kUnit - 1);
    h.current_offset = h.offset = used;
    h.system_time = system_time_100ns(), h.counter = interrupt_time_100ns();
    h.time = c.clock == 2 ? h.system_time : h.counter;
    h.sequence = ++c.sequence;
    h.session = static_cast<u16>(c.at.session);
    h.state = kStateFlush;
    h.flag = flag;
    std::memcpy(gp<void>(at), &h, sizeof h);
    if (!events.empty()) std::memcpy(gp<void>(at + sizeof h), events.data(), events.size());
    u64* head = gp<u64>(c.at.list);
    u64 before = __atomic_load_n(head, __ATOMIC_ACQUIRE);
    do gp<BufferHeader>(at)->next = before;
    while (!__atomic_compare_exchange_n(head, &before, at + offsetof(BufferHeader, next), true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
    if (c.at.count) __atomic_fetch_add(gp<u32>(c.at.count), 1, __ATOMIC_ACQ_REL);
    if (!before) {  // 1: the program is at the list, and looks again
        std::lock_guard lk(wait_mutex());
        c.data->set(true);
    }
    return true;
}

void read_loop(std::shared_ptr<Connection> c) {
    block_signals();
    Shared& sh = tracing();
    for (;;) {
        const u32 seen = sh.news.seq.load(std::memory_order_acquire);
        svector<Bytes> events;
        u32 lost = 0;
        bool over = false;
        {
            ke::Guard g;
            auto r = std::find_if(sh.readers.begin(), sh.readers.end(), [&](const Reader& o) { return o.id == c->id; });
            if (r == sh.readers.end()) return;
            std::swap(events, r->events);
            r->bytes = 0;
            lost = std::exchange(r->lost, 0);
            over = r->over;
        }
        if (!events.empty() || lost) {
            std::lock_guard lk(c->mu);
            if (c->closed) return;
            constexpr size_t kMostInOne = 0x10000 - sizeof(BufferHeader);
            std::vector<u8> buffer;
            bool ok = true;
            for (const Bytes& e : events) {
                if (buffer.size() + e.size() > kMostInOne) ok &= hand_over(*c, buffer, 0), buffer.clear();
                buffer.insert(buffer.end(), e.begin(), e.end());
            }
            if (!buffer.empty()) ok &= hand_over(*c, buffer, 0);
            ok &= hand_over(*c, {}, kFlushMarker);
            if (!ok) PN_INFO("[trace] no memory for a reader's buffer: events are lost");
            if (lost && c->at.events_lost) __atomic_fetch_add(gp<u32>(c->at.events_lost), lost, __ATOMIC_ACQ_REL);
        }
        if (over) {
            std::lock_guard lk(wait_mutex());
            c->disconnected->set(true);
            return;
        }
        if (events.empty()) sh.news.wait(seen, 60000);
    }
}

struct Consumer : Object {
    explicit Consumer(std::shared_ptr<Connection> c) : Object(ObjType::Other), connection(std::move(c)) { kind = kConsumer; }
    ~Consumer() override { close(); }
    void close() {
        {
            std::lock_guard lk(connection->mu);
            if (std::exchange(connection->closed, true)) return;
        }
        Shared& sh = tracing();
        ke::Guard g;
        std::erase_if(sh.readers, [&](const Reader& r) { return r.id == connection->id; });
        sh.news.notify_all();
    }
    const std::shared_ptr<Connection> connection;
};

NTSTATUS connect(u64 in, u32 in_len, u64 out, u32 out_len, u32& done) {
    if (!in || !out || in_len < sizeof(Connect) || out_len < sizeof(Connect)) return st::BUFFER_TOO_SMALL;
    auto c = std::make_shared<Connection>();
    c->at = *gp<Connect>(in);
    NTSTATUS s;
    if (!(c->disconnected = ref_as<Event>(c->at.disconnected, ObjType::Event, s))) return s;
    if (!(c->data = ref_as<Event>(c->at.data, ObjType::Event, s))) return s;
    if (!c->at.list) return st::INVALID_PARAMETER;
    Shared& sh = tracing();
    {
        ke::Guard g;
        TraceSession* t = session_by(sh, static_cast<u16>(c->at.session), u"");
        if (!t) return kNoSuchSession;
        c->clock = t->clock;
        c->id = sh.next_reader++;
        Reader& r = sh.readers.emplace_back();
        r.id = c->id, r.session = t->id, r.pid = process().pid;
        std::swap(r.events, t->waiting);
        r.bytes = std::exchange(t->waiting_bytes, 0);
        PN_INFO("[trace] session '%s' is read by process %llu", narrow(str(t->name)).c_str(), (unsigned long long)r.pid);
    }
    Connect answer = c->at;
    answer.handle = handles().insert(std::make_shared<Consumer>(c), 0x1F0003);
    answer.system_time = system_time_100ns(), answer.counter = interrupt_time_100ns();
    *gp<Connect>(out) = answer;
    done = sizeof answer;
    std::thread(read_loop, c).detach();
    return st::SUCCESS;
}

NTSTATUS disconnect(u64 in, u32 in_len) {
    if (!in || in_len < 8) return st::BUFFER_TOO_SMALL;
    NTSTATUS s;
    auto o = ref_as<Object>(*gp<u64>(in), ObjType::Other, s);
    if (!o) return s;
    if (o->kind != kConsumer) return st::OBJECT_TYPE_MISMATCH;
    static_cast<Consumer*>(o.get())->close();
    return st::SUCCESS;
}

void process_gone(const Death& d) {
    if (!session_has(SLOT_TRACE)) return;
    Shared& sh = tracing();
    ke::Guard g;
    auto its = [&](const auto& o) { return o.pid == d.pid; };
    std::erase_if(sh.registered, its);
    std::erase_if(sh.notices, its);
    std::erase_if(sh.readers, its);
}

// Who may start and read sessions. Windows has a list for each; programs in a container are on none.
bool may_control() {
    auto t = effective_token();
    if (!t) return false;
    auto who = identity_of(*t);
    return !who || !who->container;
}

// `wow`: the caller is a 32-bit program. Its records are those of a 64-bit one but for what a reader hands over.
NTSTATUS trace_control(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u32& done, bool wow) {
    if (wow && code == 0xB) {
        PN_INFO("[trace] a 32-bit program wants to read a session: its lists are not supported");
        return st::NOT_SUPPORTED;
    }
    switch (code) {
        case 1: case 2: case 3: case 4: case 5:  // start, stop, query, update, flush
            return may_control() ? control_session(code, in, in_len, out, out_len, done) : st::ACCESS_DENIED;
        case 0xB: return may_control() ? connect(in, in_len, out, out_len, done) : st::ACCESS_DENIED;
        case 0xC: {  // a new activity id
            if (!out || out_len < 16) return st::BUFFER_TOO_SMALL;
            static std::atomic<u32> n{0};
            u32* id = gp<u32>(out);
            id[0] = ++n, id[1] = static_cast<u32>(process().pid), id[2] = 0, id[3] = 0x504E54;
            done = 16;
            return st::SUCCESS;
        }
        case 0xE: return disconnect(in, in_len);
        case 0xF: return register_provider(in, in_len, out, out_len, done, wow);
        case 0x10: return next_notice(out, out_len, done, wow);
        case 0x11: return may_control() ? send_block(in, in_len, out, out_len, done) : st::ACCESS_DENIED;
        case 0x1B: {  // the event to set when there is a notice for this process
            if (!in || in_len < 4) return st::BUFFER_TOO_SMALL;
            NTSTATUS s;
            auto event = ref_as<Event>(*gp<u32>(in), ObjType::Event, s);
            if (!event) return s;
            std::lock_guard lk(wait_mutex());
            if (!ke::share(event)) return st::INVALID_PARAMETER;
            ke::Guard g;
            own_event(wow) = event;
            if (process().cell) process().cell->trace_event[wow] = event->cell;
            return st::SUCCESS;
        }
        case 0x18:  // lsass: the security log's provider
        case 0x1E:  // provider traits: names for decoders
            return st::SUCCESS;
    }
    PN_REFUSED("[trace] control code %x not supported", code);
    return st::NOT_SUPPORTED;
}

}  // namespace

// NtTraceControl(Code, In, InLength, Out, OutLength, ReturnLength). wow64.dll sets the highest bit of the code.
NTSYS(NtTraceControl) {
    constexpr u32 kFrom32 = 0x80000000;
    u32 done = 0;
    const u32 code = c.arg32(0);
    const NTSTATUS s = trace_control(code & ~kFrom32, c.arg(1), c.arg32(2), c.arg(3), c.arg32(4), done, code & kFrom32);
    if (c.arg(5)) *gp<u32>(c.arg(5)) = done;
    return s;
}

// NtTraceEvent(handle or GUID*, kind of header, size, fields)
NTSYS(NtTraceEvent) {
    constexpr u32 kKind = 0xFF00, kEvent = 0x300, kEventWithGuid = 0x700, kFields = 0x78;
    const u32 kind = c.arg32(1) & kKind;
    if ((kind == kEvent || kind == kEventWithGuid) && c.arg32(2) >= kFields && c.arg(3)) {
        if (!c.arg(0)) return st::INVALID_HANDLE;
        if (kind == kEventWithGuid) return write_event(*gp<Guid>(c.arg(0)), c.arg(3), c.th->tid);
        NTSTATUS s;
        auto o = ref_as<Object>(c.arg(0), ObjType::Other, s);
        if (!o) return s;
        if (o->kind != kRegistration) return st::OBJECT_TYPE_MISMATCH;
        return write_event(static_cast<Registration*>(o.get())->provider, c.arg(3), c.th->tid);
    }
    static std::atomic<u32> said{0};
    const u32 bit = 1u << (kind >> 8 & 31);
    if (!(said.fetch_or(bit) & bit)) PN_INFO("[trace] events with a header of kind %x go nowhere", kind);
    return st::SUCCESS;
}

void trace_host_init() { on_death(process_gone); }

}  // namespace pn
