// ALPC: the message ports under local RPC.
//
// A server creates a named connection port. A client that connects to it gets a client port,
// and the server, accepting, a communication port. What clients send arrives in the queue of
// the connection port, whichever client it is from (the context attribute tells); what the
// server sends arrives in the client's.
//
// A message with an answer to come keeps its identity: it goes back and forth under one
// message id until a side sends it with ALPC_MSGFLG_RELEASE_MESSAGE. If the other side has a
// thread waiting for that very message it goes to the thread, otherwise to the queue.
//
// All of it is in the session's shared memory under ke's lock. Data views are too, at the
// same address in every process, so passing one means passing its address. 32-bit programs
// cannot reach them there: see LowViews.
#include "accounts.hpp"
#include "alpc.hpp"

#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

#include "../boot.hpp"
#include "../log.hpp"
#include "../owner.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"
#include "pdc.hpp"
#include "power.hpp"
#include "protection.hpp"
#include "security.hpp"
#include "token.hpp"

namespace pn {

using namespace win32k;
using ke::Cell;
using ke::Guard;

namespace ke {

struct AlpcMessage;

struct Port {
    enum Kind : u32 { Connection, Server, Client } kind = Connection;
    u32 refs = 1;
    Cell* cell = nullptr;        // null once the last handle is closed
    Port* connection = nullptr;  // of a server or client port
    Port* peer = nullptr;        // server <-> client
    bool disconnected = false;
    u64 context = 0;  // PortContext, the server's name for a client; both ends keep it
    u32 flags = 0;
    u64 max_message = 0;
    sdeque<AlpcMessage*> queue;
    u32 arrivals = 0;  // that went into the queue
    u32 answers = 0;   // that a thread was waiting for
    // Of a client port: how many messages the client has taken, and how many the server took of this client. Each gets
    // that number, the first one 1. When a client has gone, rpcrt4 keeps what it has for it until it is through with as
    // many messages as the number of the last one, the closing one, says: with less it frees what a thread still uses.
    // Counted when they are taken, so that one that is cancelled before does not count.
    u32 taken[2] = {};
    u32 promised = 0;      // that came with ALPC_MSGFLG_TRACK_PORT_REFERENCES
    u64 pid = 0, tid = 0;  // who connected
    u64 token = 0;         // and as whom
    bool dynamic = false;  // no: as whom each message is sent
    u8 level = 2;          // what the client lets the server do with that: SECURITY_IMPERSONATION_LEVEL
    i32 accepted = 0;      // of a client port: 1 yes, -1 refused
    enum StandIn : u8 { None, Csrss, Terminal, Logon } stand_in = None;  // who the kernel is here
    PdcClient* pdc = nullptr;  // of a client port: the kernel is the server, as the power dependency coordinator
};

}  // namespace ke

namespace {

using ke::AlpcMessage;
using ke::Port;
using Clock = std::chrono::steady_clock;

namespace st2 {
constexpr NTSTATUS PORT_CONNECTION_REFUSED = 0xC0000041, PORT_DISCONNECTED = 0xC0000037, PORT_CLOSED = 0xC0000700,
                   LPC_REPLY_MISMATCH = 0xC000022F, CONNECTION_INVALID = 0xC000023A,
                   PORT_MESSAGE_TOO_LONG = 0xC000002F, SERVER_SID_MISMATCH = 0xC00002A0, INVALID_MESSAGE = 0xC0000702,
                   MESSAGE_RETRIEVED = 0x4000002E;
}

// PORT_MESSAGE
namespace pm {
constexpr u32 DataLength = 0, TotalLength = 2, Type = 4, DataInfoOffset = 6, ClientId = 8, MessageId = 0x18,
              CallbackId = 0x20, Size = 0x28;
}

constexpr u16 LPC_REQUEST = 1, LPC_REPLY = 2, LPC_DATAGRAM = 3, LPC_PORT_CLOSED = 5, LPC_CONNECTION_REQUEST = 10,
              LPC_CONNECTION_REPLY = 11, LPC_CANCELED = 12, LPC_CONTINUATION_REQUIRED = 0x2000, LPC_KERNELMODE_MESSAGE = 0x8000;

constexpr u32 ALPC_MSGFLG_RELEASE_MESSAGE = 0x10000, ALPC_MSGFLG_SYNC_REQUEST = 0x20000,
              ALPC_MSGFLG_TRACK_PORT_REFERENCES = 0x40000, ALPC_MSGFLG_WAIT_ALERTABLE = 0x200000;
constexpr u32 ALPC_PORFLG_LPC_MODE = 0x1000, ALPC_PORFLG_WAITABLE_PORT = 0x40000;
constexpr u32 VIEW_UNMAP_EXISTING = 0x10000,  // in ALPC_DATA_VIEW_ATTR.Flags: the sender is done with what came with this message
              VIEW_AUTO_RELEASE = 0x20000;     // and with what it sends now
constexpr u32 PORT_INDIRECT_HANDLES = 0x2000000;  // in ALPC_PORT_ATTRIBUTES.Flags
constexpr u32 ALPC_SYNC_CONNECTION = 0x20000;
constexpr u32 kMonitorMessage = 0x200;  // the longest that the security reference monitor takes
constexpr u32 kKeyMessage = 0x50;       // and wininit; lsass talks to nobody who takes another length

// ALPC_MESSAGE_ATTRIBUTES {Allocated, Valid}, then those allocated from the highest bit down.
constexpr u32 ATTR_SECURITY = 0x80000000, ATTR_VIEW = 0x40000000, ATTR_CONTEXT = 0x20000000, ATTR_HANDLE = 0x10000000,
              ATTR_TOKEN = 0x08000000, ATTR_DIRECT = 0x04000000, ATTR_WORK = 0x02000000;

}  // namespace

namespace ke {

struct AlpcMessage {
    u32 id = 0;
    u16 type = 0;
    bool to_server = false;
    bool final = false;      // no answer will come
    bool waited[2] = {};     // a thread waits for its return: [0] the client's, [1] the server's
    bool arrived = false;    // for that thread
    bool failed = false;     // the other side went
    svector<u8> data;        // PORT_MESSAGE and what follows
    Port* client = nullptr;  // the conversation's client port; holds a reference
    Port* queued = nullptr;  // where it waits to be received, if it does
    u64 context[2] = {};     // each side's own MessageContext
    u64 pid = 0, tid = 0;
    u64 token = 0;  // the client's
    u64 view = 0, view_size = 0;
    struct Attached {        // an object that goes along
        svector<u8> handle;  // encode_handle()
        i32 from = 0;        // the process it has to be fetched from, or 0
        u32 type = 0;
    };
    svector<Attached> attached;
};

}  // namespace ke

namespace {

// Memory that goes along with messages. It is there as long as who made it has it, a message that nobody has taken yet
// brings it, or one who got it reads it.
struct View {
    struct Reader {
        Port* port = nullptr;  // where it came in
        u64 pid = 0;
        u32 message = 0;  // and with which one
    };
    u64 block = 0, size = 0;
    u64 serial = 0;  // the same address can be another view later
    Port* owner = nullptr;
    u64 owner_pid = 0;
    u32 messages = 0;
    svector<Reader> readers;
};

struct AlpcState {
    u32 next_id = 0;
    u64 next_section = 0, next_view = 0;
    smap<u32, AlpcMessage*> messages;
    smap<u64, View> views;  // by address
    Port* nsi = nullptr;    // where the NSI service listens; holds a reference
};

AlpcState& alpc() { return shared_state<AlpcState>(SLOT_ALPC); }

void unref(Port* p) {
    if (!p || --p->refs) return;
    unref(p->connection);
    if (p->peer) unref(p->peer);
    if (p->pdc) shm_delete(p->pdc);
    shm_delete(p);
}

void free_if_unused(u64 base) {
    auto it = alpc().views.find(base);
    if (it == alpc().views.end() || it->second.owner || it->second.messages || !it->second.readers.empty()) return;
    shm_free(it->second.block);
    alpc().views.erase(it);
}

// Whether this process has the view: made it, or got it with a message and is not done with it.
bool has_view(const View& v) {
    const u64 pid = process().pid;
    return (v.owner && v.owner_pid == pid) ||
           std::any_of(v.readers.begin(), v.readers.end(), [&](const View::Reader& r) { return r.pid == pid; });
}

// What this process may send along: `size` bytes of a view that it has. The receiver takes both numbers for true, also
// when it is lsass and the sender an app.
View* view_to_send(u64 base, u64 size) {
    auto it = alpc().views.find(base);
    return it != alpc().views.end() && size <= it->second.size && has_view(it->second) ? &it->second : nullptr;
}

// A 32-bit program has the views a second time, below 2 GB: wow64.dll hands it the lower half of an address and no more.
// Which ones it has, only the table of the views says; sweep() takes the others away. Nothing here is called under ke's lock.
class LowViews {
public:
    // Where this process sees a view that it has. 0: no room, or it does not have it.
    u64 at(u64 base) {
        if (!wow::active()) return base;
        std::lock_guard lk(mutex_);
        u64 size, serial;
        {
            Guard g;
            auto it = alpc().views.find(base);
            if (it == alpc().views.end() || !has_view(it->second)) return 0;
            size = it->second.size, serial = it->second.serial;
        }
        return find_or_map(base, size, serial);
    }
    // The view that this process sees there. An address where none is stays as it is.
    u64 from(u64 low) {
        if (!wow::active()) return low;
        std::lock_guard lk(mutex_);
        auto it = views_.find(low);
        return it != views_.end() && in_place(low, it->second) ? it->second.base : low;
    }
    // For a view that is about to come. The caller knows that it exists; it stays mapped until unpin().
    u64 pin(u64 base, u64 size, u64 serial) {
        std::lock_guard lk(mutex_);
        const u64 low = find_or_map(base, size, serial);
        if (low) views_[low].pins++;
        return low;
    }
    void unpin(u64 low) {
        std::lock_guard lk(mutex_);
        if (auto it = views_.find(low); it != views_.end() && it->second.pins) it->second.pins--;
    }
    void sweep() {
        if (!wow::active()) return;
        std::lock_guard lk(mutex_);
        for (auto it = views_.begin(); it != views_.end();) {
            if (it->second.pins || still_has(it->second)) {
                ++it;
                continue;
            }
            if (in_place(it->first, it->second)) AddressSpace::get().unmap_view(it->first);
            it = views_.erase(it);
        }
    }

private:
    struct Low {
        u64 base = 0, serial = 0;
        std::shared_ptr<Section> mark;  // tells the mapping from another that the program has there after it unmapped this one
        u32 pins = 0;
    };
    static bool in_place(u64 low, const Low& v) { return AddressSpace::get().section_at(low) == v.mark; }
    static bool still_has(const Low& v) {
        Guard g;
        auto it = alpc().views.find(v.base);
        return it != alpc().views.end() && it->second.serial == v.serial && has_view(it->second);
    }
    u64 find_or_map(u64 base, u64 size, u64 serial) {
        for (auto& [low, v] : views_)
            if (v.base == base && v.serial == serial && in_place(low, v)) return low;
        auto mark = std::make_shared<Section>();
        mark->size = size, mark->prot = PAGE_READWRITE;
        u64 low = 0;
        const NTSTATUS s = AddressSpace::get().map_view(low, size, MEM_MAPPED, PAGE_READWRITE, win32k::kSessionFd,
                                                        base - win32k::kSessionBase, true, mark, wow::kZeroBits);
        if (!nt_success(s)) {
            PN_INFO("[alpc] no room for a view of %llu KB below 2 GB (0x%x)", static_cast<unsigned long long>(size >> 10), s);
            return 0;
        }
        views_[low] = {base, serial, std::move(mark), 0};
        return low;
    }
    std::mutex mutex_;  // taken before ke's lock
    std::map<u64, Low> views_;
};
LowViews g_low_views;

// A message is taken out of its queue only when there is a place for its view: first fits() under ke's lock, which says
// no and remembers what is wanted, then make() without it, then the same message again.
class PlaceForView {
public:
    ~PlaceForView() { if (low_) g_low_views.unpin(low_); }
    bool fits(const AlpcMessage* m) {
        if (!wow::active() || !m->view) return true;
        auto it = alpc().views.find(m->view);
        if (it == alpc().views.end() || (low_ && base_ == m->view && serial_ == it->second.serial)) return true;
        base_ = m->view, size_ = it->second.size, serial_ = it->second.serial;
        wanted_ = true;
        return false;
    }
    bool wanted() const { return wanted_; }
    bool make() {
        if (low_) g_low_views.unpin(low_);
        low_ = g_low_views.pin(base_, size_, serial_);
        wanted_ = !low_;
        return low_;
    }

private:
    u64 base_ = 0, size_ = 0, serial_ = 0, low_ = 0;
    bool wanted_ = false;
};

// The message brings its view no longer.
void drop_view(AlpcMessage* m) {
    const u64 base = m->view;
    m->view = 0;
    auto it = alpc().views.find(base);
    if (!base || it == alpc().views.end()) return;
    it->second.messages--;
    free_if_unused(base);
}

// This process is done with the view that came with a message.
bool release_view(u32 message) {
    for (auto& [base, v] : alpc().views)
        for (auto r = v.readers.begin(); r != v.readers.end(); ++r)
            if (r->message == message && r->pid == process().pid) {
                v.readers.erase(r);
                free_if_unused(base);
                return true;
            }
    return false;
}

void unqueue(AlpcMessage* m) {
    if (!m->queued) return;
    auto& q = m->queued->queue;
    if (auto at = std::find(q.begin(), q.end(), m); at != q.end()) q.erase(at);
    m->queued = nullptr;
}

// Also what the other side has not received yet: who waited for an answer gives up when the connection ends.
void destroy(AlpcMessage* m) {
    unqueue(m);
    drop_view(m);
    alpc().messages.erase(m->id);
    unref(m->client);
    shm_delete(m);
}

Port* queue_port(AlpcMessage* m) { return m->to_server ? m->client->connection : m->client; }

void wake(Port* p) {
    if (!p || !p->cell) return;
    ke::changed(p->cell);
    ke::mail(p->cell);
}
// The same when only a thread that waits for this very answer can care.
void wake_reader(Port* p) {
    if (p && p->cell) ke::mail(p->cell);
}

void stand_in_receive(AlpcMessage* m);
void coordinator_receive(AlpcMessage* m);

// Gives a message to the side it is for. The caller wakes this process's own waiters after.
void deliver(AlpcMessage* m) {
    if (!m->to_server && m->client->stand_in) return stand_in_receive(m);
    if (m->to_server && m->client->pdc) return coordinator_receive(m);
    if (m->waited[m->to_server]) {
        m->arrived = true;
        Port* p = m->to_server ? m->client->peer : m->client;
        if (p) p->answers++;
        wake_reader(p);
        wake_reader(m->to_server ? m->client->connection : nullptr);
        return;
    }
    Port* p = queue_port(m);
    if (!p || !p->cell) {  // nobody is there
        if (m->waited[!m->to_server]) m->failed = true;
        else destroy(m);
        return;
    }
    unqueue(m);
    p->queue.push_back(m);
    m->queued = p;
    p->arrivals++;
    wake(p);
}

AlpcMessage* new_message(Port* client, bool to_server) {
    auto* m = shm_new<AlpcMessage>();
    AlpcState& a = alpc();
    do a.next_id = (a.next_id + 4) & 0x7FFFFFFF;
    while (!a.next_id || a.messages.count(a.next_id));
    m->id = a.next_id;
    m->client = client;
    m->token = client->token;
    client->refs++;
    m->to_server = to_server;
    a.messages[m->id] = m;
    return m;
}

// The kernel as the processes that Windows has around a session and we do not, towards the local
// session manager service.
//
// A session's csrss connects, asks for something to do, and answers with the next question.
// Messages have {number, command, answered or to be:8, status, ...} after the header; the command
// 0 is the question. What there is to do concerns terminal services, so that everything went well
// is all there is to say.
//
// The winlogon of the user's session makes two calls by local RPC, each on a connection of its own:
// the terminal is there, and the user, whose token the second connection has, has logged on.
void stand_in_send(Port* p, std::vector<u8> d) {
    AlpcMessage* m = new_message(p, true);
    m->type = LPC_REQUEST;
    m->pid = p->pid;
    m->tid = p->tid;
    u32 total = static_cast<u32>(d.size()), lengths = (total - pm::Size) | total << 16;
    std::memset(d.data(), 0, pm::Size);
    std::memcpy(d.data(), &lengths, 4);
    m->data.assign(d.begin(), d.end());
    deliver(m);
}

void set32(std::vector<u8>& d, u32 at, u32 v) { std::memcpy(d.data() + at, &v, 4); }
u32 get32(const AlpcMessage* m, u32 at) {
    u32 v = 0;
    if (m->data.size() >= at + 4) std::memcpy(&v, m->data.data() + at, 4);
    return v;
}

void stand_in_ask(Port* p, std::vector<u8> d) {
    d.resize(0x4070);
    set32(d, pm::Size + 4, 0);
    set32(d, pm::Size + 12, st::SUCCESS);
    stand_in_send(p, std::move(d));
}

constexpr u32 LRPC_REQUEST = 0, LRPC_BIND = 1, LRPC_RESPONSE = 3;

void stand_in_bind(Port* p) {
    static constexpr u8 terminal[16] = {0x15, 0x55, 0xF2, 0x11, 0x79, 0xC8, 0x0A, 0x40, 0x98, 0x9E, 0xB0, 0x74, 0xD5, 0xF0, 0x92, 0xFE};
    static constexpr u8 notify[16] = {0xB5, 0x6D, 0xAC, 0xC9, 0xB7, 0x82, 0x55, 0x4E, 0xAE, 0x8A, 0xE4, 0x64, 0xED, 0x7B, 0x42, 0x77};
    std::vector<u8> d(112);
    set32(d, pm::Size, LRPC_BIND);
    std::memcpy(d.data() + pm::Size + 12, p->stand_in == Port::Terminal ? terminal : notify, 16);
    set32(d, pm::Size + 28, 1);        // the interface's version
    set32(d, pm::Size + 32, 1);        // NDR
    set32(d, pm::Size + 36, 0x10000);  // the numbers of NDR and NDR64
    stand_in_send(p, std::move(d));
}

void stand_in_call(Port* p) {
    std::vector<u8> d(104);
    set32(d, pm::Size, LRPC_REQUEST);
    set32(d, pm::Size + 12, 1);  // the call's number
    set32(d, pm::Size + 20, p->stand_in == Port::Terminal ? 1 : 4);
    // Logged on: three numbers, and an array with its length and size
    if (p->stand_in == Port::Logon) {
        d.resize(104 + 20);
        set32(d, pm::Size + 8, 1);  // for an object, whose identifier is its name
        std::memcpy(d.data() + pm::Size + 0x30, "termsrv", 7);
    }
    stand_in_send(p, std::move(d));
}

void stand_in_connect(u64 pid, Port::StandIn as);

void stand_in_receive(AlpcMessage* m) {
    Port* p = m->client;
    if (m->type == LPC_CONNECTION_REPLY) {
        if (p->accepted <= 0) PN_INFO("[port] the session manager service refused process %llx", (unsigned long long)p->pid);
        else if (p->stand_in == Port::Csrss) stand_in_ask(p, {});
        else stand_in_bind(p);
    } else if (m->type == LPC_PORT_CLOSED) {
    } else if (p->stand_in == Port::Csrss) {
        PN_TRACE("    session %u is told %u", p->pid == 0x28 ? 0 : 1, get32(m, pm::Size + 4));
        stand_in_ask(p, {m->data.begin(), m->data.end()});
    } else if (get32(m, pm::Size) == LRPC_BIND) {
        if (get32(m, pm::Size + 4)) PN_INFO("[port] the session manager service does not have what winlogon calls");
        else stand_in_call(p);
    } else {
u32 type = get32(m, pm::Size), result = get32(m, type == LRPC_RESPONSE ? 104 : pm::Size + 8);
        if (type != LRPC_RESPONSE || result)
            PN_INFO("[port] winlogon's %s: message %u, error %x", p->stand_in == Port::Terminal ? "terminal" : "logon", type, result);
        if (p->stand_in == Port::Terminal) std::thread(stand_in_connect, p->pid, Port::Logon).detach();
    }
    destroy(m);
}

// What a client of the power dependency coordinator sends is answered on the spot.
void coordinator_receive(AlpcMessage* m) {
    m->to_server = false;
    if (m->type == LPC_CONNECTION_REQUEST) {
        m->type = LPC_CONNECTION_REPLY;
    } else if (m->type == LPC_REQUEST && pdc_answer(*m->client->pdc, m->data.data(), m->data.size())) {
        m->type = LPC_REPLY;
    } else {
        if (m->waited[0]) m->failed = true;
        else destroy(m);
        return;
    }
    m->final = true;
    deliver(m);
}

void announce_close(Port* client, bool to_server) {
    AlpcMessage* m = new_message(client, to_server);
    m->type = LPC_PORT_CLOSED;
    m->final = true;
    m->data.assign(pm::Size, 0);
    auto* d = reinterpret_cast<u16*>(m->data.data());
    d[0] = 0;
    d[1] = pm::Size;
    m->pid = client->pid;
    m->tid = client->tid;
    deliver(m);
}

// A request that will have no answer goes back to a client that does not stand and wait for it: only with that does rpcrt4
// end an asynchronous call, or give up a connection that it is making. Until now it got nothing, and who waited for the
// call waited forever.
void give_back(AlpcMessage* m) {
    unqueue(m);
    drop_view(m);  // the handles go when it is taken: see let_go()
    m->type = LPC_CANCELED;
    m->to_server = false;
    m->final = true;
    m->data.assign(pm::Size, 0);
    m->data[pm::TotalLength] = pm::Size;
    deliver(m);
}

// Ends a connection: what waits for the other side fails.
void disconnect(Port* p) {
    if (p->kind == Port::Connection || p->disconnected) return;
    Port* client = p->kind == Port::Client ? p : p->peer;
    p->disconnected = true;
    if (p->peer) p->peer->disconnected = true;
    if (!client) return;
    std::vector<AlpcMessage*> of;
    for (auto& [id, m] : alpc().messages)
        if (m->client == client) of.push_back(m);
    const bool there = p->kind == Port::Server && client->cell && !client->stand_in;  // the server goes, the client does not
    for (AlpcMessage* m : of) {
        if (m->waited[0] || m->waited[1]) {
            if (!m->arrived) m->failed = true;
        } else if (there && m->to_server && !m->final) {
            give_back(m);  // before the client hears of the end: that has to be the last one
        } else if (!m->queued) {
            destroy(m);  // waited for an answer that no one will give
        }
    }
    if (p->kind == Port::Client && p->accepted > 0) announce_close(client, true);
    if (p->kind == Port::Server) announce_close(client, false);
    wake(client);
    wake(client->peer);
    wake(client->connection);
}

void drop_views(Port* p) {
    auto& v = alpc().views;
    for (auto it = v.begin(); it != v.end();) {
        const u64 base = it->first;
        View& view = (it++)->second;
        if (view.owner == p) view.owner = nullptr;
        for (auto r = view.readers.begin(); r != view.readers.end();) r = r->port == p ? view.readers.erase(r) : r + 1;
        free_if_unused(base);
    }
}

std::shared_ptr<PortObject> port_of(u64 h, NTSTATUS& s) { return ref_as<PortObject>(h, ObjType::Port, s); }

// After a change under the lock: this process's own threads.
void wake_self() {
    alpc_announce();
    wake_shared();
}

std::shared_ptr<Object> make_port(Port* p) {
    Cell* c = ke::new_port_cell();
    c->port = p;
    p->cell = c;
    return ke::proxy(c);
}

u64 attribute(u64 attrs, u32 which) {  // like AlpcGetMessageAttribute
    if (!attrs) return 0;
    u32 have = *gp<u32>(attrs);
    if (!(have & which)) return 0;
    constexpr std::pair<u32, u32> order[] = {{ATTR_SECURITY, 0x18}, {ATTR_VIEW, 0x20},  {ATTR_CONTEXT, 0x20},
                                             {ATTR_HANDLE, 0x18},   {ATTR_TOKEN, 0x18}, {ATTR_DIRECT, 8},
                                             {ATTR_WORK, 8}};
    u64 at = attrs + 8;
    for (auto [bit, size] : order) {
        if (bit == which) return at;
        if (have & bit) at += size;
    }
    return 0;
}

// Messages of 32-bit programs. wow64.dll hands them over as they are and says so in the highest bit of the flags. The
// attributes are 32-bit ones then. The header is too, unless the next bit says that it is not: rpcrt4 has the 64-bit one
// everywhere, CoreMessaging has not. Everything here goes by copies in the 64-bit form, which these two classes make.
constexpr u32 kFrom32 = 0x80000000, kWideHeader = 0x40000000;

class MessageCopy {
public:
    // `size` is the address of how large their buffer is, if an answer comes back in it.
    MessageCopy(u64 theirs, u64 size, u32 flags, bool sends) : at_(theirs), size_at_(size) {
        if (!theirs || (flags & (kFrom32 | kWideHeader)) != kFrom32) return;
        theirs_ = theirs, size_ = size;
        const u16 n = sends ? *gp<u16>(theirs) : 0, total = sends ? *gp<u16>(theirs + pm::TotalLength) : 0;
        const u64 room = size ? std::min<u64>(*gp<u64>(size), 0xFFFF) : 0xFFFF - kLess;
        copy_.resize(std::max<u64>(pm::Size + n, room + kLess));
        at_ = reinterpret_cast<u64>(copy_.data());
        if (size) wide_size_ = room + kLess, size_at_ = reinterpret_cast<u64>(&wide_size_);
        if (!sends) return;
        const u32* from = gp<u32>(theirs);
        *gp<u16>(at_ + pm::DataLength) = n;
        // Data that does not fit into their message does not fit into this one: gather() sees it.
        *gp<u16>(at_ + pm::TotalLength) = static_cast<u16>(total ? std::min<u32>(total + kLess, pm::Size + n) : pm::Size + n);
        *gp<u32>(at_ + pm::Type) = from[1];
        *gp<u64>(at_ + pm::ClientId) = from[2];
        *gp<u64>(at_ + pm::ClientId + 8) = from[3];
        *gp<u32>(at_ + pm::MessageId) = from[4];
        *gp<u64>(at_ + pm::CallbackId) = from[5];
        std::memcpy(gp<void>(at_ + pm::Size), gp<void>(theirs + kSize), n);
    }
    operator u64() const { return at_; }
    u64 size() const { return size_at_; }
    void back(NTSTATUS s) {
        if (!theirs_) return;
        if (size_ && (s == st::SUCCESS || s == st::BUFFER_TOO_SMALL)) *gp<u64>(size_) = wide_size_ - std::min<u64>(wide_size_, kLess);
        if (s != st::SUCCESS) return;
        constexpr u16 kShortHeader = 0x1000;  // the type says it, as on Windows
        const u16 n = *gp<u16>(at_ + pm::DataLength), info = *gp<u16>(at_ + pm::DataInfoOffset);
        u32* to = gp<u32>(theirs_);
        *gp<u16>(theirs_ + pm::DataLength) = n;
        *gp<u16>(theirs_ + pm::TotalLength) = kSize + n;
        *gp<u16>(theirs_ + pm::Type) = *gp<u16>(at_ + pm::Type) | kShortHeader;
        *gp<u16>(theirs_ + pm::DataInfoOffset) = info ? info - kLess : 0;
        to[2] = *gp<u32>(at_ + pm::ClientId), to[3] = *gp<u32>(at_ + pm::ClientId + 8);
        to[4] = *gp<u32>(at_ + pm::MessageId), to[5] = *gp<u32>(at_ + pm::CallbackId);
        std::memcpy(gp<void>(theirs_ + kSize), gp<void>(at_ + pm::Size), n);
    }

private:
    static constexpr u32 kSize = 0x18, kLess = pm::Size - kSize;
    u64 at_, size_at_, theirs_ = 0, size_ = 0, wide_size_ = 0;
    std::vector<u8> copy_;
};

class MessageAttributes {
public:
    MessageAttributes(u64 theirs, bool from32) : at_(theirs), theirs_(from32 ? theirs : 0) {
        if (!theirs_) return;
        at_ = reinterpret_cast<u64>(copy_);
        std::memcpy(copy_, gp<void>(theirs_), 8);
        each(~0u, [](u8* wide, u8* narrow, const Field& f) {
            u64 v = 0;
            std::memcpy(&v, narrow + f.narrow, std::min<u32>(f.size, 8));
            if (f.size == 4 && f.kind == Handle) v = static_cast<u64>(static_cast<i64>(static_cast<i32>(v)));
            std::memcpy(wide + f.wide, &v, f.kind == Plain ? f.size : 8);
        });
    }
    operator u64() const { return at_; }
    // Hands back those of `which` that are valid. All: and which ones that are, as after a message was received.
    void back(u32 which = ~0u) {
        if (!theirs_) return;
        if (which == ~0u) std::memcpy(gp<void>(theirs_), copy_, 8);
        each(which & *gp<u32>(at_ + 4), [](u8* wide, u8* narrow, const Field& f) { std::memcpy(narrow + f.narrow, wide + f.wide, f.size); });
    }

private:
    enum Kind : u8 { Plain, Pointer, Handle };
    struct Field { u8 narrow, wide, size; Kind kind; };
    struct Record { u32 bit, narrow, wide; Field fields[5]; };
    static constexpr Record kRecords[] = {
        {ATTR_SECURITY, 0xC, 0x18, {{0, 0, 4, Plain}, {4, 8, 4, Pointer}, {8, 0x10, 4, Handle}}},
        {ATTR_VIEW, 0x10, 0x20, {{0, 0, 4, Plain}, {4, 8, 4, Handle}, {8, 0x10, 4, Pointer}, {0xC, 0x18, 4, Pointer}}},
        {ATTR_CONTEXT, 0x14, 0x20, {{0, 0, 4, Pointer}, {4, 8, 4, Pointer}, {8, 0x10, 4, Plain}, {0xC, 0x14, 4, Plain}, {0x10, 0x18, 4, Plain}}},
        {ATTR_HANDLE, 0x10, 0x18, {{0, 0, 4, Plain}, {4, 8, 4, Handle}, {8, 0x10, 4, Plain}, {0xC, 0x14, 4, Plain}}},
        {ATTR_TOKEN, 0x18, 0x18, {{0, 0, 8, Plain}, {8, 8, 8, Plain}, {0x10, 0x10, 8, Plain}}},
        {ATTR_DIRECT, 4, 8, {{0, 0, 4, Handle}}},
        {ATTR_WORK, 8, 8, {{0, 0, 8, Plain}}}};

    template <typename F>
    void each(u32 which, F convert) {
        const u32 have = *reinterpret_cast<u32*>(copy_);
        u32 narrow = 8, wide = 8;
        for (const Record& r : kRecords) {
            if (!(have & r.bit)) continue;
            if (which & r.bit)
                for (const Field& f : r.fields)
                    if (f.size) convert(copy_ + wide, gp<u8>(theirs_ + narrow), f);
            narrow += r.narrow, wide += r.wide;
        }
    }

    u64 at_, theirs_;
    alignas(8) u8 copy_[0xA8] = {};
};
struct Attached {  // as AlpcMessage::Attached, outside shared memory
    std::string handle;
    i32 from = 0;
    u32 type = 0;
};

// Security contexts: as whom a client sends, taken when it makes one. Messages name them.
std::mutex g_contexts_mutex;
std::map<u64, u64> g_contexts;  // handle -> token_state()
// In place of a handle: whoever the sending thread is now, for this one message. rpcrt4 sends the first call
// of a binding with static tracking this way, on a connection that it may have made as somebody else.
constexpr i64 kSenderNow = -2;

// Of an ALPC_SECURITY_ATTR {Flags, QoS, ContextHandle}; without a QoS what the port was opened with.
u8 level_of(u64 attr, u8 port) {
    const u64 qos = *gp<u64>(attr + 8);
    return qos ? static_cast<u8>(*gp<u32>(qos + 4) & 3) : port;
}

// Of ALPC_PORT_ATTRIBUTES {Flags, QoS, ...}
u8 level_of_port(u64 attrs) { return attrs && *gp<u32>(attrs + 4) ? static_cast<u8>(*gp<u32>(attrs + 8) & 3) : 2; }

u64 new_security_context(u64 attr, u8 port) {
    static u64 next = 0x10;
    u64 token = sender_now(level_of(attr, port));
    std::lock_guard lk(g_contexts_mutex);
    g_contexts[next] = token;
    return next++;
}

struct Outgoing {  // gathered before the lock is taken
    std::vector<u8> data;
    u64 view = 0, view_size = 0;
    u32 view_flags = 0;
    u64 context = 0;
    bool has_context = false;
    u64 token = 0;
    bool has_token = false;
    std::vector<Attached> attached;
};

NTSTATUS attach(Outgoing& o, u32 flags, u64 h, u32 type, u32 access) {
    HandleEntry e;
    if (h == kCurrentProcess) e = {process_ref(), 0x1FFFFF, 0};
    else if (h == kCurrentThread) e = {find_thread(t_self->tid), 0x1FFFFF, 0};
    else if (!handles().entry(h, e)) return st::INVALID_HANDLE;
    if (!(flags & 0x10000)) e.access = access;
    SpecHandle d;
    d.access = e.access;
    std::vector<int> fds;
    if (!ke::encode_object(e.obj, d, fds)) return st::NOT_SUPPORTED;
    Attached a;
    a.type = type;
    if (!fds.empty()) {
        // Descriptors do not go into shared memory. A handle of our own keeps the object
        // until the receiver fetches it.
        for (int fd : fds) ::close(fd);
        d = {};
        d.value = handles().insert(e.obj, e.access);
        a.from = getpid();
    }
    a.handle = encode_handle(d);
    o.attached.push_back(std::move(a));
    return st::SUCCESS;
}

NTSTATUS gather(u64 msg, u64 attrs, u8 level, Outgoing& o) {
    u16 total = *gp<u16>(msg + pm::TotalLength), len = *gp<u16>(msg + pm::DataLength);
    if (total < pm::Size) total = static_cast<u16>(pm::Size + len);
    if (total < pm::Size || len > total - pm::Size) {
        PN_INFO("[alpc] a message of %u bytes that says it carries %u is not sent", total, len);
        return st::INVALID_PARAMETER;
    }
    o.data.assign(gp<u8>(msg), gp<u8>(msg) + total);
    if (!attrs) return st::SUCCESS;
    u32 valid = *gp<u32>(attrs + 4);
    if (valid & ATTR_SECURITY)
        if (u64 a = attribute(attrs, ATTR_SECURITY)) {  // {Flags, QoS, ContextHandle}
            if (*gp<u32>(a) & 0x20000) *gp<u64>(a + 0x10) = new_security_context(a, level);
            if (*gp<i64>(a + 0x10) == kSenderNow) {
                o.token = sender_now(level_of(a, level));
            } else {
                std::lock_guard lk(g_contexts_mutex);
                auto it = g_contexts.find(*gp<u64>(a + 0x10));
                if (it == g_contexts.end()) {
                    PN_INFO("[port] no security context %llx", static_cast<unsigned long long>(*gp<u64>(a + 0x10)));
                    return st::INVALID_HANDLE;
                }
                o.token = it->second;
            }
            o.has_token = true;
            PN_TRACE("    security context %llx flags %x token %llx", static_cast<unsigned long long>(*gp<u64>(a + 0x10)),
                     *gp<u32>(a), static_cast<unsigned long long>(o.token));
        }
    if (valid & ATTR_VIEW)
        if (u64 a = attribute(attrs, ATTR_VIEW)) {
            o.view_flags = *gp<u32>(a);
            o.view = g_low_views.from(*gp<u64>(a + 0x10));
            o.view_size = *gp<u64>(a + 0x18);
            Guard g;
            if (o.view && !view_to_send(o.view, o.view_size)) {
                PN_INFO("[alpc] a message with %llx bytes at %llx is not sent: this process has no such view",
                        static_cast<unsigned long long>(o.view_size), static_cast<unsigned long long>(o.view));
                return st::INVALID_PARAMETER;
            }
        }
    if (valid & ATTR_CONTEXT)
        if (u64 a = attribute(attrs, ATTR_CONTEXT)) {
            o.context = *gp<u64>(a + 8);
            o.has_context = true;
        }
    if (valid & ATTR_HANDLE)
        if (u64 a = attribute(attrs, ATTR_HANDLE)) {
            // {Flags, Handle, ObjectType, DesiredAccess}; flags: 0x10000 same access,
            // 0x20000 same attributes, 0x40000 indirect (an array), 0x80000 inherit
            u32 flags = *gp<u32>(a), type = *gp<u32>(a + 0x10);
            u64 h = *gp<u64>(a + 8);
            // Type 0: the receiver of the message wants no more of its handles. The rest is not filled in then.
            if (!type) return st::SUCCESS;
            if (!(flags & 0x40000)) return attach(o, flags, h, type, *gp<u32>(a + 0x14));
            if (type > 64) return st::INVALID_PARAMETER;  // how many there are
            for (u32 i = 0; i < type; ++i) {              // {Flags, Handle, ObjectType, DesiredAccess}
                u32* one = gp<u32>(h + i * 0x10);
                NTSTATUS s = attach(o, one[0], static_cast<u64>(static_cast<i64>(static_cast<i32>(one[1]))), one[2], one[3]);
                if (!nt_success(s)) return s;
            }
        }
    return st::SUCCESS;
}

void put(AlpcMessage* m, const Outgoing& o, bool from_server) {
    m->data.assign(o.data.begin(), o.data.end());
    View* v = o.view ? view_to_send(o.view, o.view_size) : nullptr;  // again: another thread may have deleted it since
    if (v) v->messages++;
    drop_view(m);
    m->view = v ? o.view : 0;
    m->view_size = v ? o.view_size : 0;
    if (v && o.view_flags & VIEW_AUTO_RELEASE && v->owner_pid == process().pid) v->owner = nullptr;
    if (o.has_context) m->context[from_server] = o.context;
    m->attached.clear();
    for (const Attached& a : o.attached) {
        auto& to = m->attached.emplace_back();
        to.handle.assign(a.handle.begin(), a.handle.end());
        to.from = a.from;
        to.type = a.type;
    }
    m->pid = process().pid;
    m->tid = t_self ? t_self->tid : 0;
    if (!from_server && o.has_token) m->token = o.token;
    else if (!from_server && m->client->dynamic) m->token = sender_now(m->client->level);
}

// The handles that came to ports with PORT_INDIRECT_HANDLES. The program asks for them by message, and
// then sends the message once more to say that it has them.
struct Received {
    u64 handle = 0;
    u32 type = 0, access = 0;
};
std::mutex g_received_mutex;
std::map<u32, std::vector<Received>> g_received;  // by message id

struct Incoming {  // taken out under the lock, written to the program after it
    std::vector<u8> data;
    u32 id = 0, sequence = 0;
    u64 port_context = 0, context = 0, pid = 0, tid = 0, view = 0, view_size = 0, token = 0;
    std::vector<Attached> attached;
};

// Takes what a message brings, at a port. It stays known if an answer is due.
void take(Port* p, AlpcMessage* m, Incoming& in) {
    in.data.assign(m->data.begin(), m->data.end());
    in.id = m->id;
    // A request to connect belongs to no connection yet.
    if (m->type != LPC_CONNECTION_REQUEST) in.sequence = ++m->client->taken[m->to_server];
    in.pid = m->pid;
    in.tid = m->tid;
    in.context = m->context[m->to_server];
    in.port_context = m->to_server ? m->client->context : 0;
    in.view = m->view;
    in.view_size = m->view_size;
    in.token = m->token;
    for (auto& a : m->attached) in.attached.push_back({std::string(a.handle.begin(), a.handle.end()), a.from, a.type});
    m->attached.clear();
    if (auto it = alpc().views.find(m->view); m->view && it != alpc().views.end())
        it->second.readers.push_back({p, process().pid, m->id});
    drop_view(m);
    u16 type = m->type;
    if (!m->final) type |= LPC_CONTINUATION_REQUIRED;
    std::memcpy(in.data.data() + pm::Type, &type, 2);
    std::memcpy(in.data.data() + pm::ClientId, &in.pid, 8);
    std::memcpy(in.data.data() + pm::ClientId + 8, &in.tid, 8);
    std::memcpy(in.data.data() + pm::MessageId, &in.id, 4);
    std::memset(in.data.data() + pm::MessageId + 4, 0, 4);
    std::memset(in.data.data() + pm::CallbackId, 0, 8);
    m->arrived = false;
    if (m->final) destroy(m);
}

// Makes a handle here for an object that came with a message. Null if it could not be had.
Received receive(const Attached& from) {
    SpecHandle d;
    size_t at = 0;
    decode_handle(from.handle, at, d);
    std::shared_ptr<Object> o;
    u32 access = d.access;
    if (from.from == getpid()) {
        HandleEntry e;
        if (handles().entry(d.value, e)) o = e.obj, access = e.access;
        handles().close(d.value);
    } else if (from.from) {
        ke::Message q, r;
        q.op = RpcOp::TakeHandle;
        q.a[0] = d.value;
        q.a[1] = 1;  // and close it there
        if (ke::call(from.from, q, r) && !r.objects.empty()) {
            o = ke::decode_object(r.objects[0], r.fds);
            access = r.objects[0].access;
        }
        for (int fd : r.fds)
            if (fd >= 0) ::close(fd);
    } else {
        std::vector<int> none;
        o = ke::decode_object(d, none);
    }
    if (o && !nt_success(open_rights(*o, access))) o = nullptr;
    return {o ? handles().insert(o, access) : 0, from.type, access};
}

// Of a message that nobody has received: the handles that this process, the sender, has kept for that. An object with a
// descriptor stays open as long, and who reads from a pipe would wait for its end.
void let_go(std::vector<Attached>& attached) {
    for (const Attached& one : attached) {
        SpecHandle d;
        size_t at = 0;
        decode_handle(one.handle, at, d);
        if (one.from == getpid()) handles().close(d.value);
    }
    attached.clear();
}

void give(Port* p, Incoming& in, u64 msg, u64 attrs) {
    if (in.data[pm::Type] == LPC_CANCELED) let_go(in.attached);
    std::memcpy(gp<void>(msg), in.data.data(), in.data.size());
    const u64 view = in.view && attribute(attrs, ATTR_VIEW) ? g_low_views.at(in.view) : 0;
    if (in.view && !view) {  // it does not want to know, or has no room for it
        Guard g;
        release_view(in.id);
    }
    if (!attrs) return;
    u32 valid = 0;
    if (u64 a = attribute(attrs, ATTR_CONTEXT)) {
        *gp<u64>(a) = in.port_context;
        *gp<u64>(a + 8) = in.context;
        *gp<u32>(a + 0x10) = in.sequence;
        *gp<u32>(a + 0x14) = in.id;
        *gp<u32>(a + 0x18) = 0;
        valid |= ATTR_CONTEXT;
    }
    if (u64 a = attribute(attrs, ATTR_VIEW); a && view) {
        *gp<u32>(a) = 0;
        *gp<u64>(a + 8) = 0;
        *gp<u64>(a + 0x10) = view;
        *gp<u64>(a + 0x18) = in.view_size;
        valid |= ATTR_VIEW;
    }
    // ATTR_TOKEN is never valid. rpcrt4 asks for it with a buffer that has no room for it.
    if (u64 a = attribute(attrs, ATTR_HANDLE); a && !in.attached.empty()) {
        std::vector<Received> got;
        for (const Attached& one : in.attached) got.push_back(receive(one));
        valid |= ATTR_HANDLE;
        if (p->flags & PORT_INDIRECT_HANDLES) {
            *gp<u32>(a) = 0x40000;
            *gp<u64>(a + 8) = 0;
            *gp<u32>(a + 0x10) = static_cast<u32>(got.size());
            *gp<u32>(a + 0x14) = 0;
            std::lock_guard lk(g_received_mutex);
            if (g_received.size() >= 256) g_received.erase(g_received.begin());  // never asked for
            g_received[in.id] = std::move(got);
        } else {
            *gp<u32>(a) = 0;
            *gp<u64>(a + 8) = got[0].handle;
            *gp<u32>(a + 0x10) = got[0].type;
            *gp<u32>(a + 0x14) = got[0].access;
        }
    }
    *gp<u32>(attrs + 4) = valid;
}

// Waits until ready() (called under both locks) is true. PENDING while it is not.
template <typename F>
NTSTATUS wait_until(Call& c, u64 timeout_ptr, bool alertable, F ready) {
    Clock::time_point deadline;
    bool timed = deadline_of(timeout_ptr, deadline);
    std::unique_lock lk(wait_mutex());
    for (;;) {
        u32 seen = ke::mail_seen();
        {
            Guard g;
            if (ready()) return st::SUCCESS;
        }
        if (alertable && c.th && !c.th->apcs.empty()) {
            lk.unlock();
            if (deliver_apc(c.uc, st::USER_APC)) c.replaced = true;
            return st::USER_APC;
        }
        if (timed && Clock::now() >= deadline) return st::TIMEOUT;
        lk.unlock();
        ke::wait_mail(seen, timed ? &deadline : nullptr);
        lk.lock();
    }
}

void trace(const char* what, Port* p, u32 id, u16 type, size_t n) {
    PN_TRACE("    alpc %s %s id %x type %x %zu bytes", what,
             p && p->cell ? narrow(str((p->connection ? p->connection : p)->cell ? (p->connection ? p->connection : p)->cell->name : sstring())).c_str() : "",
             id, type, n);
}

// POCKETNT_ALPCDUMP=CoreUI: a traced program logs the content of what goes to and comes from ports with that in their name.
void dump(Port* p, const u8* d, size_t n) {
    static const char* wanted = std::getenv("POCKETNT_ALPCDUMP");
    if (!wanted || g_verbose < 2 || !p) return;
    if (p->connection) p = p->connection;
    if (!p->cell || !std::strstr(narrow(str(p->cell->name)).c_str(), wanted)) return;
    std::string line;
    for (size_t i = 0; i < n; ++i) {
        char hex[4];
        std::snprintf(hex, sizeof hex, "%02x%s", d[i], i % 4 == 3 ? " " : "");
        line += hex;
        if (i % 32 != 31 && i + 1 != n) continue;
        PN_TRACE("      %03zx %s", i & ~size_t(31), line.c_str());
        line.clear();
    }
}

// Sends a message or an answer. wait_id gets the identity of one that the caller waits for.
NTSTATUS send_message(Port* p, u32 flags, u64 send, u64 attrs, u32& wait_id) {
    int side = p->kind != Port::Client;
    Outgoing o;
    NTSTATUS s = gather(send, attrs, p->level, o);
    if (!nt_success(s)) return s;
    std::lock_guard lk(wait_mutex());
    Guard g;
    if (p->disconnected) return st2::PORT_DISCONNECTED;
    u32 id = *gp<u32>(send + pm::MessageId);
    AlpcMessage* m = nullptr;
    const bool done = id && o.view_flags & VIEW_UNMAP_EXISTING;  // with the view that came with the message
    if (id) {
        auto it = alpc().messages.find(id);
        if (it == alpc().messages.end() || (p->kind == Port::Client && it->second->client != p)) {
            const bool released = done && release_view(id);
            {
                std::lock_guard received(g_received_mutex);
                if (g_received.erase(id)) return st::SUCCESS;  // the receiver has its handles
            }
            if (released) return st::SUCCESS;
            PN_INFO("[alpc] an answer to message %x, which nobody waits for (flags %x)", id, flags);
            return side ? st2::PORT_DISCONNECTED : st2::LPC_REPLY_MISMATCH;  // the client is gone
        }
        m = it->second;
        m->type = flags & ALPC_MSGFLG_SYNC_REQUEST ? LPC_REQUEST : LPC_REPLY;
    } else {
        // A server that sends to its connection port writes to itself: it wakes one of its threads.
        Port* client = p->kind == Port::Server ? p->peer : p;
        if (!client) return st2::PORT_DISCONNECTED;
        m = new_message(client, !side);
        m->type = flags & ALPC_MSGFLG_RELEASE_MESSAGE ? LPC_DATAGRAM : LPC_REQUEST;
    }
    put(m, o, side);
    if (done) release_view(id);  // not before: it can be the same view that goes back
    m->to_server = !side;
    m->final = flags & ALPC_MSGFLG_RELEASE_MESSAGE;
    m->waited[side] = flags & ALPC_MSGFLG_SYNC_REQUEST;
    m->arrived = false;
    trace("sends to", p, m->id, m->type, m->data.size());
    dump(p, reinterpret_cast<const u8*>(m->data.data()), m->data.size());
    if (flags & ALPC_MSGFLG_SYNC_REQUEST) wait_id = m->id;
    // What the program sent now has its identity.
    *gp<u32>(send + pm::MessageId) = m->id;
    // Its context too: rpcrt4 cancels an asynchronous call by it, and waits until it is there.
    if (u64 a = attribute(attrs, ATTR_CONTEXT); a && (*gp<u32>(attrs + 4) & ATTR_CONTEXT)) {
        *gp<u32>(a + 0x10) = 0;
        *gp<u32>(a + 0x14) = m->id;
        *gp<u32>(a + 0x18) = 0;
    }
    deliver(m);
    wake_self();
    return st::SUCCESS;
}

// A callback of the thread pool can leave its answer to the pool, to be sent once the callback is over
// (TpCallbackSendAlpcMessageOnCompletion; rpcrt4 does). The pool counts what was left to it and marks what it sends, and before
// a server closes its port TpWaitForAlpcCompletion has the kernel wait until as many have come. Else the last answers go to a
// handle that is closed, or is something else by then. Counted once it is sent, also when that failed: ntoskrnl counts as soon
// as it has the port (140493a90).
void count_promised(Port* p, u32 flags) {
    if (!(flags & ALPC_MSGFLG_TRACK_PORT_REFERENCES)) return;
    std::lock_guard lk(wait_mutex());
    Guard g;
    ++p->promised;
    ke::mail_self();  // who waits is in this process
}

// ntoskrnl waits without a limit, for exactly this number (14046e188). Here it is enough if more have come, and it ends after
// 30 seconds: one at a time, so that the time for which the program was stopped does not count.
NTSTATUS wait_for_promised(Call& c, Port* p, u32 number) {
    for (int n = 0; n < 30; ++n) {
        const i64 second = -10'000'000;
        const NTSTATUS s = wait_until(c, reinterpret_cast<u64>(&second), false, [&] { return static_cast<i32>(p->promised - number) >= 0; });
        if (s != st::TIMEOUT) return s;
    }
    logf("[alpc] a port is closed without the last answers: %u of %u were sent", p->promised, number);
    return st::TIMEOUT;
}

// The security reference monitor. lsass connects to its command port to say who logs on and
// what to audit, and expects a connection from it in return.
// The Power service connects to the kernel's power manager in the same way.
std::shared_ptr<Object> connect_monitor(bool power) {
    auto o = std::make_shared<PortObject>(nullptr);
    o->monitor = true;
    o->power = power;
    if (power) return o;
    std::lock_guard lk(wait_mutex());
    Guard g;
    Cell* cell = ke::find_name(u"\\SeLsaCommandPort");
    if (cell && cell->port) {
        Port* p = shm_new<Port>();
        p->kind = Port::Client;
        p->connection = cell->port;
        p->connection->refs++;
        p->pid = 4;
        p->tid = 8;
        p->token = 1;  // the system
        p->cell = ke::new_port_cell();
        p->cell->in_flight = 1;  // no process holds it: it stays because of this
        p->cell->port = p;
        AlpcMessage* m = new_message(p, true);
        m->type = LPC_CONNECTION_REQUEST;
        m->pid = p->pid;
        m->tid = p->tid;
        m->data.assign(pm::Size, 0);
        m->data[pm::TotalLength] = pm::Size;
        deliver(m);
        wake_self();
    }
    return o;
}

NTSTATUS monitor_send(Call& c, const PortObject& port, u64 send, u64 recv, u64 timeout) {
    // There is never a message from the kernel.
    if (!send) return wait_until(c, timeout, false, [] { return false; });
    u16 total = *gp<u16>(send + pm::TotalLength), len = *gp<u16>(send + pm::DataLength);
    PN_TRACE("    monitor command %x, %u bytes", len >= 4 ? *gp<u32>(send + pm::Size) : 0, len);
    if (port.power) power_message(send + pm::Size, len);
    if (recv) {
        if (recv != send) std::memmove(gp<void>(recv), gp<void>(send), total);
        *gp<u16>(recv + pm::Type) = LPC_REPLY;
        if (len >= 4) *gp<u32>(recv + pm::Size) = st::SUCCESS;
    }
    return st::SUCCESS;
}

// The session manager, whose place the kernel takes. The local session manager service has it start
// csrss and winlogon for a session: SM_API_MSG {header, request, status, session, ..., at 0x138 the ids
// of the two processes}. The kernel stands in for these too.
void stand_in_connect(u64 pid, Port::StandIn as) {
    // The service takes nobody in before it is done with its own part, which it is not yet.
    Port* p = nullptr;
    for (int i = 0; i < 200; ++i, ::usleep(20000)) {
        std::lock_guard lk(wait_mutex());
        Guard g;
        if (p && p->accepted > 0) return;
        if (p && !p->accepted) continue;
        Cell* cell = ke::find_name(as == Port::Csrss ? u"\\SmSsWinStationApiPort" : u"\\RPC Control\\LSMApi");
        if (!cell || !cell->port || cell->port->kind != Port::Connection) continue;
        p = shm_new<Port>();
        p->kind = Port::Client;
        p->stand_in = as;
        p->connection = cell->port;
        p->connection->refs++;
        p->pid = pid;
        p->tid = pid + 4;
        p->token = as == Port::Logon ? user_token_state() : system_token_state();
        p->cell = ke::new_port_cell();
        p->cell->in_flight = 1;  // no process holds it: it stays because of this
        p->cell->port = p;
        AlpcMessage* m = new_message(p, true);
        m->type = LPC_CONNECTION_REQUEST;
        m->pid = p->pid;
        m->tid = p->tid;
        u32 len = as == Port::Csrss ? 0x10 : 0;
        m->data.assign(pm::Size + len, 0);
        m->data[pm::DataLength] = static_cast<u8>(len);
        m->data[pm::TotalLength] = static_cast<u8>(pm::Size + len);
        if (len) m->data[pm::Size] = 1;
        deliver(m);
        wake_self();
    }
}

NTSTATUS sessions_send(Call& c, u64 send, u64 recv, u64 timeout) {
    if (!send) return wait_until(c, timeout, false, [] { return false; });
    u16 total = *gp<u16>(send + pm::TotalLength), len = *gp<u16>(send + pm::DataLength);
    u32 request = len >= 12 ? *gp<u32>(send + pm::Size) : 0;
    PN_TRACE("    session manager request %u, session %x", request, len >= 12 ? *gp<u32>(send + 0x30) : 0);
    if (!recv) return st::SUCCESS;
    if (recv != send) std::memmove(gp<void>(recv), gp<void>(send), total);
    *gp<u16>(recv + pm::Type) = LPC_REPLY;
    if (len < 12) return st::SUCCESS;
    *gp<u32>(recv + 0x2C) = st::SUCCESS;
    if (request == 5 && total >= 0x148) {
        if (*gp<u32>(recv + 0x30) == ~0u) *gp<u32>(recv + 0x30) = 1;  // the only one with a user
        bool user = *gp<u32>(recv + 0x30) != 0;
        *gp<u64>(recv + 0x138) = user ? 0x40 : 0x30;
        *gp<u64>(recv + 0x140) = user ? 0x38 : 0x28;
        std::thread(stand_in_connect, user ? 0x38 : 0x28, Port::Csrss).detach();
        if (user) std::thread(stand_in_connect, 0x40, Port::Terminal).detach();
    }
    return st::SUCCESS;
}

// wininit, whose place the kernel takes too. lsass asks it for the key that its databases are encrypted with, which
// a machine could also have on a diskette or make from a password, and tells it whether that was the right one:
// {header, status, request, kind of key, room, length, key}, or from the kind on {status}.
NTSTATUS wininit_send(Call& c, u64 send, u64 recv, u64 timeout) {
    if (!send) return wait_until(c, timeout, false, [] { return false; });
    u16 total = *gp<u16>(send + pm::TotalLength);
    if (total != kKeyMessage) return st::INVALID_PARAMETER;
    u32 request = *gp<u32>(send + 0x2C), room = *gp<u32>(send + 0x34);
    if (!recv) return st::SUCCESS;
    if (recv != send) std::memmove(gp<void>(recv), gp<void>(send), total);
    *gp<u16>(recv + pm::Type) = LPC_REPLY;
    *gp<u32>(recv + 0x28) = st::SUCCESS;
    if (request == 1 && *gp<u32>(send + 0x30)) PN_INFO("[port] lsass says about its key: %x", *gp<u32>(send + 0x30));
    if (request) return st::SUCCESS;
    u8 key[16];
    if (!boot_key(key)) *gp<u32>(recv + 0x28) = st::UNSUCCESSFUL;
    *gp<u32>(recv + 0x38) = std::min<u32>(room, sizeof key);
    std::memcpy(gp<void>(recv + 0x3C), key, std::min<u32>(room, sizeof key));
    return st::SUCCESS;
}

std::atomic<bool> g_reads_events{false};

// Whether a port is one of Windows' services', which then start and get the time they need.
bool wait_for_service(const std::u16string& name) {
    if (g_config.phone_boot) return false;
    static const std::u16string rpc = u"\\RPC CONTROL\\";
    std::u16string upper = upcase(name);
    if (upper.compare(0, rpc.size(), rpc) != 0) return false;
    std::u16string port = upper.substr(rpc.size());
    bool com = port == u"EPMAPPER" || port == u"ACTKERNEL";
    if (!com && port != u"NTSVCS" && port != u"LSAPOLICYLOOKUP" && port != u"LSARPC_ENDPOINT" && port != u"LSASSPIRPC" &&
        port != u"SAMSS LPC" && port != u"PROTECTED_STORAGE" && port != u"UMPO" && port != u"LSMAPI" && port != u"EVENTLOG" && port != u"DNSRESOLVER")
        return false;
    // Who asks lsass about the user has to find the user logged on.
    bool accounts = port == u"LSAPOLICYLOOKUP" || port == u"LSARPC_ENDPOINT" || port == u"LSASSPIRPC" || port == u"SAMSS LPC";
    {
        std::lock_guard lk(wait_mutex());
        Guard g;
        if (Cell* cell = ke::find_name(name); cell && !com && !accounts) return true;
    }
    // Many programs write an event as they start. Nobody who only writes waits for a log nobody reads.
    if (port == u"EVENTLOG" && !g_reads_events) return false;
    if (!win32k::want_services()) return false;
    if (accounts) wait_for_logon();
    if (port == u"EVENTLOG") win32k::want_event_log();  // not one of those that start by themselves
    // The services are other processes, which wake nobody here when they create a name.
    for (int i = 0; i < 1000; ++i) {
        {
            std::lock_guard lk(wait_mutex());
            Guard g;
            // services.exe signals this event when the automatic services run.
            Cell* cell = ke::find_name(com ? u"\\BaseNamedObjects\\SC_AutoStartComplete" : name);
            if (cell && (!com || cell->state)) return true;
        }
        ::usleep(15000);
    }
    PN_INFO("[port] Windows' services did not come up for %s", narrow(name).c_str());
    return false;
}

// Whether the server, whose token this is, is the account the client wants to talk to; 0: any.
NTSTATUS check_server(u64 token, u64 wanted, const std::u16string& name) {
    Sid sid;
    if (!wanted) return st::SUCCESS;
    if (!Sid::read(wanted, sid)) return st::INVALID_SID;
    const Sid user = identity_of(*make_token(token))->user;
    if (user == sid) return st::SUCCESS;
    PN_INFO("[port] %s is served by %s, and %s was asked for", narrow(name).c_str(), user.text().c_str(), sid.text().c_str());
    return st2::SERVER_SID_MISMATCH;
}

}  // namespace

NTSTATUS alpc_connect(Call& c, u64 out, const std::u16string& path, u64 port_attrs, u32 flags, u64 msg, u64 len_ptr,
                      u64 out_attrs, u64 in_attrs, u64 timeout, u64 server_sid) {
    const std::u16string name = find_behind(path);
    // The Themes service does not run: uxtheme finds the visual style in the session without it. It takes
    // an error for a sign that there is no composition either, and then lays window frames out itself. A
    // connection that succeeds and gives no port leaves it on its own and lets it ask the window manager.
    if (name == u"\\ThemeApiPort") return st::SUCCESS;
    std::u16string upper = upcase(name);
    if (upper == u"\\SERMCOMMANDPORT" || upper == u"\\POWERPORT") {
        *gp<u64>(out) = handles().insert(connect_monitor(upper == u"\\POWERPORT"), 0x1F0001);
        return st::SUCCESS;
    }
    if (upper == u"\\SMAPIPORT") {
        auto port = std::make_shared<PortObject>(nullptr);
        port->sessions = true;
        *gp<u64>(out) = handles().insert(port, 0x1F0001);
        return st::SUCCESS;
    }
    if (upper == u"\\SECURITY\\WXAPIPORT" && !g_config.phone_boot) {
        auto port = std::make_shared<PortObject>(nullptr);
        port->wininit = true;
        *gp<u64>(out) = handles().insert(port, 0x1F0001);
        return st::SUCCESS;
    }
    Outgoing o;
    if (msg) {
        NTSTATUS s = gather(msg, out_attrs, level_of_port(port_attrs), o);
        if (!nt_success(s)) return s;
    } else {
        o.data.assign(pm::Size, 0);
        o.data[pm::TotalLength] = pm::Size;
    }
    std::shared_ptr<Object> obj;
    Port* p;
    u32 id;
    const bool coordinator = upper == u"\\PDCPORT";
    u32 kind = 0;
    if (coordinator && !pdc_accepts(o.data.data(), o.data.size(), kind)) return st2::PORT_CONNECTION_REFUSED;
    wait_for_service(name);
    {
        std::lock_guard lk(wait_mutex());
        Guard g;
        Cell* cell = ke::find_name(name);
        if (!coordinator && (!cell || cell->type != ObjType::Port || !cell->port || cell->port->kind != Port::Connection)) {
            PN_INFO("[port] %s not found", narrow(name).c_str());
            return st::OBJECT_NAME_NOT_FOUND;
        }
        if (NTSTATUS s = coordinator ? st::SUCCESS : may_connect(*cell); !nt_success(s)) return s;
        const u64 server = coordinator ? system_token_state() : cell->port->token;
        if (NTSTATUS wrong = check_server(server, server_sid, name)) return wrong;
        p = shm_new<Port>();
        p->kind = Port::Client;
        if (coordinator) {
            p->pdc = shm_new<PdcClient>();
            p->pdc->kind = kind;
            p->accepted = 1;
        } else {
            p->connection = cell->port;
            p->connection->refs++;
        }
        p->pid = process().pid;
        p->tid = c.th->tid;
        if (port_attrs) {
            p->flags = *gp<u32>(port_attrs);
            p->dynamic = *gp<u8>(port_attrs + 0xC);  // SecurityQos.ContextTrackingMode
            p->max_message = *gp<u64>(port_attrs + 0x10);
            PN_TRACE("    port flags %x, level %u, tracking %u, effective only %u", p->flags, *gp<u32>(port_attrs + 8),
                     *gp<u8>(port_attrs + 0xC), *gp<u8>(port_attrs + 0xD));
        }
        p->level = level_of_port(port_attrs);
        p->token = sender_now(p->level);
        obj = make_port(p);
        AlpcMessage* m = new_message(p, true);
        put(m, o, false);
        m->type = LPC_CONNECTION_REQUEST;
        m->waited[0] = flags & ALPC_SYNC_CONNECTION;
        id = m->id;
        trace("connects to", p, id, m->type, m->data.size());
        deliver(m);
        wake_self();
    }
    if (!(flags & ALPC_SYNC_CONNECTION)) {
        *gp<u64>(out) = handles().insert(obj, 0x1F0001);
        return st::SUCCESS;
    }
    Incoming in;
    bool ok = false;
    NTSTATUS s = wait_until(c, timeout, false, [&] {
        auto it = alpc().messages.find(id);
        AlpcMessage* m = it == alpc().messages.end() ? nullptr : it->second;
        if (m && !m->arrived && !m->failed) return false;
        ok = p->accepted > 0;
        if (m && m->arrived) {
            m->waited[0] = false;
            take(p, m, in);
        } else if (m) {
            destroy(m);
        }
        return true;
    });
    if (s != st::SUCCESS) {
        std::lock_guard lk(wait_mutex());
        Guard g;
        if (auto it = alpc().messages.find(id); it != alpc().messages.end()) it->second->waited[0] = false;
        return s;
    }
    if (!ok) PN_INFO("[port] %s refuses the connection", narrow(name).c_str());
    if (!ok) return st2::PORT_CONNECTION_REFUSED;
    if (msg && in.data.size() >= pm::Size) {
        if (!len_ptr || *gp<u64>(len_ptr) >= in.data.size()) give(p, in, msg, in_attrs);
        if (len_ptr) *gp<u64>(len_ptr) = in.data.size();
    }
    *gp<u64>(out) = handles().insert(obj, 0x1F0001);
    return st::SUCCESS;
}

void alpc_reads_events() { g_reads_events = true; }

void alpc_event_log() {
    alpc_reads_events();
    wait_for_service(u"\\RPC Control\\eventlog");
}

bool PortObject::signaled(Thread*) const {
    Guard g;
    return port && (!port->queue.empty() || port->disconnected);
}

std::shared_ptr<Object> alpc_port_object(Cell* c) { return std::make_shared<PortObject>(c->port); }

void alpc_port_gone(Port* p) {
    p->cell = nullptr;
    disconnect(p);
    if (p->kind == Port::Connection) {
        std::vector<AlpcMessage*> open(p->queue.begin(), p->queue.end());
        // The requests to connect that the server has taken and not answered are in no queue, and no server port knows them.
        for (auto& [id, m] : alpc().messages)
            if (m->type == LPC_CONNECTION_REQUEST && !m->queued && m->client->connection == p) open.push_back(m);
        for (AlpcMessage* m : open) {
            unqueue(m);
            if (m->waited[0]) {
                m->failed = true;
                wake(m->client);
            } else if (!m->final && m->client->cell && !m->client->stand_in) {
                give_back(m);
            } else {
                destroy(m);
            }
        }
    } else {
        for (AlpcMessage* m : std::vector<AlpcMessage*>(p->queue.begin(), p->queue.end())) destroy(m);
        // The link holds both ends.
        if (Port* q = p->peer) {
            p->peer = nullptr;
            q->peer = nullptr;
            unref(q);
            unref(p);
        }
    }
    drop_views(p);
    unref(p);
}

void alpc_announce() {
    Guard g;
    for (auto& o : ke::local_ports()) {
        auto* p = static_cast<PortObject*>(o.get());
        if (!p->port || !p->completion) continue;
        for (; p->announced != p->port->arrivals; ++p->announced) iocp_post(p->completion.get(), p->key, 0, 0, 0);
    }
}

void alpc_closed(const std::shared_ptr<Object>& o) {
    for (auto& [h, e] : handles().snapshot())
        if (e.obj == o) return;
    auto* p = static_cast<PortObject*>(o.get());
    std::shared_ptr<Object> completion;  // released outside the lock
    std::lock_guard lk(wait_mutex());
    Guard g;
    if (!p->completion) return;
    iocp_forget(p->completion.get(), p->key);
    completion = std::move(p->completion);
}

void alpc_deferred(u64 work) {
    if (!work || !(*gp<u32>(work + 0x14) & 1)) return;
    NTSTATUS s;
    auto po = port_of(*gp<u64>(work + 8), s);
    u32 id = 0, flags = *gp<u32>(work + 0x10);
    if (po && po->port) {
        const MessageCopy out(*gp<u64>(work), 0, flags, true);  // that of a 32-bit program is one, here too
        flags &= ~(kFrom32 | kWideHeader);
        s = send_message(po->port, flags, out, 0, id);
        count_promised(po->port, flags);
    }
    if (!nt_success(s)) PN_INFO("[alpc] a worker's last message was not sent: %08x", s);
}

// ---- services -----------------------------------------------------------------------------

NTSTATUS alpc_create(u64 out, u64 object_attributes, u32 flags, u64 max_message) {
    std::u16string path;
    NTSTATUS s = new_object_path(object_attributes, path);
    if (!nt_success(s)) return s;
    std::lock_guard lk(wait_mutex());
    Guard g;
    if (!path.empty() && ke::find_name(path)) return st::OBJECT_NAME_COLLISION;
    if (s = may_add(path); !nt_success(s)) return s;
    if (object_attributes && !nt_success(s = may_own(gp<ObjectAttributes>(object_attributes)->SecurityDescriptor, path))) return s;
    Port* p = shm_new<Port>();
    p->pid = process().pid;
    p->token = token_state(process_token().get());
    p->flags = flags;
    p->max_message = max_message;
    auto o = make_port(p);
    if (!path.empty()) ke::set_name(p->cell, path);
    secure(*o, object_attributes ? gp<ObjectAttributes>(object_attributes)->SecurityDescriptor : 0, !path.empty(), *effective_token(), path);
    PN_INFO("[port] created %s", narrow(path).c_str());
    *gp<u64>(out) = handles().insert(o, 0x1F0001);
    return st::SUCCESS;
}

// NtAlpcCreatePort(PortHandle, ObjectAttributes, PortAttributes)
NTSYS(NtAlpcCreatePort) {
    u64 a = c.arg(2);
    return alpc_create(c.arg(0), c.arg(1), a ? *gp<u32>(a) : 0, a ? *gp<u64>(a + 0x10) : 0);
}

static NTSTATUS connect_from(Call& c, const std::u16string& path, u64 server_sid) {
    const u32 flags = c.arg32(4);
    MessageCopy msg(c.arg(6), c.arg(7), flags, true);
    MessageAttributes out(c.arg(8), flags & kFrom32), in(c.arg(9), flags & kFrom32);
    NTSTATUS s = alpc_connect(c, c.arg(0), path, c.arg(3), flags & ~(kFrom32 | kWideHeader), msg, msg.size(), out, in, c.arg(10), server_sid);
    out.back(ATTR_SECURITY);
    if (s == st::SUCCESS && flags & ALPC_SYNC_CONNECTION) msg.back(s), in.back();
    return s;
}

// NtAlpcConnectPort(PortHandle, PortName, ObjectAttributes, PortAttributes, Flags, RequiredServerSid,
//                   ConnectionMessage, BufferLength, OutMessageAttributes, InMessageAttributes, Timeout)
NTSYS(NtAlpcConnectPort) {
    return connect_from(c, read_ustr(c.arg(1)), c.arg(5));
}

// NtAlpcConnectPortEx(PortHandle, ConnectionPortObjectAttributes, ClientPortObjectAttributes, PortAttributes,
//                     Flags, ServerSecurityRequirements, ConnectionMessage, BufferLength, Out, In, Timeout)
NTSYS(NtAlpcConnectPortEx) {
    std::u16string path;
    NTSTATUS s = object_path(c.arg(1), path);
    if (!nt_success(s)) return s;
    return connect_from(c, path, 0);
}

// Tells a client whether it is connected. Under the lock.
static void answer_connection(AlpcMessage* m, bool accept) {
    m->client->accepted = accept ? 1 : -1;
    m->type = LPC_CONNECTION_REPLY;
    m->to_server = false;
    m->final = true;
    deliver(m);
    wake_self();
}

NTSTATUS alpc_accept(u64 out, u64 port_attrs, u64 context, u64 msg, u64 attrs, bool accept, bool lpc, bool narrow) {
    Outgoing o;
    NTSTATUS s = gather(msg, attrs, 2, o);
    if (!nt_success(s)) return s;
    u32 id = *gp<u32>(msg + pm::MessageId);
    auto request = [&]() -> AlpcMessage* {
        auto it = alpc().messages.find(id);
        return it == alpc().messages.end() || (it->second->type & 0xFFF) != LPC_CONNECTION_REQUEST ? nullptr : it->second;
    };
    std::shared_ptr<Object> obj;
    {
        std::lock_guard lk(wait_mutex());
        Guard g;
        AlpcMessage* m = request();
        if (!m) return st2::LPC_REPLY_MISMATCH;
        if (accept) {
            Port* client = m->client;
            Port* p = shm_new<Port>();
            p->kind = Port::Server;
            p->connection = client->connection;
            p->connection->refs++;
            p->context = client->context = context;
            p->peer = client;
            client->peer = p;
            client->refs++;
            p->refs++;
            if (port_attrs) {
                p->flags = *gp<u32>(port_attrs);
                p->max_message = *gp<u64>(port_attrs + 0x10);
            }
            obj = make_port(p);
            if (!client->cell) p->disconnected = client->disconnected = true;
        }
    }
    // The handle has to be in place before the client hears of it: its first request may reach another
    // thread of the server while this one is still on its way out.
    const u64 handle = accept ? handles().insert(obj, 0x1F0001) : 0;
    if (accept && narrow) *gp<u32>(out) = static_cast<u32>(handle);
    else if (accept) *gp<u64>(out) = handle;
    std::lock_guard lk(wait_mutex());
    Guard g;
    AlpcMessage* m = request();
    if (!m) return accept ? st::SUCCESS : st2::LPC_REPLY_MISMATCH;  // the client has gone
    put(m, o, true);
    if (lpc && accept) {  // the answer waits for alpc_complete()
        Port* p = static_cast<PortObject*>(obj.get())->port;
        if (!context) p->context = m->client->context = handle;
        return st::SUCCESS;
    }
    answer_connection(m, accept);
    return st::SUCCESS;
}

NTSTATUS alpc_complete(u64 h) {
    NTSTATUS s;
    auto po = port_of(h, s);
    if (!po || !po->port) return s;
    std::lock_guard lk(wait_mutex());
    Guard g;
    for (auto& [id, m] : alpc().messages)
        if (m->client == po->port->peer && (m->type & 0xFFF) == LPC_CONNECTION_REQUEST) {
            answer_connection(m, true);
            return st::SUCCESS;
        }
    return st::INVALID_PARAMETER;
}

// NtAlpcAcceptConnectPort(PortHandle, ConnectionPortHandle, Flags, ObjectAttributes, PortAttributes,
//                         PortContext, ConnectionRequest, ConnectionMessageAttributes, AcceptConnection)
// The only one of these services for which wow64.dll hands over the place for the handle as it is: four bytes of a
// 32-bit program. rpcrt4 has the pointer to its address object right behind them.
NTSYS(NtAlpcAcceptConnectPort) {
    const bool narrow = c.arg32(2) & kFrom32;
    return alpc_accept(c.arg(0), c.arg(4), c.arg(5), MessageCopy(c.arg(6), 0, c.arg32(2), true),
                       MessageAttributes(c.arg(7), narrow), c.flag(8), false, narrow);
}

NTSTATUS alpc_exchange(Call& c, u64 h, u32 flags, u64 send, u64 send_attrs, u64 recv, u64 len_ptr, u64 recv_attrs, u64 timeout) {
    NTSTATUS s;
    auto po = port_of(h, s);
    if (!po) return s;
    if (!po->port) {
        if (po->sessions) return sessions_send(c, send, recv, timeout);
        if (po->wininit) return wininit_send(c, send, recv, timeout);
        if (po->dwm) return dwm_send(send, recv);
        return po->monitor ? monitor_send(c, *po, send, recv, timeout) : csr_send(h, send, recv);
    }
    Port* p = po->port;
    u32 wait_id = 0;
    int side = p->kind != Port::Client;  // 1: we are the server
    if (send) {
        s = send_message(p, flags, send, send_attrs, wait_id);
        count_promised(p, flags);
        if (!nt_success(s)) return s;
    }
    if (!recv) return st::SUCCESS;
    // What clients send is in the queue of the connection port, also for who reads the port of one client.
    Port* from = p->kind == Port::Server ? p->connection : p;

    u64 room = len_ptr ? *gp<u64>(len_ptr) : 0xFFFF;
    Incoming in;
    NTSTATUS result = st::SUCCESS;
    PlaceForView place;
    const auto ready = [&] {
        AlpcMessage* m = nullptr;
        if (wait_id) {
            auto it = alpc().messages.find(wait_id);
            if (it == alpc().messages.end() || it->second->failed || (p->disconnected && !it->second->arrived)) {
                if (it != alpc().messages.end()) {
                    for (auto& a : it->second->attached) in.attached.push_back({std::string(a.handle.begin(), a.handle.end()), a.from, a.type});
                    destroy(it->second);
                }
                result = st2::PORT_DISCONNECTED;
                return true;
            }
            if (!it->second->arrived) return false;
            m = it->second;
        } else {
            if (from->queue.empty()) {
                if (p->disconnected) {
                    result = st2::PORT_DISCONNECTED;
                    return true;
                }
                // Nobody waits here for a message at a port that tells of messages in another way, whatever the
                // timeout: CoreMessaging takes what there is until it sees this.
                if (po->completion || (from->flags & (ALPC_PORFLG_WAITABLE_PORT | ALPC_PORFLG_LPC_MODE)) == ALPC_PORFLG_WAITABLE_PORT) {
                    result = st::UNSUCCESSFUL;
                    return true;
                }
                return false;
            }
            m = from->queue.front();
        }
        if (len_ptr) *gp<u64>(len_ptr) = m->data.size();
        if (m->data.size() > room) {
            result = st::BUFFER_TOO_SMALL;
            return true;
        }
        if (attribute(recv_attrs, ATTR_VIEW) && !place.fits(m)) return true;
        if (wait_id) m->waited[side] = false;
        else unqueue(m);
        trace("receives from", p, m->id, m->type, m->data.size());
        dump(p, reinterpret_cast<const u8*>(m->data.data()), m->data.size());
        take(p, m, in);
        return true;
    };
    do s = wait_until(c, timeout, flags & ALPC_MSGFLG_WAIT_ALERTABLE, ready);
    while (s == st::SUCCESS && place.wanted() && place.make());
    if (s == st::SUCCESS && place.wanted()) s = st::NO_MEMORY;
    if (s != st::SUCCESS) {
        if (wait_id && s != st::USER_APC) {  // gave up: the answer will be dropped
            std::lock_guard lk(wait_mutex());
            Guard g;
            if (auto it = alpc().messages.find(wait_id); it != alpc().messages.end()) {
                if (it->second->arrived) destroy(it->second);  // and there was no room for what came with it
                else it->second->waited[side] = false;
            }
        }
        return s;
    }
    if (result != st::SUCCESS) {
        let_go(in.attached);
        return result;
    }
    give(p, in, recv, recv_attrs);
    return st::SUCCESS;
}

// NtAlpcSendWaitReceivePort(PortHandle, Flags, SendMessage, SendMessageAttributes, ReceiveMessage,
//                           BufferLength, ReceiveMessageAttributes, Timeout)
NTSYS(NtAlpcSendWaitReceivePort) {
    const u32 flags = c.arg32(1);
    MessageCopy out(c.arg(2), 0, flags, true), in(c.arg(4), c.arg(5), flags, false);
    MessageAttributes sent(c.arg(3), flags & kFrom32), received(c.arg(6), flags & kFrom32);
    NTSTATUS s = alpc_exchange(c, c.arg(0), flags & ~(kFrom32 | kWideHeader), out, sent, in, in.size(), received, c.arg(7));
    sent.back(ATTR_SECURITY);  // it may have asked for a context
    in.back(s);
    if (s == st::SUCCESS && c.arg(4)) received.back();
    g_low_views.sweep();
    return s;
}

u32 alpc_max_message(u64 h) {
    NTSTATUS s;
    auto po = port_of(h, s);
    if (po && po->wininit) return kKeyMessage;
    if (!po || !po->port) return kMonitorMessage;
    return static_cast<u32>((po->port->connection ? po->port->connection : po->port)->max_message);
}

NTSYS(NtAlpcDisconnectPort) {
    NTSTATUS s;
    auto po = port_of(c.arg(0), s);
    if (!po) return s;
    if (!po->port) return st::SUCCESS;
    std::lock_guard lk(wait_mutex());
    Guard g;
    disconnect(po->port);
    wake_self();
    return st::SUCCESS;
}

// NtAlpcCancelMessage(PortHandle, Flags, ALPC_CONTEXT_ATTR {PortContext, MessageContext, Sequence, MessageId, CallbackId})
NTSYS(NtAlpcCancelMessage) {
    NTSTATUS s;
    auto po = port_of(c.arg(0), s);
    if (!po || !po->port) return s;
    std::lock_guard lk(wait_mutex());
    Guard g;
    constexpr u32 kFrom32Cancel = 4;  // wow64.dll again: 32-bit contexts
    auto it = alpc().messages.find(*gp<u32>(c.arg(2) + (c.arg32(1) & kFrom32Cancel ? 0xC : 0x14)));
    // Too late once the answer is there: it stays, for the thread that has been told of it. rpcrt4 leaves the call to that
    // one then. It ends the program when that finds nothing, and also for any other status than these three.
    if (it == alpc().messages.end() || it->second->to_server == (po->port->kind != Port::Client)) return st2::INVALID_MESSAGE;
    AlpcMessage* m = it->second;
    const bool in_time = m->queued;  // the other side has not seen it
    unqueue(m);
    if (m->waited[0] || m->waited[1]) m->failed = true;
    else destroy(m);
    wake(po->port);
    wake_self();
    return in_time ? st::SUCCESS : st2::MESSAGE_RETRIEVED;
}

// NtAlpcSetInformation(PortHandle, Class, Information, Length)
NTSYS(NtAlpcSetInformation) {
    NTSTATUS s;
    auto po = port_of(c.arg(0), s);
    if (!po) return s;
    u32 cls = c.arg32(1);
    u64 info = c.arg(2);
    switch (cls) {
        case 1: return st::SUCCESS;  // AlpcPortInformation: the attributes again
        case 2: {                    // AlpcAssociateCompletionPortInformation {CompletionKey, CompletionPort}
            auto port = handles().get(*gp<u64>(info + 8));
            if (!port || port->type != ObjType::IoCompletion) return st::INVALID_HANDLE;
            std::lock_guard lk(wait_mutex());
            Guard g;
            po->completion = port;
            po->key = *gp<u64>(info);
            PN_TRACE("    arrivals go to %llx with key %llx", (unsigned long long)*gp<u64>(info + 8), (unsigned long long)po->key);
            // What already waits in the queue counts too.
            if (po->port) po->announced = po->port->arrivals - static_cast<u32>(po->port->queue.size());
            wake_self();
            return st::SUCCESS;
        }
        case 8: case 9: case 10: return st::SUCCESS;  // completion list concurrency, callback object, rundown
    }
    // 6: a completion list, where messages come in without a system call. RPC does without when it gets none.
    PN_REFUSED("[alpc] NtAlpcSetInformation class %u not supported", cls);
    return st::NOT_SUPPORTED;
}

// NtAlpcQueryInformation(PortHandle, Class, Information, Length, ReturnLength)
NTSYS(NtAlpcQueryInformation) {
    u32 cls = c.arg32(1), len = c.arg32(3);
    u64 info = c.arg(2);
    u32* ret = out_ptr<u32>(c.arg(4));
    NTSTATUS s = st::SUCCESS;
    std::shared_ptr<PortObject> po;
    if (c.arg(0)) {
        po = port_of(c.arg(0), s);
        if (!po || !po->port) return s;
    }
    switch (cls) {
        case 0:  // AlpcBasicInformation {Flags, SequenceNo, PortContext}
            if (len < 0x10 || !po) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(info) = po->port->flags;
            // How many messages came, the answers to synchronous requests too. rpcrt4 frees what it has for a
            // port once it has seen as many.
            *gp<u32>(info + 4) = po->port->arrivals + po->port->answers;
            *gp<u64>(info + 8) = po->port->context;
            if (ret) *ret = 0x10;
            return st::SUCCESS;
        case 3: {  // AlpcConnectedSIDInformation: whether this is the server's account
            if (!po || !po->port->connection) return st::INVALID_PARAMETER;
            u64 token;
            {
                Guard g;
                token = po->port->connection->token;
            }
            return check_server(token, info, u"a connected port");
        }
        case 11:  // AlpcWaitForPortReferences: how many the pool has promised
            if (len != 4 || !po) return st::INVALID_PARAMETER;
            if (ret) *ret = 0;
            return wait_for_promised(c, po->port, *gp<u32>(info));
        case 12: {  // AlpcServerSessionInformation {SessionId, ProcessId}
            if (len < 8 || !po) return st::INFO_LENGTH_MISMATCH;
            Guard g;
            Port* conn = po->port->connection ? po->port->connection : po->port;
            *gp<u32>(info) = owner().session;
            *gp<u32>(info + 4) = static_cast<u32>(conn->pid);
            if (ret) *ret = 8;
            return st::SUCCESS;
        }
    }
    PN_REFUSED("[alpc] NtAlpcQueryInformation class %u not supported", cls);
    return st::INVALID_PARAMETER;
}

// NtAlpcQueryInformationMessage(PortHandle, PortMessage, Class, Information, Length, ReturnLength)
NTSYS(NtAlpcQueryInformationMessage) {
    u32 cls = c.arg32(2), len = c.arg32(4);
    u64 info = c.arg(3);
    u32* ret = out_ptr<u32>(c.arg(5));
    u64 token = 0;
    {
        Guard g;
        auto it = alpc().messages.find(*gp<u32>(c.arg(1) + pm::MessageId));
        if (it != alpc().messages.end()) token = it->second->token;
    }
    switch (cls) {
        case 0: {  // AlpcMessageSidInformation: the sender's
            Sid sid = identity_of(*make_token(token))->user;
            if (ret) *ret = sid.size();
            if (len < sid.size()) return st::BUFFER_TOO_SMALL;
            sid.write(info);
            return st::SUCCESS;
        }
        case 1:  // AlpcMessageTokenModifiedIdInformation
            if (ret) *ret = 8;
            if (len < 8) return st::BUFFER_TOO_SMALL;
            *gp<u64>(info) = 0x1000 + token;
            return st::SUCCESS;
        case 3: {  // AlpcMessageHandleInformation {Index, Flags, Handle, ObjectType, GrantedAccess}
            if (ret) *ret = 0x14;
            if (len < 0x14) return st::INFO_LENGTH_MISMATCH;
            std::lock_guard lk(g_received_mutex);
            auto it = g_received.find(*gp<u32>(c.arg(1) + pm::MessageId));
            if (it == g_received.end() || gp<u32>(info)[0] >= it->second.size()) return st::INVALID_PARAMETER;
            const Received& one = it->second[gp<u32>(info)[0]];
            gp<u32>(info)[1] = 0;
            gp<u32>(info)[2] = static_cast<u32>(one.handle);
            gp<u32>(info)[3] = one.type;
            gp<u32>(info)[4] = one.access;
            return st::SUCCESS;
        }
    }
    PN_REFUSED("[alpc] NtAlpcQueryInformationMessage class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

// ---- who sent it --------------------------------------------------------------------------

NTSTATUS alpc_impersonate(Call& c) {
    NTSTATUS s;
    auto po = port_of(c.arg(0), s);
    if (!po || !po->port) return s;
    u64 token = 0;
    {
        Guard g;
        auto it = c.arg(1) ? alpc().messages.find(*gp<u32>(c.arg(1) + pm::MessageId)) : alpc().messages.end();
        if (it != alpc().messages.end()) token = it->second->token;
        else if (po->port->peer) token = po->port->peer->token;
        else return st::INVALID_PARAMETER;
    }
    auto t = make_token(token);
    t->impersonation = true;
    set_thread_token(*c.th, t);
    return st::SUCCESS;
}

NTSYS(NtAlpcImpersonateClientOfPort) { return alpc_impersonate(c); }
// Charges what the thread does to the job of the message's sender, for the accounts of I/O and energy. There are none
// here, so nothing remains but to look whether there is such a message.
NTSYS(NtAlpcImpersonateClientContainerOfPort) {
    NTSTATUS s;
    auto po = port_of(c.arg(0), s);
    if (!po || !po->port) return s;
    Guard g;
    return c.arg(1) && alpc().messages.count(*gp<u32>(c.arg(1) + pm::MessageId)) ? st::SUCCESS : st::INVALID_PARAMETER;
}

// NtAlpcOpenSenderProcess(ProcessHandle, PortHandle, PortMessage, Flags, DesiredAccess, ObjectAttributes)
NTSYS(NtAlpcOpenSenderProcess) {
    u64 pid = *gp<u64>(MessageCopy(c.arg(2), 0, c.arg32(3), true) + pm::ClientId);
    std::shared_ptr<Object> p = pid == process().pid ? process_ref() : ke::open_process(pid);
    if (!p) return st::INVALID_CID;
    u32 access = c.arg32(4);
    if (NTSTATUS s = open_rights(*p, access); !nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(p, access);
    return st::SUCCESS;
}

// NtAlpcOpenSenderThread(ThreadHandle, PortHandle, PortMessage, Flags, DesiredAccess, ObjectAttributes)
NTSYS(NtAlpcOpenSenderThread) {
    const MessageCopy msg(c.arg(2), 0, c.arg32(3), true);
    u64 pid = *gp<u64>(msg + pm::ClientId), tid = *gp<u64>(msg + pm::ClientId + 8);
    auto t = open_thread(pid, tid);
    if (!t) return st::INVALID_CID;
    u32 access = c.arg32(4);
    if (NTSTATUS s = open_rights(*t, access); !nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = handles().insert(t, access);
    return st::SUCCESS;
}

// NtAlpcCreateSecurityContext(PortHandle, Flags, ALPC_SECURITY_ATTR {Flags, QoS, ContextHandle})
NTSYS(NtAlpcCreateSecurityContext) {
    NTSTATUS s;
    auto po = port_of(c.arg(0), s);
    if (!po || !po->port) return s;
    *gp<u64>(c.arg(2) + 0x10) = new_security_context(c.arg(2), po->port->level);
    return st::SUCCESS;
}
NTSYS(NtAlpcDeleteSecurityContext) {  // (PortHandle, Flags, ContextHandle)
    std::lock_guard lk(g_contexts_mutex);
    g_contexts.erase(c.arg(2));
    return st::SUCCESS;
}
NTSYS(NtAlpcRevokeSecurityContext) { return st::SUCCESS; }

// ---- data views and reserves --------------------------------------------------------------

// NtAlpcCreatePortSection(PortHandle, Flags, SectionHandle, SectionSize, AlpcSectionHandle, ActualSectionSize)
NTSYS(NtAlpcCreatePortSection) {
    if (c.arg(2)) {
        PN_REFUSED("[alpc] a port section over a section handle is not supported");
        return st::NOT_SUPPORTED;
    }
    Guard g;
    *gp<u64>(c.arg(4)) = ++alpc().next_section;
    *gp<u64>(c.arg(5)) = align_up(c.arg(3), kAllocationGranularity);
    return st::SUCCESS;
}
NTSYS(NtAlpcDeletePortSection) { return st::SUCCESS; }

// NtAlpcCreateSectionView(PortHandle, Flags, ALPC_DATA_VIEW_ATTR {Flags, SectionHandle, ViewBase, ViewSize})
NTSYS(NtAlpcCreateSectionView) {
    NTSTATUS s;
    auto po = port_of(c.arg(0), s);
    if (!po || !po->port) return s;
    u64 a = c.arg(2);
    u64 size = align_up(*gp<u64>(a + 0x18), kPage);
    if (!size || size > (64u << 20)) return st::INVALID_PARAMETER;
    g_low_views.sweep();  // also of what went with a port
    // One program cannot take it all: lsass.exe needs views to answer the others.
    constexpr u64 kMostOfOneProcess = 128 << 20;
    u64 has = size;
    {
        Guard g;
        for (auto& [base, v] : alpc().views)
            if (v.owner && v.owner_pid == process().pid) has += v.size;
    }
    const u64 block = has <= kMostOfOneProcess ? shm_alloc_large(size + kPage) : 0;
    if (!block) {
        PN_INFO("[alpc] no memory for a view of %llu KB", static_cast<unsigned long long>(size >> 10));
        return st::INSUFFICIENT_RESOURCES;
    }
    const u64 base = align_up(block, kPage);
    {
        Guard g;
        View& v = alpc().views[base];
        v.block = block;
        v.size = size;
        v.serial = ++alpc().next_view;
        v.owner = po->port;
        v.owner_pid = process().pid;
    }
    const u64 here = g_low_views.at(base);
    if (!here) {
        Guard g;
        if (auto it = alpc().views.find(base); it != alpc().views.end()) it->second.owner = nullptr;
        free_if_unused(base);
        return st::NO_MEMORY;
    }
    *gp<u64>(a + 0x10) = here;
    *gp<u64>(a + 0x18) = size;
    return st::SUCCESS;
}

// NtAlpcDeleteSectionView(PortHandle, Flags, ViewBase)
NTSYS(NtAlpcDeleteSectionView) {
    const u64 base = g_low_views.from(c.arg(2)), pid = process().pid;
    {
        Guard g;
        auto it = alpc().views.find(base);
        if (it == alpc().views.end()) return st::INVALID_PARAMETER;
        View& v = it->second;
        // One that came with a message, or one of its own.
        auto r = std::find_if(v.readers.begin(), v.readers.end(), [&](const View::Reader& r) { return r.pid == pid; });
        if (r != v.readers.end()) v.readers.erase(r);
        else if (v.owner && v.owner_pid == pid) v.owner = nullptr;
        else return st::INVALID_PARAMETER;
        free_if_unused(base);
    }
    g_low_views.sweep();
    return st::SUCCESS;
}

// NtAlpcCreateResourceReserve(PortHandle, Flags, MessageSize, ResourceId)
NTSYS(NtAlpcCreateResourceReserve) {
    static std::atomic<u32> next{1};
    if (c.arg(3)) *gp<u64>(c.arg(3)) = next++;
    return st::SUCCESS;
}
NTSYS(NtAlpcDeleteResourceReserve) { return st::SUCCESS; }

// ---- the kernel as an RPC client -------------------------------------------------------------
// The network store's driver tells the NSI service what changed by calling it, over local RPC. The
// messages are those that rpcrt4 exchanges: a bind, then a request with NDR data, each answered.

// The service's process has other ports as well, those of the services beside it. RPC can be reached by each that rpcrt4
// made for a service without a name of its own.
void alpc_nsi_service() {
    static constexpr std::u16string_view kDynamic = u"\\RPC Control\\LRPC-";
    Port* found = nullptr;
    for (u64 h = 4; h < 0x1000 && !found; h += 4) {
        HandleEntry e;
        if (!handles().entry(h, e) || e.obj->type != ObjType::Port) continue;
        Port* p = static_cast<PortObject*>(e.obj.get())->port;
        if (p && p->kind == Port::Connection && p->cell && str(p->cell->name).starts_with(kDynamic)) found = p;
    }
    if (!found) return;
    std::lock_guard lk(wait_mutex());
    Guard g;
    found->refs++;
    unref(alpc().nsi);
    alpc().nsi = found;
}

namespace {

// Sends one message of the kernel's and waits for what comes back to it.
bool kernel_exchange(Port* p, u16 type, const std::vector<u8>& body, std::vector<u8>& answer) {
    Outgoing o;
    o.data.assign(pm::Size, 0);
    auto* head = reinterpret_cast<u16*>(o.data.data());
    head[0] = static_cast<u16>(body.size());
    head[1] = static_cast<u16>(pm::Size + body.size());
    o.data.insert(o.data.end(), body.begin(), body.end());
    u32 id;
    {
        std::lock_guard lk(wait_mutex());
        Guard g;
        if (p->disconnected) return false;
        AlpcMessage* m = new_message(p, true);
        id = m->id;
        put(m, o, false);
        m->type = type | LPC_KERNELMODE_MESSAGE;
        m->waited[0] = true;
        trace("sends (kernel) to", p, id, m->type, m->data.size());
        deliver(m);
        wake_self();
    }
    for (auto end = Clock::now() + std::chrono::seconds(5);; ::usleep(500)) {
        std::lock_guard lk(wait_mutex());
        Guard g;
        auto it = alpc().messages.find(id);
        if (it == alpc().messages.end()) return p->accepted > 0;
        AlpcMessage* m = it->second;
        if (m->arrived) {
            m->waited[0] = false;
            Incoming in;
            take(p, m, in);
            answer.assign(in.data.begin() + std::min<long>(pm::Size, static_cast<long>(in.data.size())), in.data.end());
            return p->accepted > 0;
        }
        if (m->failed || Clock::now() > end) {
            m->waited[0] = false;
            if (m->failed) destroy(m);
            return false;
        }
    }
}

}  // namespace

bool alpc_nsi_notify(const std::vector<u8>& ndr) {
    std::shared_ptr<Object> keep;
    Port* p;
    {
        std::lock_guard lk(wait_mutex());
        Guard g;
        Port* to = alpc().nsi;
        if (!to || !to->cell) return false;
        p = shm_new<Port>();
        p->kind = Port::Client;
        p->connection = to;
        to->refs++;
        p->pid = process().pid;
        p->token = token_state(process_token().get());
        p->flags = 0x2090000;
        p->max_message = 0x1000;
        keep = make_port(p);
    }
    std::vector<u8> answer;
    if (!kernel_exchange(p, LPC_CONNECTION_REQUEST, {}, answer)) return false;
    // {1: bind, .., interface 7ea70bcf-48af-4f6a-8968-6a440754d5fa 1.0, the transfer syntaxes offered}
    static const u8 kInterface[16] = {0xCF, 0x0B, 0xA7, 0x7E, 0xAF, 0x48, 0x6A, 0x4F, 0x89, 0x68, 0x6A, 0x44, 0x07, 0x54, 0xD5, 0xFA};
    std::vector<u8> bind(0x48, 0);
    bind[0] = 1;
    std::memcpy(&bind[0x0C], kInterface, 16);
    bind[0x1C] = 1;
    bind[0x20] = 3;
    bind[0x26] = 1;
    bind[0x2F] = 2;
    auto status_of = [&] { return answer.size() >= 12 ? *reinterpret_cast<u32*>(&answer[8]) : ~0u; };
    if (!kernel_exchange(p, LPC_REQUEST, bind, answer) || status_of()) {
        PN_INFO("[nsi] the service does not take a bind: %x", status_of());
        for (size_t i = 0; i + 4 <= answer.size(); i += 4) PN_TRACE("  +%02zx %08x", i, *reinterpret_cast<u32*>(&answer[i]));
        return false;
    }
    // {0: request, flags, binding, call id, .., procedure number, ..}, then the arguments
    std::vector<u8> call(0x40, 0);
    call[0x08] = 2;
    call[0x0C] = 1;
    call[0x14] = 8;
    call[0x20] = 1;
    call[0x28] = 1;
    call.insert(call.end(), ndr.begin(), ndr.end());
    bool ok = kernel_exchange(p, LPC_REQUEST, call, answer);
    PN_TRACE("    nsi service told: %d, answer type %u", ok, answer.empty() ? 0 : answer[0]);
    return ok && !answer.empty() && answer[0] == 3;
}

}  // namespace pn
