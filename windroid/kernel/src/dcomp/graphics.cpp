// What win32kbase.sys wants of dxgkrnl.sys: a table of functions that the graphics kernel fills on Windows. Only code
// that this kernel does not use needs most of it, so an entry is made when something gets there; the others stop.
#include <unistd.h>

#include <cstring>

#include "../log.hpp"
#include "../win32k/dxgk.hpp"
#include "state.hpp"

namespace pn::dcomp {
namespace {

constexpr u32 kFirst = 0x167C40, kEnd = 0x168400;

struct Entry {
    u32 rva;
    const void* function;
};

// The event of an adapter that says "there are presents for the window manager".
NTSTATUS present_queue_event(u32, u64* event) {
    std::atomic<u64>& at = state().present_queue;
    u64 e = at.load(std::memory_order_acquire);
    if (!e) {
        u64 made = new_event(false), none = 0;
        e = at.compare_exchange_strong(none, made) ? made : none;
        if (e != made) dereference(made);
    }
    reference(e);
    *event = e;
    return st::SUCCESS;
}

// The handle of the window manager's in a token that the driver has prepared. Who takes the token closes it.
u64 handle_in(u64 token) {
    switch (*gp<u32>(token)) {
        case 2: return *gp<u64>(token + 0x40);
        case 7: return *gp<u64>(token + 0x10);
    }
    return 0;
}

// In the window manager. A surface that it has a handle to stays, with its textures.
void close_strays() {
    win32k::svector<u64> strays;
    {
        Guard g;
        strays.swap(state().stray_handles);
    }
    for (u64 h : strays) handles().close(h);
}

// D3DKMT_GETPRESENTHISTORY. The token manager's thread, one of the window manager's, asks with memory for some tokens.
struct PresentHistory {
    u32 adapter, given;
    u32 written, pad;
    u64 tokens;
    u32 count;
};
NTSTATUS present_history(PresentHistory* p) {
    constexpr NTSTATUS kMore = 0x105;  // STATUS_MORE_ENTRIES
    p->written = 0;
    p->count = 0;
    close_strays();
    Guard g;
    State& s = state();
    while (s.token_count) {
        const PresentToken& t = s.tokens[s.first_token];
        if (p->written + t.size > p->given) return p->count ? kMore : st::BUFFER_TOO_SMALL;
        std::memcpy(gp<void>(p->tokens + p->written), t.bytes, t.size);
        p->written += t.size;
        ++p->count;
        s.first_token = (s.first_token + 1) % kTokens;
        --s.token_count;
    }
    return st::SUCCESS;
}

// Fences of composition surfaces. The driver has them by address, and contexts by the handles of the window manager,
// in whose name it calls these.
NTSTATUS signal_from_gpu(u64 fence, u64 value, u32 context) {
    win32k::dxgk::signal_shared(cell_of(fence), value, context);
    return st::SUCCESS;
}
NTSTATUS signal_now(u64 fence, u64 value) { return signal_from_gpu(fence, value, 0); }
NTSTATUS wait_from_gpu(u64 p) { return win32k::from_gpu(p, win32k::dxgk::Work::Wait); }

const Entry kEntries[] = {
    {0x167DB8, reinterpret_cast<const void*>(present_history)},
    {0x167EB8, reinterpret_cast<const void*>(present_queue_event)},
    {0x1680C8, reinterpret_cast<const void*>(signal_now)},
    {0x1680D0, reinterpret_cast<const void*>(shared_texture_type)},
    {0x1680D8, reinterpret_cast<const void*>(shared_fence_type)},
    {0x168310, reinterpret_cast<const void*>(signal_from_gpu)},
    {0x168318, reinterpret_cast<const void*>(wait_from_gpu)},
};

// What win32kbase.sys offers dxgkrnl.sys for a present with a token (at 0x140 in the table at 0x164E30).
constexpr u32 kPrepareToken = 0xB0B8;

}  // namespace

NTSTATUS prepare_token(u64 token) {
    Enter e;
    if (!e.ok) return st::NOT_SUPPORTED;
    const NTSTATUS s = static_cast<NTSTATUS>(call(state().image + kPrepareToken, 1 /* there is a queue for them */, token));
    if (u64 h = nt_success(s) ? handle_in(token) : 0) {
        Guard g;
        state().early_handles.push_back({getpid(), h});
    }
    return s;
}

void forget_tokens(i32 host_pid) {
    State& s = state();
    {
        Guard g;
        std::erase_if(s.early_handles, [&](const EarlyHandle& e) {
            if (e.from != host_pid) return false;
            s.stray_handles.push_back(e.handle);
            return true;
        });
        if (s.stray_handles.empty()) return;
    }
    if (u64 e = s.present_queue.load(std::memory_order_acquire)) set_event(e);
}

void queue_token(const void* token, u32 size) {
    State& s = state();
    {
        Guard g;
        std::erase_if(s.early_handles, [&](const EarlyHandle& e) { return e.from == getpid() && e.handle == handle_in(reinterpret_cast<u64>(token)); });
        if (s.token_count == kTokens) {  // the window manager does not take them any more
            if (u64 h = handle_in(reinterpret_cast<u64>(s.tokens[s.first_token].bytes))) s.stray_handles.push_back(h);
            s.first_token = (s.first_token + 1) % kTokens;
            --s.token_count;
        }
        PresentToken& t = s.tokens[(s.first_token + s.token_count++) % kTokens];
        t.size = size;
        std::memcpy(t.bytes, token, size);
    }
    if (u64 e = s.present_queue.load(std::memory_order_acquire)) set_event(e);
}

void fill_graphics_table() {
    fill_table(kFirst, kEnd, "dxgkrnl");
    for (const Entry& e : kEntries) *gp<u64>(state().image + e.rva) = reinterpret_cast<u64>(e.function);
}

}  // namespace pn::dcomp
