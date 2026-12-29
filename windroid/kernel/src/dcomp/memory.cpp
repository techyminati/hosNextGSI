// Pool and sections for the driver, in the session's memory. A section's view in session space is that memory
// itself; a view in a process is another mapping of it.
#include <signal.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "../image.hpp"
#include "../log.hpp"
#include "../calls.hpp"
#include "../boot.hpp"
#include "../vm.hpp"
#include "../wow/wow.hpp"
#include "state.hpp"

namespace pn::dcomp {

namespace {

struct alignas(16) Pool {
    static constexpr u32 kMagic = 0x4C4F4F50;
    u32 magic, tag;
    u64 size;
    Account* account;  // who pays for it, or nobody
    u64 unused;
};

// The calling process's account, if it has joined.
Account* payer() {
    ProcessRecord* r = process().cell ? record_of(process().cell) : nullptr;
    return r ? r->account : nullptr;
}

Cell* section_cell(u64 object) {
    Cell* c = cell_of(object);
    if (c->type != ObjType::Section || !c->mem) stop("a view of something that is no section in memory");
    return c;
}

}  // namespace

// The charge for a tag, where the table has room.
void charge_tag(Account* a, u32 tag, i64 bytes) {
    for (auto& t : a->tags) {
        u32 now = t.tag.load(std::memory_order_relaxed);
        if (!now && t.tag.compare_exchange_strong(now, tag)) now = tag;
        if (now == tag) {
            t.bytes.fetch_add(bytes, std::memory_order_relaxed);
            (bytes > 0 ? t.made : t.freed).fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
}

std::string tags_of(Account* a) {
    std::string s;
    for (auto& t : a->tags)
        if (u32 tag = t.tag.load(); tag && t.bytes.load() > (16 << 10)) {
            char b[96];
            std::snprintf(b, sizeof b, " %.4s %lld KB (%llu made, %llu freed)", reinterpret_cast<const char*>(&tag),
                          static_cast<long long>(t.bytes.load() >> 10), static_cast<unsigned long long>(t.made.load()),
                          static_cast<unsigned long long>(t.freed.load()));
            s += b;
        }
    return s;
}

// POCKETNT_DIE_IN=NAME:N, for the test "torn": the first process of the session that makes N calls of the driver's
// service NAME kills itself with SIGKILL in the last one, as Android may kill a process at any moment: at the first
// allocation that the driver makes in it, when the driver holds its locks, or else when the driver returns.
static thread_local bool t_die = false;

void arm_death(const char* name) {
    static const char* asked = std::getenv("POCKETNT_DIE_IN");
    static std::atomic<u32> count{0};
    if (!asked) return;
    const char* colon = std::strchr(asked, ':');
    if (!colon || std::strncmp(asked, name, static_cast<size_t>(colon - asked)) || name[colon - asked]) return;
    if (count.fetch_add(1) + 1 == std::strtoul(colon + 1, nullptr, 10) && !state().died_on_purpose.exchange(1)) t_die = true;
}

void die_if_armed(const char* where) {
    if (!t_die) return;
    logf("[dcomp] POCKETNT_DIE_IN: this process kills itself %s", where);
    kill(getpid(), SIGKILL);
    for (;;) pause();
}

void release(Account* a) {
    if (a->users.fetch_sub(1, std::memory_order_acq_rel) == 1) win32k::shm_delete(a);
}

void* pool_alloc(u64 size, u32 tag) {
    if (size > (64u << 20)) return nullptr;
    Account* a = payer();
    const u64 cost = sizeof(Pool) + size;
    if (a && a->bytes.load(std::memory_order_relaxed) + cost > kPoolLimit && !window_manager()) {
        if (!a->refused.exchange(true)) logf("[dcomp] this process has %llu MB of the driver's pool: no more", static_cast<unsigned long long>(a->bytes >> 20));
        return nullptr;
    }
    auto* p = gp<Pool>(win32k::shm_alloc(cost));
    // Killed in between, the account is only charged too much, and kept.
    if (a) {
        a->users.fetch_add(1, std::memory_order_relaxed);
        a->bytes.fetch_add(cost, std::memory_order_relaxed);
        charge_tag(a, tag, static_cast<i64>(cost));
    }
    *p = {Pool::kMagic, tag, size, a, 0};
    die_if_armed("in the driver, which holds its locks");
    return p + 1;
}

void pool_free(void* v) {
    auto* p = static_cast<Pool*>(v) - 1;
    if (!win32k::in_session(reinterpret_cast<u64>(v)) || p->magic != Pool::kMagic) stop("%p is freed, and is no pool", v);
    p->magic = 0;
    if (Account* a = std::exchange(p->account, nullptr)) {
        a->bytes.fetch_sub(sizeof(Pool) + p->size, std::memory_order_relaxed);
        charge_tag(a, p->tag, -static_cast<i64>(sizeof(Pool) + p->size));
        release(a);
    }
    win32k::shm_free(reinterpret_cast<u64>(p));
}

bool wait_for_quota() {
    Account* a = payer();
    // POCKETNT_POOLSTATS=1: what each process has of the pool, every 2 s while it commits
    static const bool stats = std::getenv("POCKETNT_POOLSTATS");
    if (!a || (!stats && (a->bytes.load(std::memory_order_relaxed) <= kCommitLimit || window_manager()))) return true;
    const u64 now = interrupt_time_100ns();
    if (stats && now - a->logged > 20000000) {
        a->logged = now;
        logf("[dcomp] this process has %llu MB of the driver's pool (%s )", static_cast<unsigned long long>(a->bytes >> 20),
             tags_of(a).c_str());
    }
    // The batches of a commit (tag DCba) are not freed when the window manager has taken them: the driver keeps them
    // for the next ones (seen: none freed before the channel goes, and no new ones made while there are old). So what
    // a process has is the most it ever had waiting, and over the limit only growth is held back: a commit goes
    // through when the last one took nothing new, or else when the window manager has begun a frame since. That is
    // as fast as it takes them, and not at all while it is stopped, for as long as it is there. A refused commit
    // would be no better: dcomp.dll ends its process for it (STATUS_FAIL_FAST_EXCEPTION, seen). The process can be
    // ended while it waits.
    const u64 bytes = a->bytes.load(std::memory_order_relaxed);
    if (bytes <= kCommitLimit || window_manager()) return true;
    const u64 frame = state().frames.load(std::memory_order_acquire);
    if (bytes <= a->passed || a->frame != frame) {
        a->passed = bytes;
        a->frame = frame;
        return true;
    }
    if (!a->told.exchange(true))
        logf("[dcomp] this process has %llu MB of the driver's pool, which the window manager has not taken: its commits wait (%s )",
             static_cast<unsigned long long>(bytes >> 20), tags_of(a).c_str());
    {
        Waiting w;
        while (state().frames.load(std::memory_order_acquire) == frame && someone_composes()) usleep(1000);
    }
    const u64 waited = interrupt_time_100ns() - now;
    if (waited > 5000000) logf("[dcomp] this process waited %.1f s for the window manager", waited / 1e7);
    a->passed = a->bytes.load(std::memory_order_relaxed);
    a->frame = state().frames.load(std::memory_order_acquire);
    if (!someone_composes()) {
        logf("[dcomp] the window manager has gone: STATUS_QUOTA_EXCEEDED");
        return false;
    }
    return true;
}

NTOS(ExAllocatePoolWithTag, void*, (u32, u64 size, u32 tag)) { return pool_alloc(size, tag); }
NTOS(ExFreePoolWithTag, void, (void* p, u32)) { pool_free(p); }
NTOS(ExFreePool, void, (void* p)) { pool_free(p); }

// win32kmin.sys, which has the allocator of the driver's half of win32k on the phone.
static NTSTATUS present() { return st::SUCCESS; }
static const Import win32kmin[] = {{"IsWin32AllocPoolImplSupported", reinterpret_cast<const void*>(present)},
                                   {"IsWin32AllocPoolWithQuotaImplSupported", reinterpret_cast<const void*>(present)},
                                   {"IsWin32FreePoolImplSupported", reinterpret_cast<const void*>(present)},
                                   {"Win32AllocPoolImpl", reinterpret_cast<const void*>(ExAllocatePoolWithTag)},
                                   {"Win32AllocPoolWithQuotaImpl", reinterpret_cast<const void*>(ExAllocatePoolWithTag)},
                                   {"Win32FreePoolImpl", reinterpret_cast<const void*>(ExFreePool)}};

u64 new_section(u64 size, u32 protect, u32 attributes) {
    Section s;
    s.size = align_up(size, kPage);
    s.prot = protect;
    s.attrs = attributes;
    auto shared = ke::share_section(s, kPage);
    const u64 object = reinterpret_cast<u64>(shared->cell);
    reference(object);
    return object;
}

NTOS(MmCreateSection, NTSTATUS, (u64* out, u32, u64, const u64* most, u32 protect, u32 attributes, u64 file, u64 file_object)) {
    if (file || file_object) stop("a section of a file is wanted");
    *out = new_section(*most, protect, attributes);
    return st::SUCCESS;
}

NTOS(MmMapViewInSessionSpace, NTSTATUS, (u64 section, u64* base, u64* size)) {
    Cell* c = section_cell(section);
    reference(section);
    *base = c->mem;
    if (!*size) *size = c->size;
    Guard g;
    state().session_views[c->mem] = c;  // a second view of the same section is the same one
    return st::SUCCESS;
}

NTOS(MmUnmapViewInSessionSpace, NTSTATUS, (u64 base)) {
    Cell* c = nullptr;
    {
        Guard g;
        auto& v = state().session_views;
        if (auto it = v.find(base); it != v.end()) c = it->second;
    }
    if (!c) stop("the session has no view at %llx", static_cast<unsigned long long>(base));
    dereference(reinterpret_cast<u64>(c));
    return st::SUCCESS;
}

NTOS(MmMapViewOfSection, NTSTATUS,
     (u64 section, u64 in, u64* base, u64, u64, const u64* offset, u64* size, u32, u32, u32 protect)) {
    Cell* c = section_cell(section);
    if (cell_of(in) != process().cell) stop("a view in another process is wanted");
    if (*base) stop("a view at a fixed address is wanted");
    const u64 from = offset ? *offset : 0;
    if (from >= c->size || *size > c->size - from) return st::INVALID_VIEW_SIZE;
    u64 n = align_up(*size ? *size : c->size - from, kPage), at = 0;
    auto s = std::static_pointer_cast<Section>(ke::proxy(c));
    NTSTATUS r = AddressSpace::get().map_view(at, n, MEM_MAPPED, protect, s->fd, s->fd_base + from, true, s, wow::zero_bits());
    if (!nt_success(r)) return r;
    *base = at;
    *size = n;
    return st::SUCCESS;
}

NTOS(MmUnmapViewOfSection, NTSTATUS, (u64 in, u64 address)) {
    Cell* c = cell_of(in);
    if (c == process().cell) return AddressSpace::get().unmap_view(address);
    // Only that process can do it. It does when it comes here next, or now if it has not for long.
    bool ask;
    {
        Guard g;
        ProcessRecord* r = record_of(c);
        if (!r || r->over) return st::SUCCESS;
        r->unmaps.push_back(address);
        r->unmap_count.store(static_cast<u32>(r->unmaps.size()));
        ask = r->unmaps.size() % 64 == 0;
    }
    if (ask) {
        ke::Message q, a;
        q.op = RpcOp::DrainUnmaps;
        ke::call(c->host_pid, q, a);
    }
    return st::SUCCESS;
}

void drain_unmaps() {
    ProcessRecord* r = process().cell ? record_of(process().cell) : nullptr;
    if (!r || !r->unmap_count.load(std::memory_order_acquire)) return;
    std::vector<u64> views;
    {
        Guard g;
        views.assign(r->unmaps.begin(), r->unmaps.end());
        r->unmaps.clear();
        r->unmap_count.store(0);
    }
    for (u64 v : views) AddressSpace::get().unmap_view(v);
}

}  // namespace pn::dcomp
