// The run-time library of ntoskrnl, as far as the driver uses it. Its structures are in the session's memory.
#include <atomic>
#include <cstring>

#include "../log.hpp"
#include "state.hpp"

namespace pn::dcomp {

// ---- lists that need no lock ---------------------------------------------------------------

// SLIST_HEADER: {how long and how often changed, the first entry}. Both change together.
struct alignas(16) ListHead {
    u64 count, first;
};

static bool swap(ListHead* h, ListHead& seen, ListHead now) {
    u64 a, b;
    u32 failed;
    do {
        asm volatile("ldaxp %0, %1, [%2]" : "=&r"(a), "=&r"(b) : "r"(h) : "memory");
        if (a != seen.count || b != seen.first) {
            asm volatile("clrex");
            seen = {a, b};
            return false;
        }
        asm volatile("stlxp %w0, %1, %2, [%3]" : "=&r"(failed) : "r"(now.count), "r"(now.first), "r"(h) : "memory");
    } while (failed);
    return true;
}
// The length is in the low 16 bits, and the rest counts the changes.
static u64 changed(u64 count, i32 by) { return (count & ~0xFFFFull) + 0x10000 + ((count + static_cast<u64>(static_cast<i64>(by))) & 0xFFFF); }

NTOS(InitializeSListHead, void, (ListHead* h)) { *h = {}; }
NTOS(ExpInterlockedPushEntrySList, u64, (ListHead* h, u64* entry)) {
    ListHead seen = *h, now;
    do {
        *entry = seen.first;
        now = {changed(seen.count, 1), reinterpret_cast<u64>(entry)};
    } while (!swap(h, seen, now));
    return seen.first;
}
NTOS(ExpInterlockedPopEntrySList, u64, (ListHead* h)) {
    ListHead seen = *h, now;
    do {
        if (!seen.first) return 0;
        // Another thread may have taken the entry meanwhile and use it: what is read then is not used, for the count differs.
        now = {changed(seen.count, -1), *gp<volatile u64>(seen.first)};
    } while (!swap(h, seen, now));
    return seen.first;
}
NTOS(ExpInterlockedFlushSList, u64, (ListHead* h)) {
    ListHead seen = *h;
    do {
        if (!seen.first) return 0;
    } while (!swap(h, seen, {(seen.count & ~0xFFFFull) + 0x10000, 0}));
    return seen.first;
}

// ---- RTL_GENERIC_TABLE ---------------------------------------------------------------------

namespace {

struct Link {
    Link *next, *prev;
};
struct Node {  // the element comes after it
    Node *up, *left, *right;
    Link order;
    u64 element() { return reinterpret_cast<u64>(this + 1); }
};
struct Table {
    Node* root;
    Link order;  // as they were put in
    Link* at;
    u32 at_number, count;
    u64 compare, allocate, free, context;
};
static_assert(sizeof(Table) == 0x48);

// Windows keeps the tree balanced by its splaying. Here it is a treap: a node's address says how high it belongs.
u32 rank(const Node* n) { return static_cast<u32>(reinterpret_cast<u64>(n) * 0x9E3779B97F4A7C15ull >> 32); }

Node* find(Table* t, u64 key, Node** parent = nullptr, bool* left = nullptr) {
    Node *n = t->root, *p = nullptr;
    bool to_left = false;
    while (n) {
        u32 c = static_cast<u32>(call(t->compare, reinterpret_cast<u64>(t), key, n->element()));  // 0 less, 1 greater, 2 equal
        if (c == 2) return n;
        p = n;
        to_left = c == 0;
        n = to_left ? n->left : n->right;
    }
    if (parent) *parent = p, *left = to_left;
    return nullptr;
}
void replace(Table* t, Node* old, Node* by) {
    Node* p = old->up;
    if (by) by->up = p;
    if (!p) t->root = by;
    else if (p->left == old) p->left = by;
    else p->right = by;
}
void rotate_up(Table* t, Node* n) {
    Node* p = n->up;
    replace(t, p, n);
    if (p->left == n) {
        p->left = n->right;
        if (n->right) n->right->up = p;
        n->right = p;
    } else {
        p->right = n->left;
        if (n->left) n->left->up = p;
        n->left = p;
    }
    p->up = n;
}

}  // namespace

NTOS(RtlInitializeGenericTable, void, (Table* t, u64 compare, u64 allocate, u64 free, u64 context)) {
    *t = {nullptr, {&t->order, &t->order}, &t->order, 0, 0, compare, allocate, free, context};
}
NTOS(RtlInsertElementGenericTable, u64, (Table* t, u64 key, u32 size, u8* is_new)) {
    Node* p;
    bool left;
    Node* n = find(t, key, &p, &left);
    if (is_new) *is_new = !n;
    if (n) return n->element();
    n = gp<Node>(call(t->allocate, reinterpret_cast<u64>(t), sizeof(Node) + size));
    if (!n) return 0;
    *n = {p, nullptr, nullptr, {&t->order, t->order.prev}};
    std::memcpy(gp<void>(n->element()), gp<void>(key), size);
    (!p ? t->root : left ? p->left : p->right) = n;
    while (n->up && rank(n) > rank(n->up)) rotate_up(t, n);
    t->order.prev->next = &n->order;
    t->order.prev = &n->order;
    ++t->count;
    t->at = &t->order;
    t->at_number = 0;
    return n->element();
}
NTOS(RtlLookupElementGenericTable, u64, (Table* t, u64 key)) {
    Node* n = find(t, key);
    return n ? n->element() : 0;
}
NTOS(RtlDeleteElementGenericTable, u8, (Table* t, u64 key)) {
    Node* n = find(t, key);
    if (!n) return 0;
    while (n->left || n->right) rotate_up(t, !n->left ? n->right : !n->right || rank(n->left) > rank(n->right) ? n->left : n->right);
    replace(t, n, nullptr);
    n->order.prev->next = n->order.next;
    n->order.next->prev = n->order.prev;
    --t->count;
    t->at = &t->order;
    t->at_number = 0;
    call(t->free, reinterpret_cast<u64>(t), reinterpret_cast<u64>(n));
    return 1;
}
NTOS(RtlEnumerateGenericTableWithoutSplaying, u64, (Table* t, Node** at)) {
    Node* n = *at;
    if (!n || n->right) {
        n = n ? n->right : t->root;
        while (n && n->left) n = n->left;
    } else {
        while (n->up && n->up->right == n) n = n->up;
        n = n->up;
    }
    if (!n) return 0;
    *at = n;
    return n->element();
}
NTOS(RtlGetElementGenericTable, u64, (Table* t, u32 i)) {
    if (i >= t->count) return 0;
    Link* l = t->order.next;
    while (i--) l = l->next;
    return reinterpret_cast<u64>(l + 1);
}
NTOS(RtlNumberGenericTableElements, u32, (const Table* t)) { return t->count; }
NTOS(RtlIsGenericTableEmpty, u8, (const Table* t)) { return !t->root; }

// ---- security descriptors ------------------------------------------------------------------

// The driver makes them for the objects it shares. Nobody asks for them here.
namespace {
struct RawSid {
    u8 revision, count, authority[6];
    u32 parts[15];
    u32 size() const { return 8 + 4u * count; }
};
struct Acl {
    u8 revision, pad;
    u16 size, count, pad2;
};
struct Descriptor {
    u8 revision, pad;
    u16 control;
    u32 pad2;
    u64 owner, group, sacl, dacl;
    NTSTATUS put(u64& field, u64 v, u16 flags, u16 on) {
        field = v;
        control = static_cast<u16>((control & ~flags) | on);
        return st::SUCCESS;
    }
};
}  // namespace
NTOS(RtlLengthRequiredSid, u32, (u32 n)) { return 8 + 4 * n; }
NTOS(RtlInitializeSid, NTSTATUS, (RawSid* s, const u8* authority, u8 n)) {
    s->revision = 1;
    s->count = n;
    std::memcpy(s->authority, authority, 6);
    return st::SUCCESS;
}
NTOS(RtlSubAuthoritySid, u32*, (RawSid* s, u32 i)) { return &s->parts[i]; }
NTOS(RtlLengthSid, u32, (const RawSid* s)) { return s->size(); }
NTOS(RtlCopySid, NTSTATUS, (u32 room, RawSid* to, const RawSid* s)) {
    if (room < s->size()) return st::BUFFER_TOO_SMALL;
    std::memcpy(to, s, s->size());
    return st::SUCCESS;
}
NTOS(RtlCreateAcl, NTSTATUS, (Acl* a, u32 size, u32 revision)) {
    *a = {static_cast<u8>(revision), 0, static_cast<u16>(size & ~3u), 0, 0};
    return st::SUCCESS;
}
NTOS(RtlAddAce, NTSTATUS, (Acl* a, u32, u32 before, const u8* list, u32 size)) {
    auto length = [](const u8* ace) { return *reinterpret_cast<const u16*>(ace + 2); };
    u8* at = reinterpret_cast<u8*>(a + 1);
    for (u32 i = 0; i < a->count; ++i) at += length(at);
    u32 n = 0;
    for (u32 o = 0; o < size; o += length(list + o), ++n)
        if (length(list + o) < 4) return st::INVALID_PARAMETER;
    if (at + size > reinterpret_cast<u8*>(a) + a->size) return 0xC0000099;  // STATUS_ALLOTTED_SPACE_EXCEEDED
    if (before < a->count) stop("an ACE goes into the middle of a list");
    std::memcpy(at, list, size);
    a->count = static_cast<u16>(a->count + n);
    return st::SUCCESS;
}
NTOS(RtlCreateSecurityDescriptor, NTSTATUS, (Descriptor* d, u32 revision)) {
    *d = {};
    d->revision = static_cast<u8>(revision);
    return st::SUCCESS;
}
NTOS(RtlSetOwnerSecurityDescriptor, NTSTATUS, (Descriptor* d, u64 sid, u8 by_default)) { return d->put(d->owner, sid, 1, by_default ? 1 : 0); }
NTOS(RtlSetGroupSecurityDescriptor, NTSTATUS, (Descriptor* d, u64 sid, u8 by_default)) { return d->put(d->group, sid, 2, by_default ? 2 : 0); }
NTOS(RtlSetDaclSecurityDescriptor, NTSTATUS, (Descriptor* d, u8 present, u64 acl, u8 by_default)) {
    return d->put(d->dacl, present ? acl : 0, 0xC, static_cast<u16>((present ? 4 : 0) | (by_default ? 8 : 0)));
}
NTOS(RtlSetSaclSecurityDescriptor, NTSTATUS, (Descriptor* d, u8 present, u64 acl, u8 by_default)) {
    return d->put(d->sacl, present ? acl : 0, 0x30, static_cast<u16>((present ? 0x10 : 0) | (by_default ? 0x20 : 0)));
}

// ---- strings, tracing, and what always has the same answer ---------------------------------

NTOS(RtlInitUnicodeString, void, (UnicodeString* s, const char16_t* text)) {
    size_t n = text ? std::char_traits<char16_t>::length(text) * 2 : 0;
    s->Length = static_cast<u16>(n);
    s->MaximumLength = static_cast<u16>(text ? n + 2 : 0);
    s->Buffer = reinterpret_cast<u64>(text);
}
NTOS(RtlSetBits, void, (u64* bitmap, u32 from, u32 count)) {  // RTL_BITMAP {size, the bits}
    auto* bits = gp<u32>(bitmap[1]);
    for (u32 i = from; i < from + count; ++i) bits[i / 32] |= 1u << (i % 32);
}
NTOS(EtwEventEnabled, u8, ()) { return 0; }
NTOS(EtwWrite, NTSTATUS, ()) { return st::SUCCESS; }
NTOS(EtwWriteTransfer, NTSTATUS, ()) { return st::SUCCESS; }
// A line for the recorder of traces, which nobody reads here. The driver writes one wherever it refuses something.
NTOS(WppAutoLogTrace, NTSTATUS, ()) { return st::SUCCESS; }
NTOS(GetMaxOpenRetries, u32, ()) { return 1; }
NTOS(IsGetMaxOpenRetriesSupported, NTSTATUS, ()) { return st::SUCCESS; }
NTOS(IsLegacyTouchPadDevice, u8, ()) { return 0; }
NTOS(IsPTPInputEnabled, u32, ()) { return 1; }
static const u64 user_probe_address = 0x7FFFFFFF0000;
static const Import probe("MmUserProbeAddress", &user_probe_address);

// Exceptions the driver raises itself. fault() (driver.cpp) knows the instruction, and the code in x0.
#define RAISE "brk #0x4D31\n"
[[gnu::naked]] NTOS(ExRaiseStatus, void, (u32)) { asm(RAISE); }
[[gnu::naked]] NTOS(ExRaiseAccessViolation, void, ()) { asm("movz w0, #5\nmovk w0, #0xC000, lsl #16\n" RAISE); }
[[gnu::naked]] NTOS(ExRaiseDatatypeMisalignment, void, ()) { asm("movz w0, #2\nmovk w0, #0x8000, lsl #16\n" RAISE); }

}  // namespace pn::dcomp
