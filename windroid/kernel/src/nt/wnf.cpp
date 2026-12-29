// The Windows Notification Facility: states with a name (a number) that hold a little data and that
// anyone can publish and subscribe to. Services say through them that they are ready.
//
// A process registers one event. When a state it subscribed to changes, the event is set, and ntdll
// collects what is new with NtGetCompleteWnfStateSubscription. Data scopes are not kept apart: there
// is one user and one session.
//
// A name says itself what outlives a restart: that it exists (a program made it to stay), and what it holds. Both are in
// the registry, below kKept: a value for each name, and in the key Data {stamp, data} of those that have some.
//
// Lock order: the registry's, then the session's.
#include <unistd.h>

#include <algorithm>

#include "../ke.hpp"
#include "../log.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"

namespace pn {

using namespace win32k;

namespace {

constexpr u32 kDataAvailable = 1;
constexpr u32 kMaxData = 0x1000;
constexpr u64 kNameKey = 0x41C64E6DA3BC0074ull;  // names go around scrambled with this
constexpr NTSTATUS kNoMoreEntries = 0x8000001A;
constexpr u64 kProvisioned = 0x0C900B29A3BC0875ull;  // WNF_DEVM_PROVISIONING_COMPLETE

struct WnfState {
    u32 stamp = 0;  // how often it was published
    svector<u8> data;
};

struct Subscription {
    u64 id = 0, name = 0, pid = 0;
    u32 seen = 0;  // the last stamp that was delivered
    u32 events = 0;
};

// What is in a name: 4 bits version, 2 lifetime, 4 scope, 1 that its data stays, and the rest makes it unique.
constexpr u32 kTemporary = 3, kMachine = 4;
constexpr u32 kPermanent = 1;  // lifetime of one that a program makes to stay; 0 are those that Windows brings
constexpr u32 lifetime(u64 name) { return (name ^ kNameKey) >> 4 & 3; }
constexpr bool keeps_data(u64 name) { return ((name ^ kNameKey) >> 10 & 1) && lifetime(name) <= kPermanent; }
constexpr u64 unique(u64 name) { return (name ^ kNameKey) >> 11; }
const std::u16string kKept = u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Notifications";

struct Shared {
    bool loaded = false;
    smap<u64, WnfState> states;
    svector<Subscription> subscriptions;
    u64 next_id = 1;
    u32 next_name = 1;
};

Shared& shared() { return shared_state<Shared>(SLOT_WNF); }  // the ke lock guards it; call before taking that

struct DeliveryDescriptor {
    u64 SubscriptionId, StateName;
    u32 ChangeStamp, StateDataSize, EventMask;
    u8 TypeId[16];
    u32 StateDataOffset;
};
static_assert(sizeof(DeliveryDescriptor) == 0x30);

std::shared_ptr<Event>& own_event() {
    static auto* e = new std::shared_ptr<Event>;
    return *e;
}

u32 stamp_of(Shared& sh, u64 name) {
    auto& states = sh.states;
    auto it = states.find(name);
    return it == states.end() ? 0 : it->second.stamp;
}

bool pending(Shared& sh, const Subscription& s) { return (s.events & kDataAvailable) && stamp_of(sh, s.name) > s.seen; }

std::u16string value_name(u64 name) {
    char b[20];
    std::snprintf(b, sizeof b, "%016llX", static_cast<unsigned long long>(name));
    return widen(b);
}

// Writes down what the state holds now, if that is to outlive a restart. An empty one is not there.
void keep_data(u64 name) {
    if (!keeps_data(name)) return;
    RegistryLock lk;
    std::vector<u8> v(4);
    {
        Shared& sh = shared();
        ke::Guard g;
        auto it = sh.states.find(name);
        if (it != sh.states.end() && it->second.stamp) {
            std::memcpy(v.data(), &it->second.stamp, 4);
            v.insert(v.end(), it->second.data.begin(), it->second.data.end());
        }
    }
    std::shared_ptr<RegNode> key;
    bool made;
    for (const std::u16string& k : {kKept, kKept + u"\\Data"})
        if (!nt_success(reg_create(k, 0, {}, key, made))) return;
    u32 stamp;
    std::memcpy(&stamp, v.data(), 4);
    if (stamp) reg_set_value(*key, value_name(name), reg::REG_BINARY, v.data(), v.size());
    else reg_delete_value(*key, value_name(name));
}

// With the ke lock held.
u64 make_name(Shared& sh, u32 lifetime, u32 scope, bool keep) {
    const u64 name = (1 | lifetime << 4 | (scope & 15) << 6 | (keep ? 1 << 10 : 0) | static_cast<u64>(sh.next_name++) << 11) ^ kNameKey;
    sh.states[name];
    return name;
}

void notify_self() {
    std::shared_ptr<Event> event;
    {
        ke::Guard g;
        event = own_event();
    }
    if (!event) return;
    std::lock_guard lk(wait_mutex());
    event->set(true);
}

}  // namespace

// In the session's first process, when the registry is there.
void wnf_init() {
    RegistryLock lk;
    Shared& sh = shared();
    ke::Guard g;
    if (std::exchange(sh.loaded, true)) return;
    auto each = [&](const std::u16string& path, auto&& take) {
        std::shared_ptr<RegNode> key;
        if (!nt_success(reg_open(path, false, key))) return;
        reg_load(*key);
        for (const RegValue& v : key->values)
            if (const u64 name = std::strtoull(narrow(v.name).c_str(), nullptr, 16)) take(name, v.data);
    };
    each(kKept, [&](u64 name, const std::vector<u8>&) {
        sh.states[name];
        sh.next_name = std::max(sh.next_name, static_cast<u32>(unique(name)) + 1);  // no other one gets it again
    });
    each(kKept + u"\\Data", [&](u64 name, const std::vector<u8>& data) {
        if (data.size() < 4 || !keeps_data(name)) return;
        WnfState& state = sh.states[name];
        std::memcpy(&state.stamp, data.data(), 4);
        state.data.assign(data.begin() + 4, data.end());
    });
}

u64 temporary_wnf_name() {
    Shared& sh = shared();
    ke::Guard g;
    return make_name(sh, kTemporary, kMachine, false);
}

void forget_wnf(u64 name) {
    Shared& sh = shared();
    ke::Guard g;
    sh.states.erase(name);
}

// NtSetWnfProcessNotificationEvent(event)
NTSYS(NtSetWnfProcessNotificationEvent) {
    NTSTATUS s;
    auto event = ref_as<Event>(c.arg(0), ObjType::Event, s);
    if (!event) return s;
    std::lock_guard lk(wait_mutex());
    if (!ke::share(event)) return st::INVALID_PARAMETER;
    ke::Guard g;
    own_event() = event;
    for (ke::Cell* p : ke::processes())
        if (p->host_pid == getpid()) p->wnf_event = event->cell;
    return st::SUCCESS;
}

NTSTATUS publish_wnf(u64 name, const void* data, u32 size, const u32* only_after) {
    if (size > kMaxData) return st::INVALID_PARAMETER;
    bool self = false;
    {
        Shared& sh = shared();
        ke::Guard g;
        if (lifetime(name) == kTemporary && !sh.states.count(name)) return st::OBJECT_NAME_NOT_FOUND;  // it has been taken away
        WnfState& state = sh.states[name];
        if (only_after && *only_after != state.stamp) return st::UNSUCCESSFUL;
        const u8* bytes = static_cast<const u8*>(data);
        state.data.assign(bytes, bytes + size);
        ++state.stamp;
        PN_TRACE("    state %llx: %u bytes, change %u", (unsigned long long)name, size, state.stamp);

        auto live = ke::processes();
        std::erase_if(sh.subscriptions, [&](const Subscription& s) {
            return std::none_of(live.begin(), live.end(), [&](ke::Cell* p) { return p->pid == s.pid; });
        });
        for (ke::Cell* p : live) {
            if (!p->wnf_event) continue;
            if (std::none_of(sh.subscriptions.begin(), sh.subscriptions.end(),
                             [&](const Subscription& s) { return s.pid == p->pid && s.name == name && pending(sh, s); }))
                continue;
            if (p->host_pid == getpid()) {
                self = true;
            } else {
                p->wnf_event->state = true;
                ++p->wnf_event->times_set;
                ke::changed(p->wnf_event);
            }
        }
    }
    if (self) notify_self();
    keep_data(name);
    if (name == kProvisioned && size && *static_cast<const u8*>(data) == 1) drive_is_set_up();
    return st::SUCCESS;
}

// NtUpdateWnfStateData(name, data, size, type, scope, matching stamp, check stamp)
NTSYS(NtUpdateWnfStateData) {
    const u32 stamp = c.arg32(5);
    return publish_wnf(*gp<u64>(c.arg(0)), gp<void>(c.arg(1)), c.arg(1) ? c.arg32(2) : 0, c.arg32(6) ? &stamp : nullptr);
}

// NtQueryWnfStateData(name, type, scope, stamp*, buffer, size*)
NTSYS(NtQueryWnfStateData) {
    if (!c.arg(5) || !c.arg(3)) return st::INVALID_PARAMETER;
    Shared& sh = shared();
    ke::Guard g;
    auto& states = sh.states;
    auto it = states.find(*gp<u64>(c.arg(0)));
    u32 room = *gp<u32>(c.arg(5)), size = it == states.end() ? 0 : static_cast<u32>(it->second.data.size());
    *gp<u32>(c.arg(5)) = size;
    *gp<u32>(c.arg(3)) = it == states.end() ? 0 : it->second.stamp;
    if (size > room) return st::BUFFER_TOO_SMALL;
    if (size) std::memcpy(gp<void>(c.arg(4)), it->second.data.data(), size);
    return st::SUCCESS;
}

// NtQueryWnfStateNameInformation(name, class, scope, buffer, size): 0 whether the name exists,
// 1 whether it has subscribers, 2 whether all of them have seen the latest data
NTSYS(NtQueryWnfStateNameInformation) {
    if (c.arg32(4) < 4 || !c.arg(3)) return st::BUFFER_TOO_SMALL;
    u64 name = *gp<u64>(c.arg(0));
    Shared& sh = shared();
    ke::Guard g;
    bool any = false, waiting = false;
    for (const Subscription& s : sh.subscriptions)
        if (s.name == name) any = true, waiting |= pending(sh, s);
    switch (c.arg32(1)) {
        case 0: *gp<u32>(c.arg(3)) = sh.states.count(name) || any; return st::SUCCESS;
        case 1: *gp<u32>(c.arg(3)) = any; return st::SUCCESS;
        case 2: *gp<u32>(c.arg(3)) = !waiting; return st::SUCCESS;
    }
    return st::INVALID_PARAMETER;
}

// NtSubscribeWnfStateChange(name, seen stamp, events, id*). Once per process and name; again to change it.
NTSYS(NtSubscribeWnfStateChange) {
    u64 name = *gp<u64>(c.arg(0)), pid = static_cast<u64>(getpid()) * 8;
    bool now;
    {
        Shared& sh = shared();
        ke::Guard g;
        auto it = std::find_if(sh.subscriptions.begin(), sh.subscriptions.end(),
                               [&](const Subscription& s) { return s.pid == pid && s.name == name; });
        if (it == sh.subscriptions.end()) {
            sh.subscriptions.push_back({sh.next_id++, name, pid, 0, 0});
            it = std::prev(sh.subscriptions.end());
        }
        it->seen = c.arg32(1);
        it->events = c.arg32(2);
        if (c.arg(3)) *gp<u64>(c.arg(3)) = it->id;
        now = pending(sh, *it);
        PN_TRACE("    subscribes to %llx after change %u, events 0x%x", (unsigned long long)name, it->seen, it->events);
    }
    if (now) notify_self();
    return st::SUCCESS;
}

NTSYS(NtUnsubscribeWnfStateChange) {
    u64 name = *gp<u64>(c.arg(0)), pid = static_cast<u64>(getpid()) * 8;
    Shared& sh = shared();
    ke::Guard g;
    std::erase_if(sh.subscriptions, [&](const Subscription& s) { return s.pid == pid && s.name == name; });
    return st::SUCCESS;
}

// NtGetCompleteWnfStateSubscription(old name*, old id*, old events, old status, descriptor, size):
// says how the last delivery went and gets the next one.
NTSYS(NtGetCompleteWnfStateSubscription) {
    u64 pid = static_cast<u64>(getpid()) * 8;
    Shared& sh = shared();
    ke::Guard g;
    if (c.arg(1) && c.arg32(3) >> 31) {  // deliver it again
        u64 id = *gp<u64>(c.arg(1));
        for (Subscription& s : sh.subscriptions)
            if (s.id == id && s.pid == pid && s.seen) --s.seen;
    }
    if (!c.arg(4)) return st::SUCCESS;
    for (Subscription& s : sh.subscriptions) {
        if (s.pid != pid || !pending(sh, s)) continue;
        const WnfState& state = sh.states[s.name];
        u32 size = static_cast<u32>(state.data.size());
        if (c.arg32(5) < sizeof(DeliveryDescriptor) + size) return st::BUFFER_TOO_SMALL;
        auto* d = gp<DeliveryDescriptor>(c.arg(4));
        *d = {s.id, s.name, state.stamp, size, kDataAvailable, {}, sizeof(DeliveryDescriptor)};
        if (size) std::memcpy(d + 1, state.data.data(), size);
        s.seen = state.stamp;
        return st::SUCCESS;
    }
    return kNoMoreEntries;
}

// NtCreateWnfStateName(name*, lifetime, scope, permanent data, type, max size, security)
NTSYS(NtCreateWnfStateName) {
    if (c.arg32(1) > 3 || !c.arg32(1) || c.arg32(5) > kMaxData) return st::INVALID_PARAMETER;
    RegistryLock lk;
    u64 name;
    {
        Shared& sh = shared();
        ke::Guard g;
        name = make_name(sh, c.arg32(1), c.arg32(2), c.flag(3));
    }
    if (lifetime(name) == kPermanent) {
        std::shared_ptr<RegNode> key;
        bool made;
        const u32 most = c.arg32(5);
        NTSTATUS s = reg_create(kKept, 0, {}, key, made);
        if (nt_success(s)) s = reg_set_value(*key, value_name(name), reg::REG_BINARY, reinterpret_cast<const u8*>(&most), 4);
        if (!nt_success(s)) return s;
    }
    *gp<u64>(c.arg(0)) = name;
    return st::SUCCESS;
}

NTSYS(NtDeleteWnfStateName) {
    const u64 name = *gp<u64>(c.arg(0));
    {
        Shared& sh = shared();
        ke::Guard g;
        sh.states.erase(name);
    }
    keep_data(name);
    std::shared_ptr<RegNode> key;
    RegistryLock lk;
    if (lifetime(name) == kPermanent && nt_success(reg_open(kKept, false, key))) reg_delete_value(*key, value_name(name));
    return st::SUCCESS;
}

NTSYS(NtDeleteWnfStateData) {
    const u64 name = *gp<u64>(c.arg(0));
    {
        Shared& sh = shared();
        ke::Guard g;
        auto it = sh.states.find(name);
        if (it != sh.states.end()) it->second.data.clear();
    }
    keep_data(name);
    return st::SUCCESS;
}

}  // namespace pn
