// The devices of the Windows Filtering Platform: \Device\WFPDev, WfpAle, NXTIPSECDevice and IPSECDOSPDevice.
//
// The Base Filtering Engine (bfe.dll) hands the filters it keeps to tcpip.sys through them, and does not start
// without them; the Windows Firewall service (MpsSvc) needs the engine, and the AppX deployment refuses every
// package while the firewall service does not run (0x80073D0A).
//
// NOTHING FILTERS HERE. There is no tcpip.sys: sockets are Android's (nt/afd.cpp), and no filter is applied to them.
// The services keep their rules, and "the firewall runs" says no more than that the service does. What keeps other
// devices out is nt/netguard.cpp, which knows nothing of these filters. The device knows what it was given: it decodes the
// filters, keeps their number, layer, action and callout, answers from that, and says once in the log when the first
// one arrives that would block something.
//
// The requests are read from the drivers of 15254: tcpip.sys 0x89fa0 (WFPDev; it passes them on to netio.sys,
// IoctlKfd*, and fwpkclnt.sys, FwppDispatchDevCtl0), 0x8a250 (WfpAle) and 0x1d98f8 (IPsec). The layout of a batch of
// filters is the one of the format string in netio.sys (types 0x59c52, type 1 at +0x846). A request that is not
// known gets what tcpip.sys answers for it, and a line in the log. There is none that lists filters: that question
// the engine answers itself.
//
// The state belongs to the process that opened the device, which is only the engine's: Windows clears it when a
// new engine connects (kResetIfNew).
#include <array>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <vector>

#include "../file.hpp"
#include "../log.hpp"
#include "../syscall.hpp"

namespace pn {

const char16_t* const kWfpDevices[4] = {u"WFPDev", u"WfpAle", u"NXTIPSECDevice", u"IPSECDOSPDevice"};

namespace {
enum : u8 { kEngine, kAle };  // positions in kWfpDevices

// WFPDev
constexpr u32 kAddIndex = 0x128004;       // {encoded: layer, kind} -> u32 position among the indices of the layer
constexpr u32 kDeleteIndex = 0x128008;    // {u32 layer, u32 position}
constexpr u32 kBatchUpdate = 0x128018;    // {encoded: filters to add and to remove}
constexpr u32 kAddCallout = 0x12801C;     // GUID -> u32 number; counts its users
constexpr u32 kRemoveCallout = 0x128020;  // GUID
constexpr u32 kAddCache = 0x128028;       // {encoded: layer, sizes}
constexpr u32 kDeleteCache = 0x12802C;
constexpr u32 kCommit = 0x128030;         // -> for each layer a byte: its filters changed
constexpr u32 kAbort = 0x128034;
constexpr u32 kResetIfNew = 0x12803C;     // clears what an earlier engine left
constexpr u32 kEngineState = 0x128040;    // u32: 1 starting, 3 running
constexpr u32 kFindCallout = 0x124044;    // GUID -> u32 number, 0 if there is none
constexpr u32 kEngineSecurity = 0x124048, kEngineSecurity2 = 0x12404C;  // who of the kernel's clients may use the engine
// WfpAle
constexpr u32 kAleOption = 0x124020;      // u32
constexpr u32 kAlePort = 0x128014;        // u16

constexpr NTSTATUS kNoSuchFilter = 0xC0220003;  // STATUS_FWP_FILTER_NOT_FOUND
constexpr u32 kLayers = 0x66, kFirstCallout = 0x100;
constexpr u32 kEncodedHeader = 0x10;
constexpr u32 kActionBlock = 0x1001, kActionCallsOut = 0x4000;

using Guid = std::array<u64, 2>;
struct Callout {
    u32 number;
    u32 users;
};
struct Filter {
    u32 layer;
    u32 action;
    u32 callout;  // its number, if the action asks one
};
struct Batch {
    std::map<u64, Filter> added;
    std::vector<std::pair<u64, u32>> removed;  // number, layer
};
std::mutex g_mutex;
std::map<Guid, Callout> g_callouts;
std::set<u32> g_indices[kLayers];
std::map<u64, Filter> g_filters;
std::vector<Batch> g_pending;  // of the transaction

// What is accepted and has no effect, said once for each kind: the engine believes that it holds.
void no_effect(u32 code, const char* what) {
    static std::set<u32> said;
    if (said.insert(code).second) logf("[wfp] %s: accepted, without effect here", what);
}

// Reads what NdrMesTypeEncode wrote: 4 bytes for a pointer, and what it points to after the construct it is in.
class Encoded {
public:
    Encoded(u64 at, u32 len) : p_(gp<u8>(at)), end_(len) {}
    bool good() const { return good_; }
    bool finished() const { return good_ && ((at_ + 7) & ~7ull) == end_; }  // the whole is filled up to a multiple of 8

    void align(u32 to) { at_ = (at_ + to - 1) & ~u64{to - 1}; }
    template <typename T>
    T get() {
        align(sizeof(T));
        T v{};
        if (const u8* q = skip(sizeof(T))) std::memcpy(&v, q, sizeof(T));
        return v;
    }
    const u8* skip(u64 n) {
        if (!good_ || n > end_ - std::min(at_, end_)) return good_ = false, nullptr;
        at_ += n;
        return p_ + at_ - n;
    }
    u32 count(u32 least) {  // of an array whose elements take at least so many bytes
        const u32 n = get<u32>();
        if (n > (end_ - std::min(at_, end_)) / least) good_ = false;
        return good_ ? n : 0;
    }
    void refuse() { good_ = false; }

private:
    const u8* p_;
    u64 at_ = kEncodedHeader, end_;
    bool good_ = true;
};
using Later = std::vector<std::function<void()>>;
void finish(Later& later) {
    for (auto& f : later) f();
}

void skip_bytes(Encoded& e) { e.skip(e.count(1)); }
void skip_sid(Encoded& e) {
    const u32 n = e.count(4);
    e.skip(8 + 4ull * n);
}
void skip_sids(Encoded& e) {  // {SID*, attributes}[]
    Later later;
    for (u32 i = 0, n = e.count(8); i < n; ++i) {
        if (e.get<u32>()) later.push_back([&e] { skip_sid(e); });
        e.get<u32>();
    }
    finish(later);
}
void skip_blob(Encoded& e) {
    e.get<u32>();
    if (e.get<u32>()) skip_bytes(e);
}

// FWP_VALUE and FWP_CONDITION_VALUE
void skip_value(Encoded& e, Later& later, bool in_range = false) {
    const u32 type = e.get<u32>();
    if (e.get<u32>() != type || (in_range && type == 0x102)) return e.refuse();
    auto points = [&](std::function<void()> to) {
        if (e.get<u32>()) later.push_back(std::move(to));
    };
    switch (type) {
        case 0: return;                                                                   // nothing
        case 1: case 5: case 19: e.get<u8>(); return;
        case 2: case 6: e.get<u16>(); return;
        case 3: case 7: case 9: e.get<u32>(); return;
        case 4: case 8: case 10: return points([&e] { e.get<u64>(); });
        case 11: return points([&e] { e.skip(16); });
        case 12: case 14: case 16: return points([&e] { skip_blob(e); });                 // also descriptors
        case 13: return points([&e] { skip_sid(e); });
        case 15: return points([&e] {                                                     // FWP_TOKEN_INFORMATION
            e.get<u32>();
            const bool sids = e.get<u32>() != 0;
            e.get<u32>();
            const bool restricted = e.get<u32>() != 0;
            if (sids) skip_sids(e);
            if (restricted) skip_sids(e);
        });
        case 17: return points([&e] {                                                     // a string
            e.get<u32>();
            e.get<u32>();
            e.skip(2ull * e.count(2));
        });
        case 18: return points([&e] { e.skip(6); });
        case 20: return points([&e] { e.skip(8); });
        case 0x100: return points([&e] { e.get<u64>(); });                                // address and mask
        case 0x101: return points([&e] { e.skip(17); });
        case 0x102: return points([&e] {                                                  // from, to
            Later ends;
            skip_value(e, ends, true);
            skip_value(e, ends, true);
            finish(ends);
        });
    }
    e.refuse();
}

void read_filter(Encoded& e, u32 layer, Batch& batch) {
    Later later;
    const u64 number = e.get<u64>();
    skip_value(e, later);  // the weight
    e.get<u16>();
    e.get<u16>();
    e.get<u32>();
    if (e.get<u32>()) {
        later.push_back([&e] {
            Later values;
            for (u32 i = 0, n = e.count(16); i < n; ++i) {
                e.get<u16>();  // the field
                e.get<u16>();
                e.get<u32>();  // how it is compared
                skip_value(e, values);
            }
            finish(values);
        });
    }
    Filter f{layer, e.get<u32>(), 0};
    f.callout = e.get<u32>();
    if (!(f.action & kActionCallsOut)) f.callout = 0;
    e.get<u64>();
    // The context of a provider (an IPsec policy, for example): nobody here could do what it says.
    if (e.get<u32>()) {
        logf("[wfp] filter %llu has a context: not supported", static_cast<unsigned long long>(number));
        return e.refuse();
    }
    finish(later);
    batch.added[number] = f;
}

bool read_batch(Encoded& e, Batch& batch) {
    if (!e.get<u32>()) return false;  // the pointer to the whole
    e.get<u32>();
    const u32 add = e.get<u32>();
    e.get<u16>();
    const bool keys = e.get<u32>() != 0, filters = e.get<u32>() != 0;
    const u32 remove = e.get<u32>();
    const bool removals = e.get<u32>() != 0;
    std::vector<u32> layers;
    if (keys) {
        for (u32 i = 0, n = e.count(24); i < n; ++i) {
            e.get<u32>();  // a GUID; it is aligned to 4
            e.skip(12);
            layers.push_back(e.get<u32>());
            e.get<u32>();
            if (layers.back() >= kLayers) return false;
        }
    }
    if (filters) {
        std::vector<bool> there;
        for (u32 i = 0, n = e.count(4); i < n; ++i) there.push_back(e.get<u32>() != 0);
        if (there.size() != layers.size()) return false;
        for (size_t i = 0; i < there.size(); ++i) {
            if (!there[i]) return false;
            read_filter(e, layers[i], batch);
        }
    }
    if (removals) {
        const u32 n = e.count(16);
        e.align(8);  // as its elements, which hold a u64
        for (u32 i = 0; i < n; ++i) {
            const u32 layer = e.get<u32>();
            e.get<u32>();
            batch.removed.emplace_back(e.get<u64>(), layer);
        }
    }
    return e.finished() && batch.added.size() == add && batch.removed.size() == remove;
}

u32 first_free(const std::set<u32>& used) {
    u32 n = 0;
    for (u32 u : used) {
        if (u != n) break;
        ++n;
    }
    return n;
}

// What the transaction asks for, all or nothing. Marks the layers whose filters change.
NTSTATUS commit(u8* changed) {
    std::map<u64, Filter> now = g_filters;
    std::vector<Batch> pending = std::move(g_pending);
    g_pending.clear();
    for (const Batch& b : pending) {
        for (auto& [number, layer] : b.removed) {
            auto it = now.find(number);
            if (it == now.end() || it->second.layer != layer) {
                // The engine tries again every minute, for ever, and holds its lock meanwhile (BfeDriverCommitTransaction).
                logf("[wfp] transaction refused: no filter %llu in layer %u to remove", static_cast<unsigned long long>(number), layer);
                return kNoSuchFilter;
            }
            now.erase(it);
            changed[layer] = 1;
        }
        for (auto& [number, f] : b.added) {
            now[number] = f;
            changed[f.layer] = 1;
        }
    }
    g_filters = std::move(now);
    static bool said = false;
    if (said) return st::SUCCESS;
    for (auto& [number, f] : g_filters) {
        if (f.action != kActionBlock) continue;
        logf("[wfp] filter %llu of layer %u blocks, but filters are not applied to sockets here", static_cast<unsigned long long>(number), f.layer);
        said = true;
        break;
    }
    return st::SUCCESS;
}

NTSTATUS engine_request(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    std::lock_guard lock(g_mutex);
    auto number = [&](u32 value) {
        *gp<u32>(out) = value;
        info = 4;
        return st::SUCCESS;
    };
    switch (code) {
        case kAddIndex: {
            if (in_len < kEncodedHeader + 8 || out_len < 4) return st::INVALID_PARAMETER;
            const u32 layer = *gp<u16>(in + kEncodedHeader + 4);
            if (layer >= kLayers) return st::INVALID_PARAMETER;
            const u32 n = first_free(g_indices[layer]);
            g_indices[layer].insert(n);
            return number(n);
        }
        case kDeleteIndex: {
            if (in_len < 8) return st::INVALID_PARAMETER;
            const u32 layer = *gp<u32>(in);
            return layer < kLayers && g_indices[layer].erase(*gp<u32>(in + 4)) ? st::SUCCESS : st::INVALID_PARAMETER;
        }
        case kFindCallout: {
            if (in_len < 16 || out_len < 4) return st::INVALID_PARAMETER;
            auto it = g_callouts.find(*gp<Guid>(in));
            return number(it == g_callouts.end() ? 0 : it->second.number);
        }
        case kAddCallout: {
            if (in_len < 16 || out_len < 4) return st::INVALID_PARAMETER;
            const Guid id = *gp<Guid>(in);
            auto it = g_callouts.find(id);
            if (it == g_callouts.end()) {
                std::set<u32> used;
                for (auto& [k, c] : g_callouts) used.insert(c.number - kFirstCallout);
                it = g_callouts.emplace(id, Callout{kFirstCallout + first_free(used), 0}).first;
            }
            ++it->second.users;
            return number(it->second.number);
        }
        case kRemoveCallout: {
            if (in_len < 16) return st::INVALID_PARAMETER;
            auto it = g_callouts.find(*gp<Guid>(in));
            if (it != g_callouts.end() && --it->second.users == 0) g_callouts.erase(it);
            return st::SUCCESS;
        }
        case kBatchUpdate: {
            if (in_len < kEncodedHeader) return st::INVALID_PARAMETER;
            Encoded e(in, in_len);
            Batch b;
            if (!read_batch(e, b)) {
                logf("[wfp] a batch of filters (%u bytes) is not understood", in_len);
                return st::INVALID_PARAMETER;
            }
            g_pending.push_back(std::move(b));
            return st::SUCCESS;
        }
        case kCommit: {
            if (out_len < kLayers) return st::INVALID_PARAMETER;
            std::memset(gp<void>(out), 0, kLayers);
            const NTSTATUS s = commit(gp<u8>(out));
            if (nt_success(s)) info = kLayers;
            return s;
        }
        case kAbort:
            g_pending.clear();
            return st::SUCCESS;
        case kEngineState:  // for the drivers that wait for the engine; there are none
            return in_len < 4 ? st::INVALID_PARAMETER : st::SUCCESS;
        case kAddCache:     // room for what a decision remembers, and nothing decides
        case kDeleteCache:
        case kResetIfNew:   // nothing to clear: an earlier engine's state went with its process
            return st::SUCCESS;
        case kEngineSecurity:
        case kEngineSecurity2:
            no_effect(kEngineSecurity, "who of the drivers may use the engine");
            return st::SUCCESS;
    }
    return st::INVALID_PARAMETER;
}
}  // namespace

std::shared_ptr<File> wfp_open(const std::u16string& device) {
    for (u8 i = 0; i < std::size(kWfpDevices); ++i) {
        if (upcase(device) != upcase(kWfpDevices[i])) continue;
        auto f = make_fd_file(-1, false, Device::Wfp);
        f->part = i;
        return f;
    }
    return nullptr;
}

NTSTATUS wfp_ioctl(const File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    if (f.part == kEngine) {
        const NTSTATUS s = engine_request(code, in, in_len, out, out_len, info);
        if (!nt_success(s)) logf("[wfp] request 0x%x (%u bytes in, %u out) refused: 0x%x", code, in_len, out_len, s);
        return s;
    }
    if (f.part == kAle && ((code == kAleOption && in_len >= 4) || (code == kAlePort && in_len >= 2))) {
        std::lock_guard lock(g_mutex);
        no_effect(code, code == kAleOption ? "an option of the connection layers" : "a port number for the connection layers");
        return st::SUCCESS;
    }
    logf("[wfp] request 0x%x to %s not supported", code, narrow(kWfpDevices[f.part]).c_str());
    return st::INVALID_PARAMETER;
}

}  // namespace pn
