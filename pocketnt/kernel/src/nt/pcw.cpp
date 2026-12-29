// \Device\PcwDrv: how programs that show performance counters reach the providers of the newer kind.
// Programs may register counter sets and query them. "Processor Information" is the kernel's own and has
// real values; queries for other sets find no instances, as on a machine without the hardware or driver
// that a counter set is about.
#include "pcw.hpp"

#include <atomic>
#include <mutex>
#include <vector>

#include "../boot.hpp"
#include "../hostinfo.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "afd.hpp"

namespace pn {

namespace {

struct Item {
    u32 id;
    std::u16string set, instance;  // the instance may have wildcards
    u64 user, mask;                // mask: the counters wanted
};
struct Query {
    std::mutex mu;
    std::vector<Item> items;
};

// The counters of one instance of "Processor Information", by number.
struct Processor {
    std::u16string name;
    u64 v[64] = {};
};

// Counters of 8 bytes; the rest have 4. (Their types are in the registry, under Perflib\_V2Providers.)
constexpr u64 kLarge = 1ull << 0 | 1ull << 1 | 1ull << 2 | 1ull << 4 | 1ull << 5 | 7ull << 8 | 7ull << 12 | 1ull << 15 |
                       1ull << 21 | 1ull << 22 | 1ull << 23 | 1ull << 24 | 1ull << 26 | 1ull << 28 | 1ull << 32 | 1ull << 33;

// Performance is work done against that at the nominal speed, so it has to be summed up over time. What the sums are divided by has 4 bytes
// only: in units of 100 ns it began again every 7 minutes, and a value measured meanwhile was lost. In milliseconds that takes 49 days.
constexpr u64 kMs = 10000;
struct Sum {
    u64 at = 0, busy = 0;
    u64 performance = 0, utility = 0, frequency = 0;  // percent, or MHz, times 100 ns
};

std::vector<Processor> processors() {
    static std::mutex mu;
    static std::vector<Sum> sums;
    std::lock_guard lk(mu);
    auto cpus = cpu_times();
    sums.resize(cpus.size());
    u64 now = interrupt_time_100ns();
    std::vector<Processor> out;
    Processor total;
    for (size_t i = 0; i < cpus.size(); ++i) {
        const CpuTimes& t = cpus[i];
        Sum& s = sums[i];
        u64 busy = t.user + t.kernel;
        u64 percent = t.max_mhz ? (t.mhz ? std::min<u64>(1000, t.mhz * 100ull / t.max_mhz) : 0) : 100;
        s.performance += (now - s.at) * percent;
        s.frequency += (now - s.at) * t.mhz;
        if (busy > s.busy) s.utility += (busy - s.busy) * percent;
        s.at = now;
        s.busy = std::max(s.busy, busy);
        Processor p;
        p.name = u"0,";
        for (char c : std::to_string(i)) p.name += static_cast<char16_t>(c);
        p.v[0] = p.v[8] = p.v[9] = t.idle;
        p.v[1] = t.user;
        p.v[2] = t.kernel;
        p.v[15] = t.idle;
        p.v[17] = t.mhz;
        p.v[18] = percent;
        p.v[22] = now;
        p.v[25] = p.v[27] = p.v[29] = p.v[34] = now / kMs;
        p.v[24] = s.performance / kMs;
        p.v[26] = s.utility / kMs;
        p.v[33] = s.frequency / kMs;
        p.v[28] = busy ? static_cast<u64>(static_cast<double>(p.v[26]) * static_cast<double>(t.kernel) / static_cast<double>(busy)) : 0;
        p.v[30] = 100;
        for (int k = 0; k < 64; ++k) total.v[k] += p.v[k];
        out.push_back(std::move(p));
    }
    for (u64& v : total.v) v /= std::max<size_t>(1, cpus.size());
    total.name = u"0,_Total";
    out.push_back(total);
    total.name = u"_Total";
    out.push_back(std::move(total));
    return out;
}

bool same(std::u16string_view a, std::u16string_view b) {
    auto up = [](char16_t c) { return c >= u'a' && c <= u'z' ? static_cast<char16_t>(c - 32) : c; };
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (up(a[i]) != up(b[i])) return false;
    return true;
}

bool matches(std::u16string_view name, std::u16string_view mask) {
    if (mask.empty()) return name.empty();
    if (mask[0] == u'*') return matches(name, mask.substr(1)) || (!name.empty() && matches(name.substr(1), mask));
    if (name.empty()) return false;
    return (mask[0] == u'?' || same(mask.substr(0, 1), name.substr(0, 1))) && matches(name.substr(1), mask.substr(1));
}

// The answer to a query: {size, offset of the first block}, then a block for every item
// {size, offset of its first instance, number of instances, status, the counters that are there:64, user data:64},
// the instances {size, id, offset of the counters, their number, name}
// and the counters {size, number:16, bytes:16, value}, in the order of their numbers. Offsets are from the start of what has them.
std::string collect(Query& q) {
    std::string out;
    auto put = [&](size_t at, u32 v) { std::memcpy(out.data() + at, &v, 4); };
    auto align = [&] { out.resize((out.size() + 7) & ~size_t{7}); };
    out.resize(8);
    std::lock_guard lk(q.mu);
    for (const Item& item : q.items) {
        size_t block = out.size();
        out.resize(block + 0x20);
        u32 count = 0;
        if (same(item.set, u"Processor Information")) {
            u32 id = 0;
            for (const Processor& p : processors()) {
                ++id;
                if (!matches(p.name, item.instance.empty() ? u"*" : std::u16string_view(item.instance))) continue;
                size_t at = out.size();
                out.resize(at + 0x10);
                out.append(reinterpret_cast<const char*>(p.name.c_str()), (p.name.size() + 1) * 2);
                align();
                // The group's number in the upper half. Task Manager finds the sum of all by its number, not by its name.
                put(at + 4, p.name == u"_Total" ? 0xFFFFFFFF : p.name == u"0,_Total" ? 0xFFFF : id - 1);
                put(at + 8, static_cast<u32>(out.size() - at));
                u32 counters = 0;
                for (u32 k = 0; k <= 34; ++k) {
                    if (!(item.mask >> k & 1)) continue;
                    u16 bytes = kLarge >> k & 1 ? 8 : 4;
                    size_t c = out.size();
                    out.resize(c + 0x10);
                    put(c, 0x10);
                    put(c + 4, static_cast<u32>(bytes) << 16 | k);
                    std::memcpy(out.data() + c + 8, &p.v[k], bytes);
                    ++counters;
                }
                put(at + 0xC, counters);
                put(at, static_cast<u32>(out.size() - at));
                ++count;
            }
        }
        put(block, static_cast<u32>(out.size() - block));
        put(block + 4, 0x20);
        put(block + 8, count);
        const u64 there = item.mask & ((1ull << 35) - 1);
        std::memcpy(out.data() + block + 0x10, &there, 8);
        std::memcpy(out.data() + block + 0x18, &item.user, 8);
    }
    put(0, static_cast<u32>(out.size()));
    put(4, 8);
    return out;
}

std::shared_ptr<Query> query_of(NTSTATUS& s, u64 handle) {
    auto f = ref_as<File>(handle, ObjType::File, s);
    return f && f->dev == Device::Pcw ? std::static_pointer_cast<Query>(f->state) : nullptr;
}

}  // namespace

NTSTATUS pcw_ioctl(Call& c, const std::shared_ptr<File>& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len) {
    PN_TRACE("    counter driver request %x", code);
    u64 info = 0;
    switch (code) {
        case 0x224003:    // create a query
        case 0x224023:    // register a counter set
        case 0x224033: {  // create a notifier
            if (out_len < 8) return st::BUFFER_TOO_SMALL;
            auto object = make_fd_file(-1, false, Device::Pcw);
            attach_endpoint(*object, -1);
            if (code == 0x224003) object->state = std::make_shared<Query>();
            put_word(out, handles().insert(object, 0x1F0003));
            info = 8;
            break;
        }
        case 0x224007: {  // add an item to a query: its number
            static std::atomic<u32> next{1};
            if (in_len < 0x38) return st::INVALID_PARAMETER;
            if (out_len < 4) return st::BUFFER_TOO_SMALL;
            NTSTATUS rs = st::SUCCESS;
            auto q = query_of(rs, *gp<u64>(in + 0x10));
            if (!q) return rs ? rs : st::INVALID_PARAMETER;
            auto text = [&](u32 bytes, u32 at) {
                u64 p = *gp<u64>(in + at);
                return p ? std::u16string(gp<char16_t>(p), *gp<u16>(in + bytes) / 2) : std::u16string();
            };
            Item item{next++, text(2, 0x18), text(4, 0x20), *gp<u64>(in + 0x28), *gp<u64>(in + 0x30)};
            PN_TRACE("    counters %llx of '%s' '%s'", (unsigned long long)item.mask, narrow(item.set).c_str(), narrow(item.instance).c_str());
            *gp<u32>(out) = item.id;
            std::lock_guard lk(q->mu);
            q->items.push_back(std::move(item));
            info = 4;
            break;
        }
        case 0x22400F: {  // what the reader wants to find an item's data by {item, -, query:64, user data:64}
            if (in_len < 0x18) return st::INVALID_PARAMETER;
            NTSTATUS rs = st::SUCCESS;
            auto q = query_of(rs, *gp<u64>(in + 8));
            if (!q) return rs ? rs : st::INVALID_PARAMETER;
            std::lock_guard lk(q->mu);
            for (Item& item : q->items)
                if (item.id == *gp<u32>(in)) item.user = *gp<u64>(in + 0x10);
            break;
        }
        case 0x224013: {  // collect data
            NTSTATUS rs = st::SUCCESS;
            auto q = in_len >= 8 ? query_of(rs, *gp<u64>(in)) : nullptr;
            if (!q && f->state) q = std::static_pointer_cast<Query>(f->state);
            if (!q) return rs ? rs : st::INVALID_PARAMETER;
            std::string data = collect(*q);
            bool fits = data.size() <= out_len;
            if (fits) std::memcpy(gp<void>(out), data.data(), data.size());
            rs = fits ? st::SUCCESS : st::BUFFER_OVERFLOW;  // the caller comes back with this much room
            complete_io(c, c.arg(1), c.arg(4), rs, data.size());
            return rs;
        }
        case 0x224027:  // the next notification
            return submit_io(c, f, 0, [](NTSTATUS& rs, u64&, NTSTATUS end) { return end && (rs = end, true); });
        case 0x22403F:  // is anyone listening
            return st::NOT_FOUND;
        default: break;  // instances: none
    }
    complete_io(c, c.arg(1), c.arg(4), st::SUCCESS, info);
    return st::SUCCESS;
}

}  // namespace pn
