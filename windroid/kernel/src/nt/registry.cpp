// Registry system calls over the tree in registry.cpp.
#include <unistd.h>

#include <cstring>

#include "../fs.hpp"
#include "../file.hpp"
#include "../log.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "../timezone.hpp"
#include "../vm.hpp"
#include "accounts.hpp"
#include "colors.hpp"
#include "keywatch.hpp"
#include "security.hpp"
#include "sound.hpp"
#include "token.hpp"

namespace pn {

namespace {

constexpr u32 OBJ_OPENLINK = 0x100;

using reg::TRANSACTION_NOT_ACTIVE;
constexpr char kTransaction[] = "Transaction";

// Of the registry alone (NtCreateRegistryTransaction) or the transaction manager's; only the registry takes part in those.
struct Transaction : Object {
    Transaction() : Object(ObjType::Other) { kind = kTransaction; }
    RegTransaction changes;
};

std::shared_ptr<Transaction> transaction_of(u64 h, NTSTATUS& s) {
    auto o = ref_as<Object>(h, ObjType::Other, s);
    if (o && o->kind == kTransaction) return std::static_pointer_cast<Transaction>(o);
    if (o) s = st::OBJECT_TYPE_MISMATCH;
    return nullptr;
}

struct Key : Object {
    explicit Key(std::shared_ptr<RegNode> n) : Object(ObjType::Key), node(std::move(n)) {}
    ~Key() { delete watch; }
    void handle_opened(u32) override { ++open; }
    void handle_closed() override {
        if (KeyWatch* w = --open ? nullptr : watch.load()) key_handles_closed(*w);
    }
    std::shared_ptr<RegNode> node;
    u32 tags = 0;  // KEY_WOW64_... it was opened with: kernelbase leaves them here for what is opened from this key
    // The transaction it was opened in. It does not keep that: when the last handle to it is closed, it is rolled back.
    bool transacted = false;
    std::weak_ptr<Transaction> transaction;
    std::atomic<u32> open{0};  // handles to it
    std::atomic<KeyWatch*> watch{nullptr};  // from the first NtNotifyChangeKey on
};

// Makes a change, in the key's transaction if it has one. It is asked here and not when the key is opened whether that is
// allowed: so it does not matter how the program has come by the handle.
template <typename F>
NTSTATUS change(Key& k, const char* what, F f) {
    {
        RegistryLock lk;
        if (NTSTATUS s = may_change_key(reg_path(*k.node), what); !nt_success(s)) return s;
    }
    if (!k.transacted) return f();
    auto t = k.transaction.lock();
    if (!t) return TRANSACTION_NOT_ACTIVE;
    RegTransaction::Scope in(t->changes);
    return t->changes.over() ? TRANSACTION_NOT_ACTIVE : f();
}

std::shared_ptr<Key> key_of(u64 h, NTSTATUS& s) {
    auto k = ref_as<Key>(h, ObjType::Key, s);
    if (k && k->node->deleted) {
        s = reg::KEY_DELETED;
        return nullptr;
    }
    return k;
}

u64 open_handle(std::shared_ptr<RegNode> n, u32 access, u32 attributes, const std::shared_ptr<Transaction>& t = nullptr) {
    auto k = std::make_shared<Key>(n);
    k->name = reg_path(*n);
    k->transacted = t != nullptr;
    k->transaction = t;
    return handles().insert(k, access, attributes);
}

}  // namespace

std::u16string key_path(Object* o) { return reg_path(*static_cast<Key*>(o)->node); }

std::string key_security(Object* o) {
    RegistryLock lk;
    return reg_security(*static_cast<Key*>(o)->node);
}
NTSTATUS set_key_security(Object* o, const std::string& descriptor) {
    auto& k = *static_cast<Key*>(o);
    return change(k, "change the rights of", [&] { return reg_set_security(*k.node, descriptor); });
}

std::shared_ptr<Object> open_key_path(const std::u16string& path) {
    RegistryLock lk;
    std::shared_ptr<RegNode> n;
    if (!nt_success(reg_open(path, false, n)) || !n) return nullptr;
    auto k = std::make_shared<Key>(n);
    k->name = path;
    return k;
}

NTSTATUS open_key_handle(const std::u16string& path, u32 access, u64& handle) {
    RegistryLock lk;
    std::shared_ptr<RegNode> n;
    const NTSTATUS s = reg_open(path, false, n);
    if (nt_success(s)) handle = open_handle(n, access, 0);
    return s;
}

namespace {

u64 security_of(u64 oa) { return oa ? gp<ObjectAttributes>(oa)->SecurityDescriptor : 0; }
u32 attributes_of(u64 oa) { return oa ? gp<ObjectAttributes>(oa)->Attributes : 0; }

// Writes a host-built record to a caller buffer the way the key and value queries do:
// too small for the fixed part is an error, too small for the rest is a partial copy.
NTSTATUS copy_out(const std::vector<u8>& blob, u32 fixed, u64 buf, u32 len, u64 result_len) {
    if (result_len) *gp<u32>(result_len) = static_cast<u32>(blob.size());
    if (len < fixed) return st::BUFFER_TOO_SMALL;
    if (!AddressSpace::get().writable(buf, std::min<u64>(len, blob.size()))) return st::ACCESS_VIOLATION;
    std::memcpy(gp<void>(buf), blob.data(), std::min<size_t>(len, blob.size()));
    return len < blob.size() ? st::BUFFER_OVERFLOW : st::SUCCESS;
}

struct Builder {
    std::vector<u8> b;
    explicit Builder(size_t fixed) : b(fixed, 0) {}
    template <typename T>
    void at(size_t off, T v) {
        std::memcpy(&b[off], &v, sizeof(T));
    }
    size_t append(const void* p, size_t n) {
        size_t off = b.size();
        b.insert(b.end(), static_cast<const u8*>(p), static_cast<const u8*>(p) + n);
        return off;
    }
    size_t append(const std::u16string& s) { return append(s.data(), s.size() * 2); }
    void align(size_t a) {
        while (b.size() % a) b.push_back(0);
    }
};

struct Stats {
    u32 subkeys = 0, max_name = 0, max_class = 0, values = 0, max_value_name = 0, max_value_data = 0;
};

Stats stats_of(RegNode& n) {
    reg_load(n);
    Stats s;
    for (auto& k : n.kids) {
        ++s.subkeys;
        s.max_name = std::max<u32>(s.max_name, static_cast<u32>(k->name.size() * 2));
        s.max_class = std::max<u32>(s.max_class, static_cast<u32>(k->cls.size() * 2));
    }
    for (auto& v : n.values) {
        ++s.values;
        s.max_value_name = std::max<u32>(s.max_value_name, static_cast<u32>(v.name.size() * 2));
        s.max_value_data = std::max<u32>(s.max_value_data, static_cast<u32>(v.data.size()));
    }
    return s;
}

// KEY_*_INFORMATION for a key, as the query classes number them.
NTSTATUS key_info(RegNode& n, u32 cls, std::vector<u8>& out, u32& fixed) {
    switch (cls) {
        case 0: {  // KeyBasicInformation {LastWriteTime, TitleIndex, NameLength, Name[]}
            Builder b(0x10);
            b.at<u64>(0, n.last_write);
            b.at<u32>(0xC, static_cast<u32>(n.name.size() * 2));
            b.append(n.name);
            out = std::move(b.b);
            fixed = 0x10;
            return st::SUCCESS;
        }
        case 1: {  // KeyNodeInformation {LastWriteTime, TitleIndex, ClassOffset, ClassLength, NameLength, Name[]}
            Builder b(0x18);
            b.at<u64>(0, n.last_write);
            b.at<u32>(0x14, static_cast<u32>(n.name.size() * 2));
            b.append(n.name);
            if (!n.cls.empty()) {
                b.at<u32>(0xC, static_cast<u32>(b.append(n.cls)));
                b.at<u32>(0x10, static_cast<u32>(n.cls.size() * 2));
            } else {
                b.at<u32>(0xC, 0xFFFFFFFF);
            }
            out = std::move(b.b);
            fixed = 0x18;
            return st::SUCCESS;
        }
        case 2: {  // KeyFullInformation
            Stats s = stats_of(n);
            Builder b(0x2C);
            b.at<u64>(0, n.last_write);
            b.at<u32>(0xC, n.cls.empty() ? 0xFFFFFFFF : 0x2C);
            b.at<u32>(0x10, static_cast<u32>(n.cls.size() * 2));
            b.at<u32>(0x14, s.subkeys);
            b.at<u32>(0x18, s.max_name);
            b.at<u32>(0x1C, s.max_class);
            b.at<u32>(0x20, s.values);
            b.at<u32>(0x24, s.max_value_name);
            b.at<u32>(0x28, s.max_value_data);
            b.append(n.cls);
            out = std::move(b.b);
            fixed = 0x2C;
            return st::SUCCESS;
        }
        case 3: {  // KeyNameInformation {NameLength, Name[]}: the full path
            std::u16string p = reg_path(n);
            Builder b(4);
            b.at<u32>(0, static_cast<u32>(p.size() * 2));
            b.append(p);
            out = std::move(b.b);
            fixed = 4;
            return st::SUCCESS;
        }
        case 4: {  // KeyCachedInformation
            Stats s = stats_of(n);
            Builder b(0x28);
            b.at<u64>(0, n.last_write);
            b.at<u32>(0xC, s.subkeys);
            b.at<u32>(0x10, s.max_name);
            b.at<u32>(0x14, s.values);
            b.at<u32>(0x18, s.max_value_name);
            b.at<u32>(0x1C, s.max_value_data);
            b.at<u32>(0x20, static_cast<u32>(n.name.size() * 2));
            out = std::move(b.b);
            fixed = 0x28;
            return st::SUCCESS;
        }
        case 5:    // KeyFlagsInformation {Wow64Flags, KeyFlags, ControlFlags}
            out.assign(12, 0);
            fixed = 12;
            return st::SUCCESS;
        case 6:    // KeyVirtualizationInformation
        case 7:    // KeyHandleTagsInformation
        case 8:    // KeyTrustInformation
        case 9:    // KeyLayerInformation
            out.assign(4, 0);
            fixed = 4;
            return st::SUCCESS;
        default:
            PN_REFUSED("[registry] key information class %u not supported", cls);
            return st::INVALID_INFO_CLASS;
    }
}

// KEY_VALUE_*_INFORMATION.
NTSTATUS value_info(const RegValue& v, u32 cls, std::vector<u8>& out, u32& fixed) {
    u32 nlen = static_cast<u32>(v.name.size() * 2);
    u32 dlen = static_cast<u32>(v.data.size());
    switch (cls) {
        case 0: {  // KeyValueBasicInformation {TitleIndex, Type, NameLength, Name[]}
            Builder b(0xC);
            b.at<u32>(4, v.type);
            b.at<u32>(8, nlen);
            b.append(v.name);
            out = std::move(b.b);
            fixed = 0xC;
            return st::SUCCESS;
        }
        case 1:    // KeyValueFullInformation {TitleIndex, Type, DataOffset, DataLength, NameLength, Name[]}
        case 3: {  // KeyValueFullInformationAlign64
            Builder b(0x14);
            b.at<u32>(4, v.type);
            b.at<u32>(0xC, dlen);
            b.at<u32>(0x10, nlen);
            b.append(v.name);
            b.align(cls == 3 ? 8 : 4);
            b.at<u32>(8, static_cast<u32>(b.b.size()));
            b.append(v.data.data(), dlen);
            out = std::move(b.b);
            fixed = 0x14;
            return st::SUCCESS;
        }
        case 2: {  // KeyValuePartialInformation {TitleIndex, Type, DataLength, Data[]}
            Builder b(0xC);
            b.at<u32>(4, v.type);
            b.at<u32>(8, dlen);
            b.append(v.data.data(), dlen);
            out = std::move(b.b);
            fixed = 0xC;
            return st::SUCCESS;
        }
        case 4: {  // KeyValuePartialInformationAlign64 {Type, DataLength, Data[]}
            Builder b(8);
            b.at<u32>(0, v.type);
            b.at<u32>(4, dlen);
            b.append(v.data.data(), dlen);
            out = std::move(b.b);
            fixed = 8;
            return st::SUCCESS;
        }
        default:
            PN_REFUSED("[registry] value information class %u not supported", cls);
            return st::INVALID_INFO_CLASS;
    }
}

NTSTATUS open_key(u64 handle_out, u32 access, u64 oa, u32 options, const std::shared_ptr<Transaction>& t = nullptr) {
    std::u16string path;
    NTSTATUS s = object_path(oa, path);
    if (!nt_success(s)) return s;
    bool open_link = (attributes_of(oa) & OBJ_OPENLINK) || (options & reg::OPTION_OPEN_LINK);
    std::shared_ptr<RegNode> n;
    s = reg_open(path, open_link, n);
    PN_TRACE("    key %s -> %08x", narrow(path).c_str(), s);
    if (!nt_success(s)) return s;
    *gp<u64>(handle_out) = open_handle(n, access, attributes_of(oa), t);
    return st::SUCCESS;
}

// The one that a service is given, still active. Null: what to return is in s.
std::shared_ptr<Transaction> active(u64 h, NTSTATUS& s) {
    auto t = transaction_of(h, s);
    if (!t || !t->changes.over()) return t;
    s = TRANSACTION_NOT_ACTIVE;
    return nullptr;
}

NTSTATUS open_transacted(u64 handle_out, u32 access, u64 oa, u32 options, u64 transaction) {
    NTSTATUS s;
    auto t = active(transaction, s);
    return t ? open_key(handle_out, access, oa, options, t) : s;
}

}  // namespace

NTSYS(NtOpenKey) { return open_key(c.arg(0), c.arg32(1), c.arg(2), 0); }
NTSYS(NtOpenKeyEx) { return open_key(c.arg(0), c.arg32(1), c.arg(2), c.arg32(3)); }
NTSYS(NtOpenKeyTransacted) { return open_transacted(c.arg(0), c.arg32(1), c.arg(2), 0, c.arg(3)); }
NTSYS(NtOpenKeyTransactedEx) { return open_transacted(c.arg(0), c.arg32(1), c.arg(2), c.arg32(3), c.arg(4)); }

// What NtCreateKey does, and NtCreateKeyTransacted, which has the transaction in front of the last argument.
static NTSTATUS create_key(Call& c, u64 disposition, const std::shared_ptr<Transaction>& t) {
    // (KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class, CreateOptions, ...)
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt_success(s)) return s;
    std::u16string cls = c.arg(4) ? read_ustr(c.arg(4)) : std::u16string();
    u32 options = c.arg32(5);
    if (attributes_of(c.arg(2)) & OBJ_OPENLINK) options |= reg::OPTION_OPEN_LINK;
    std::shared_ptr<RegNode> n;
    bool created = false;
    auto security = [&](const RegNode& parent, const std::u16string& name, std::string& descriptor) {
        if (NTSTATUS no = may_change_key(reg_path(parent) + u'\\' + name, "make"); !nt_success(no)) return no;
        auto own = new_key_security(security_of(c.arg(2)), reg_security(parent));
        if (!own) return st::INVALID_OWNER;
        descriptor = std::move(*own);
        return st::SUCCESS;
    };
    {
        std::unique_ptr<RegTransaction::Scope> in;
        if (t) in = std::make_unique<RegTransaction::Scope>(t->changes);
        s = reg_create(path, options, cls, n, created, security);
    }
    PN_TRACE("    key %s -> %08x%s", narrow(path).c_str(), s, created ? " (created)" : "");
    if (!nt_success(s)) return s;
    *gp<u64>(c.arg(0)) = open_handle(n, c.arg32(1), attributes_of(c.arg(2)), t);
    if (disposition) *gp<u32>(disposition) = created ? 1 : 2;  // REG_CREATED_NEW_KEY / REG_OPENED_EXISTING_KEY
    return st::SUCCESS;
}
NTSYS(NtCreateKey) { return create_key(c, c.arg(6), nullptr); }
NTSYS(NtCreateKeyTransacted) {
    NTSTATUS s;
    auto t = active(c.arg(6), s);
    return t ? create_key(c, c.arg(7), t) : s;
}

// ---- transactions -------------------------------------------------------------------------

static NTSTATUS create_transaction(Call& c) {
    *gp<u64>(c.arg(0)) = handles().insert(std::make_shared<Transaction>(), c.arg32(1));
    return st::SUCCESS;
}
static NTSTATUS end_transaction(u64 handle, bool commit) {
    NTSTATUS s;
    auto t = transaction_of(handle, s);
    if (!t) return s;
    return commit ? t->changes.commit() : t->changes.rollback();
}
NTSYS(NtCreateTransaction) { return create_transaction(c); }
NTSYS(NtCommitTransaction) { return end_transaction(c.arg(0), true); }
NTSYS(NtRollbackTransaction) { return end_transaction(c.arg(0), false); }
NTSYS(NtCreateRegistryTransaction) { return create_transaction(c); }
// (handle, flags): there are none yet
NTSYS(NtCommitRegistryTransaction) { return c.arg32(1) ? st::INVALID_PARAMETER : end_transaction(c.arg(0), true); }
NTSYS(NtRollbackRegistryTransaction) { return c.arg32(1) ? st::INVALID_PARAMETER : end_transaction(c.arg(0), false); }

NTSYS(NtQueryKey) {
    // (KeyHandle, KeyInformationClass, KeyInformation, Length, ResultLength)
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    RegistryLock lk;
    std::vector<u8> blob;
    u32 fixed;
    s = key_info(*k->node, c.arg32(1), blob, fixed);
    if (!nt_success(s)) return s;
    if (c.arg32(1) == 7) std::memcpy(blob.data(), &k->tags, 4);
    return copy_out(blob, fixed, c.arg(2), c.arg32(3), c.arg(4));
}

NTSYS(NtEnumerateKey) {
    // (KeyHandle, Index, KeyInformationClass, KeyInformation, Length, ResultLength)
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    RegistryLock lk;
    reg_load(*k->node);
    u32 index = c.arg32(1);
    if (index >= k->node->kids.size()) return st::NO_MORE_ENTRIES;
    RegNode& kid = *k->node->kids[index];
    reg_load(kid);
    std::vector<u8> blob;
    u32 fixed;
    s = key_info(kid, c.arg32(2), blob, fixed);
    if (!nt_success(s)) return s;
    return copy_out(blob, fixed, c.arg(3), c.arg32(4), c.arg(5));
}

// lsass.exe makes its databases only while Windows Setup runs, and to everybody else setup is over
// (registry_init). So on a new root it is told otherwise, once.
static bool setup_for_lsass(const std::u16string& value) {
    return making_accounts() && upcase(value) == u"SYSTEMSETUPINPROGRESS";
}

NTSYS(NtQueryValueKey) {
    // (KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength)
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    std::u16string name = read_ustr(c.arg(1));
    RegistryLock lk;
    const RegValue* v = reg_value(*k->node, name);
    PN_TRACE("    value %s\\%s%s", narrow(k->name).c_str(), narrow(name).c_str(), v ? "" : " (none)");
    if (!v) return st::OBJECT_NAME_NOT_FOUND;
    std::vector<u8> blob;
    u32 fixed;
    RegValue setup;
    if (setup_for_lsass(name)) {
        setup = *v;
        if (setup.data.size() == 4) setup.data[0] = 1;
        v = &setup;
    }
    s = value_info(*v, c.arg32(2), blob, fixed);
    if (!nt_success(s)) return s;
    return copy_out(blob, fixed, c.arg(3), c.arg32(4), c.arg(5));
}

NTSYS(NtEnumerateValueKey) {
    // (KeyHandle, Index, KeyValueInformationClass, KeyValueInformation, Length, ResultLength)
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    RegistryLock lk;
    reg_load(*k->node);
    u32 index = c.arg32(1);
    if (index >= k->node->values.size()) return st::NO_MORE_ENTRIES;
    std::vector<u8> blob;
    u32 fixed;
    s = value_info(k->node->values[index], c.arg32(2), blob, fixed);
    if (!nt_success(s)) return s;
    return copy_out(blob, fixed, c.arg(3), c.arg32(4), c.arg(5));
}

NTSYS(NtQueryMultipleValueKey) {
    // (KeyHandle, ValueEntries, EntryCount, ValueBuffer, BufferLength (in/out), RequiredBufferLength)
    // KEY_VALUE_ENTRY {PUNICODE_STRING ValueName, ULONG DataLength, ULONG DataOffset, ULONG Type}
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    RegistryLock lk;
    u64 entries = c.arg(1);
    u32 count = c.arg32(2);
    u32 cap = *gp<u32>(c.arg(4));
    u32 used = 0;
    bool fits = true;
    for (u32 i = 0; i < count; ++i) {
        u64 e = entries + 0x18ull * i;
        const RegValue* v = reg_value(*k->node, read_ustr(*gp<u64>(e)));
        if (!v) return st::OBJECT_NAME_NOT_FOUND;
        used = (used + 7) & ~7u;
        u32 n = static_cast<u32>(v->data.size());
        *gp<u32>(e + 8) = n;
        *gp<u32>(e + 12) = used;
        *gp<u32>(e + 16) = v->type;
        if (used + n <= cap) std::memcpy(gp<void>(c.arg(3) + used), v->data.data(), n);
        else fits = false;
        used += n;
    }
    *gp<u32>(c.arg(4)) = std::min(used, cap);
    if (c.arg(5)) *gp<u32>(c.arg(5)) = used;
    return fits ? st::SUCCESS : st::BUFFER_OVERFLOW;
}

NTSYS(NtSetValueKey) {
    // (KeyHandle, ValueName, TitleIndex, Type, Data, DataSize)
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    u32 size = c.arg32(5);
    if (size && !AddressSpace::get().readable(c.arg(4), size)) return st::ACCESS_VIOLATION;
    const std::u16string name = read_ustr(c.arg(1));
    s = change(*k, "set values in", [&] { return reg_set_value(*k->node, name, c.arg32(3), gp<u8>(c.arg(4)), size); });
    if (nt_success(s)) value_was_set(*k->node, name, c.arg32(3), gp<u8>(c.arg(4)), size);
    if (nt_success(s) && is_timezone_switch(name)) timezone_switched();
    if (nt_success(s)) color_was_set(*k->node, name);
    return s;
}

NTSYS(NtDeleteValueKey) {
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    return change(*k, "delete values in", [&] { return reg_delete_value(*k->node, read_ustr(c.arg(1))); });
}

NTSYS(NtDeleteKey) {
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    return change(*k, "delete", [&] { return reg_delete(*k->node); });
}

NTSYS(NtRenameKey) {
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    return change(*k, "rename", [&] {
        const std::u16string name = read_ustr(c.arg(1)), path = reg_path(*k->node);
        if (NTSTATUS no = may_change_key(path, "rename", true); !nt_success(no)) return no;
        if (NTSTATUS no = may_change_key(path.substr(0, path.rfind(u'\\') + 1) + name, "rename one to", true); !nt_success(no)) return no;
        return reg_rename(*k->node, name);
    });
}

NTSYS(NtFlushKey) {
    NTSTATUS s;
    if (!key_of(c.arg(0), s)) return s;
    return registry_flush() ? st::SUCCESS : st::IO_DEVICE_ERROR;
}
NTSYS(NtCompactKeys) { return st::SUCCESS; }
NTSYS(NtSetInformationKey) {
    // (KeyHandle, KeySetInformationClass, KeySetInformation, Length)
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    if (c.arg32(1) != 5) return refuse_class("NtSetInformationKey", c.arg32(1), c.arg32(3));
    if (c.arg32(3) != 4) return st::INFO_LENGTH_MISMATCH;  // KeySetHandleTagsInformation
    k->tags = *gp<u32>(c.arg(2));
    return st::SUCCESS;
}

NTSYS(NtQueryOpenSubKeys) {
    if (c.arg(1)) *gp<u32>(c.arg(1)) = 0;
    return st::SUCCESS;
}

// The arguments from the event on are at `first`. other: the attributes of another key that is watched, too, or 0.
// (Windows wants that in another hive than the first.)
static NTSTATUS notify_change(Call& c, u64 other, int first) {
    NTSTATUS s = check_key_request(c, first);
    if (!nt_success(s)) return s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    std::u16string path;
    if (other && !nt_success(s = object_path(other, path))) return s;
    auto request = new_key_request(c, first, s);
    if (!request) return s;
    const u32 filter = c.arg32(first + 4);
    const bool tree = c.flag(first + 5);
    std::unique_ptr<KeyWatch> second;
    {
        RegistryLock lk;
        if (k->node->deleted) return reg::KEY_DELETED;
        std::shared_ptr<RegNode> n;
        if (other && !nt_success(s = reg_open(path, false, n))) return s;
        if (n) second = std::make_unique<KeyWatch>(n, filter, tree, true);
        if (!k->watch) k->watch = new KeyWatch(k->node, filter, tree);
    }
    PN_TRACE("    waits for %x of %s%s", filter, narrow(k->name).c_str(), tree ? " and below" : "");
    return watch_keys(c, request, *k->watch, std::move(second));
}
NTSYS(NtNotifyChangeKey) { return notify_change(c, 0, 1); }
// (key, how many others, their attributes, event ...)
NTSYS(NtNotifyChangeMultipleKeys) {
    if (c.arg32(1) > 1) return st::INVALID_PARAMETER;
    return notify_change(c, c.arg32(1) ? c.arg(2) : 0, 3);
}

// ---- hives --------------------------------------------------------------------------------

static NTSTATUS load_key(u64 key, u64 file, u32 flags, std::shared_ptr<RegNode>& n) {
    std::u16string path, from;
    if (NTSTATUS s = object_path(key, path); !nt_success(s)) return s;
    if (NTSTATUS s = object_path(file, from); !nt_success(s)) return s;
    if (NTSTATUS s = may_place_hive(path, "load a hive at"); !nt_success(s)) return s;
    // Every program may load one in \REGISTRY\A, with its own rights to the file. All else takes a privilege.
    if (ResolvedPath rp; upcase(path.substr(0, 12)) == u"\\REGISTRY\\A\\" && nt_success(resolve_nt_path(from, rp)) && !rp.host.empty()) {
        u32 access = flags & 0x2000 /*REG_OPEN_READ_ONLY*/ ? 0x1 : 0x3;
        if (NTSTATUS s = rp.exists ? may_open_file(rp.host, false, access) : may_make_file(rp.host, false); !nt_success(s)) return s;
    }
    NTSTATUS s = reg_load_hive(path, from, flags & 0x10 /*REG_APP_HIVE*/, n);
    PN_INFO("[registry] load %s at %s, flags %x: %x", narrow(from).c_str(), narrow(path).c_str(), flags, s);
    return s;
}

static NTSTATUS unload_key(u64 key) {
    std::u16string path;
    if (NTSTATUS s = object_path(key, path); !nt_success(s)) return s;
    if (NTSTATUS s = may_place_hive(path, "unload the hive at"); !nt_success(s)) return s;
    NTSTATUS s = reg_unload_hive(path);
    PN_INFO("[registry] unload %s: %x", narrow(path).c_str(), s);
    return s;
}

// NtSaveKeyEx(KeyHandle, FileHandle, Format): the key as a hive, always in the newest format (1.5)
static NTSTATUS save_key(Call& c) {
    NTSTATUS s;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    auto f = ref_as<File>(c.arg(1), ObjType::File, s);
    if (!f) return s;
    if (f->fd < 0) return st::INVALID_HANDLE;
    const std::vector<u8> hive = reg_save_hive(*k->node);
    if (pwrite(f->fd, hive.data(), hive.size(), 0) != static_cast<ssize_t>(hive.size()))
        return errno == EBADF ? st::ACCESS_DENIED : 0xC000007F;  // only to be read, or DISK_FULL
    ftruncate(f->fd, static_cast<off_t>(hive.size()));
    PN_TRACE("    saved %s, %zu bytes", narrow(reg_path(*k->node)).c_str(), hive.size());
    return st::SUCCESS;
}
NTSYS(NtSaveKeyEx) { return save_key(c); }
NTSYS(NtSaveKey) { return save_key(c); }

// NtLoadKey(TargetKey, SourceFile), both as OBJECT_ATTRIBUTES; NtLoadKey2(..., Flags)
NTSYS(NtLoadKey) {
    std::shared_ptr<RegNode> n;
    return load_key(c.arg(0), c.arg(1), 0, n);
}
NTSYS(NtLoadKey2) {
    std::shared_ptr<RegNode> n;
    return load_key(c.arg(0), c.arg(1), c.arg32(2), n);
}
// NtLoadKeyEx(TargetKey, SourceFile, Flags, TrustClassKey, Event, DesiredAccess, RootHandle, IoStatus)
NTSYS(NtLoadKeyEx) {
    std::shared_ptr<RegNode> n;
    NTSTATUS s = load_key(c.arg(0), c.arg(1), c.arg32(2), n);
    if (nt_success(s) && c.arg(6)) *gp<u64>(c.arg(6)) = open_handle(n, c.arg32(5), 0);
    return s;
}

NTSYS(NtUnloadKey) { return unload_key(c.arg(0)); }
NTSYS(NtUnloadKey2) { return unload_key(c.arg(0)); }
// NtUnloadKeyEx(TargetKey, Event): the event is for when nobody has a key of it open any more.
NTSYS(NtUnloadKeyEx) {
    NTSTATUS s = unload_key(c.arg(0));
    if (!nt_success(s) || !c.arg(1)) return s;
    auto done = ref_as<Event>(c.arg(1), ObjType::Event, s);
    if (!done) return s;
    std::lock_guard lk(wait_mutex());
    done->set(true);
    return s;
}

}  // namespace pn
