// Atom tables: the global one behind NtAddAtom (GlobalAddAtom, and through it many DLLs)
// and the user one win32k keeps for window classes, registered messages and clipboard
// formats. String atoms count up from 0xC000; integer atoms ("#123", or a value below
// 0xC000 passed in place of a name) stand for themselves.
#include <algorithm>
#include <cstring>
#include <mutex>

#include "../log.hpp"
#include "../syscall.hpp"
#include "session.hpp"
#include "win32k.hpp"

namespace pn::win32k {

namespace {

struct Entry {
    sstring name;  // as first added
    u32 refs = 1;
    bool pinned = false;
};

}  // namespace

struct AtomTable {
    UserMutex mu;
    smap<sstring, u16> by_name;  // upcased
    smap<u16, Entry> by_atom;
    u16 next = 0xC000;
};

AtomTable& global_atoms() { return shared_state<AtomTable>(SLOT_GLOBAL_ATOMS); }

// "#123" names an integer atom.
static bool integer_atom(const std::u16string& s, u16& out) {
    if (s.size() < 2 || s[0] != u'#') return false;
    u32 v = 0;
    for (size_t i = 1; i < s.size(); ++i) {
        if (s[i] < u'0' || s[i] > u'9') return false;
        v = v * 10 + (s[i] - u'0');
        if (v > 0xFFFF) return false;
    }
    if (v == 0 || v >= 0xC000) return false;
    out = static_cast<u16>(v);
    return true;
}

NTSTATUS atom_add(AtomTable& t, const std::u16string& name, u16& out) {
    if (integer_atom(name, out)) return st::SUCCESS;
    if (name.empty() || name.size() > 255) return st::INVALID_PARAMETER;
    std::lock_guard lk(t.mu);
    sstring key = sstr(upcase(name));
    if (auto it = t.by_name.find(key); it != t.by_name.end()) {
        out = it->second;
        t.by_atom[out].refs++;
        return st::SUCCESS;
    }
    if (t.next == 0) return st::NO_MEMORY;
    out = t.next++;
    t.by_name[key] = out;
    t.by_atom[out] = Entry{sstr(name)};
    return st::SUCCESS;
}

NTSTATUS atom_find(AtomTable& t, const std::u16string& name, u16& out) {
    if (integer_atom(name, out)) return st::SUCCESS;
    std::lock_guard lk(t.mu);
    auto it = t.by_name.find(sstr(upcase(name)));
    if (it == t.by_name.end()) return st::OBJECT_NAME_NOT_FOUND;
    out = it->second;
    return st::SUCCESS;
}

bool atom_name(AtomTable& t, u16 atom, std::u16string& out) {
    if (atom < 0xC000) {
        if (!atom) return false;
        std::string d = std::to_string(atom);
        out = u"#" + std::u16string(d.begin(), d.end());
        return true;
    }
    std::lock_guard lk(t.mu);
    auto it = t.by_atom.find(atom);
    if (it == t.by_atom.end()) return false;
    out = str(it->second.name);
    return true;
}

// The clipboard formats Windows has from the start, with the numbers they have there: OLE asks for
// ObjectLink only and counts on from it.
constexpr u16 kFirstFormat = 0xC002;
const char16_t* const kFormats[] = {
    u"ObjectLink", u"OwnerLink", u"Native", u"Binary", u"FileName", u"FileNameW", u"NetworkName", u"DataObject",
    u"Embedded Object", u"Embed Source", u"Custom Link Source", u"Link Source", u"Object Descriptor",
    u"Link Source Descriptor", u"OleDraw", u"PBrush", u"MSDraw", u"Ole Private Data", u"Screen Picture",
    u"OleClipboardPersistOnFlush", u"MoreOlePrivateData",
};

AtomTable& user_atoms() {
    auto& t = shared_state<AtomTable>(SLOT_USER_ATOMS);
    std::lock_guard lk(t.mu);
    if (t.next < kFirstFormat) {
        t.next = kFirstFormat;
        for (auto* name : kFormats) {
            t.by_name[sstr(upcase(name))] = t.next;
            t.by_atom[t.next++] = Entry{sstr(name), 1, true};
        }
    }
    return t;
}

static NTSTATUS atom_delete(AtomTable& t, u16 atom) {
    if (atom < 0xC000) return st::SUCCESS;
    std::lock_guard lk(t.mu);
    auto it = t.by_atom.find(atom);
    if (it == t.by_atom.end()) return st::INVALID_HANDLE;
    if (!it->second.pinned && --it->second.refs == 0) {
        t.by_name.erase(sstr(upcase(str(it->second.name))));
        t.by_atom.erase(it);
    }
    return st::SUCCESS;
}

// A name argument: a pointer to WCHARs and a length in bytes.
static std::u16string wname(u64 p, u32 bytes) {
    if (!p) return {};
    return std::u16string(gp<char16_t>(p), std::min(bytes / 2, 256u));  // 255 are the most, and one more is refused
}

// ---- ntdll's atom services ----------------------------------------------------------------

// NtAddAtomEx(Name, Length, *Atom, Flags)
NTSYS(NtAddAtomEx) {
    u16 a = 0;
    NTSTATUS s = atom_add(global_atoms(), wname(c.arg(0), c.arg32(1)), a);
    if (nt_success(s) && c.arg(2)) *gp<u16>(c.arg(2)) = a;
    return s;
}

NTSYS(NtAddAtom) {
    u16 a = 0;
    NTSTATUS s = atom_add(global_atoms(), wname(c.arg(0), c.arg32(1)), a);
    if (nt_success(s) && c.arg(2)) *gp<u16>(c.arg(2)) = a;
    return s;
}

NTSYS(NtFindAtom) {
    u16 a = 0;
    NTSTATUS s = atom_find(global_atoms(), wname(c.arg(0), c.arg32(1)), a);
    if (nt_success(s) && c.arg(2)) *gp<u16>(c.arg(2)) = a;
    return s;
}

NTSYS(NtDeleteAtom) { return atom_delete(global_atoms(), static_cast<u16>(c.arg(0))); }

// NtQueryInformationAtom(Atom, Class, Buffer, Length, *ReturnLength)
NTSYS(NtQueryInformationAtom) {
    u16 atom = static_cast<u16>(c.arg(0));
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    if (cls == 0) {  // AtomBasicInformation {u16 UsageCount, Flags, NameLength; WCHAR Name[]}
        std::u16string name;
        if (!atom_name(global_atoms(), atom, name)) return st::INVALID_HANDLE;
        u32 need = 6 + static_cast<u32>(name.size()) * 2 + 2;
        if (c.arg(4)) *gp<u32>(c.arg(4)) = need;
        if (len < 6) return st::INFO_LENGTH_MISMATCH;
        *gp<u16>(buf) = 1;
        *gp<u16>(buf + 2) = 0;
        u32 room = (len - 6) / 2;
        u32 n = std::min<u32>(static_cast<u32>(name.size()), room ? room - 1 : 0);
        *gp<u16>(buf + 4) = static_cast<u16>(n * 2);
        std::memcpy(gp<void>(buf + 6), name.data(), n * 2);
        if (room) gp<char16_t>(buf + 6)[n] = 0;
        return n < name.size() ? st::BUFFER_TOO_SMALL : st::SUCCESS;
    }
    if (cls == 1) {  // AtomTableInformation {u32 NumberOfAtoms; u16 Atoms[]}
        auto& t = global_atoms();
        std::lock_guard lk(t.mu);
        u32 need = 4 + static_cast<u32>(t.by_atom.size()) * 2;
        if (c.arg(4)) *gp<u32>(c.arg(4)) = need;
        if (len < need) return st::INFO_LENGTH_MISMATCH;
        *gp<u32>(buf) = static_cast<u32>(t.by_atom.size());
        u32 i = 0;
        for (auto& [a, e] : t.by_atom) gp<u16>(buf + 4)[i++] = a;
        return st::SUCCESS;
    }
    return st::INVALID_INFO_CLASS;
}

// ---- win32k's ----------------------------------------------------------------------------

// NtUserRegisterWindowMessage(PUNICODE_STRING) -> message number (an atom), 0 on failure
NTSYS(NtUserRegisterWindowMessage) {
    u16 a = 0;
    std::u16string name = read_ustr(c.arg(0));
    if (!nt_success(atom_add(user_atoms(), name, a))) return 0;
    PN_TRACE("    message or format '%s' is %x", narrow(name).c_str(), a);
    return a;
}

// NtUserGetAtomName(Atom, PUNICODE_STRING) -> characters copied
NTSYS(NtUserGetAtomName) {
    std::u16string name;
    if (!atom_name(user_atoms(), static_cast<u16>(c.arg(0)), name)) return 0;
    u64 us = c.arg(1);
    u16 max = *gp<u16>(us + 2);
    u64 buf = *gp<u64>(us + 8);
    if (!buf || max < 2) return 0;
    u32 n = std::min<u32>(static_cast<u32>(name.size()), max / 2 - 1);
    std::memcpy(gp<void>(buf), name.data(), n * 2);
    gp<char16_t>(buf)[n] = 0;
    *gp<u16>(us) = static_cast<u16>(n * 2);
    return n;
}

// NtUserGetClipboardFormatName(format, WCHAR*, chars) -> characters copied; the standard formats have none
NTSYS(NtUserGetClipboardFormatName) {
    std::u16string name;
    u32 id = c.arg32(0), max = c.arg32(2);
    if (id < 0xC000 || id > 0xFFFF || !c.arg(1) || !max || !atom_name(user_atoms(), static_cast<u16>(id), name)) return 0;
    u32 n = std::min<u32>(static_cast<u32>(name.size()), max - 1);
    std::memcpy(gp<void>(c.arg(1)), name.data(), n * 2);
    gp<char16_t>(c.arg(1))[n] = 0;
    return n;
}

}  // namespace pn::win32k
