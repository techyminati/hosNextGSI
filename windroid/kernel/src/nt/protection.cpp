// Protected processes.
//
// services.exe starts a service whose key has LaunchProtected at a protection level, wininit.exe starts services.exe at
// one, and smss.exe starts wininit.exe at one. The level belongs to the process from its creation to its end. A process
// with a lower one gets hardly any rights to it, and it takes only programs and DLLs with a good enough signature.
//
// The tables and rules are those of ntoskrnl.exe of 15254 (ARM64). It has no public symbols, so by address:
//   14068dfc0  for each signer: which signers it outranks, the rights to a process and to a thread that it keeps back
//   14068d458  for each signer: the signing level that the program needs, and the DLLs
//   14045ce00  who may do what he likes with whom                       -> may_access
//   140477518  the open procedure of processes, 14047c740 of threads    -> open_rights
//   14045d880  NtCreateUserProcess, 14045e440 its look at the flags     -> new_protection, maker_rights, may_inherit_all
//   140480e90  NtCreateSection hands the process's level for DLLs on    -> check_image
//
// Who may run at a level: NT asks ci.dll for the signature of the file. We ask signed.tsv, which w10m-image writes next
// to drive C: (crates/w10m-image/src/signed.rs). It has the SHA-256 of each file of the original system that is as
// Microsoft's catalogs say, and its signing level. What is not in it has none. Only the content counts, as with a signature.
// Without that file nothing can be checked, and then no process gets a level: none claims what nobody has looked at.
//
// Where this is weaker than on a phone:
//  - It keeps Windows programs apart that ask the kernel. It is no wall: all processes of the session are Linux processes
//    of one user, each with its own kernel in its own address space. Code that makes Linux system calls, or that writes
//    into its own kernel's memory, gets around all of it. So does everybody who has the app's user id, and Android.
//  - The file is hashed when the section is made and read again when it is mapped. Another process can change it between
//    the two; so it can the copies in <root>.images, and signed.tsv itself.
//  - signed.tsv's levels come from the key usages in the certificates. w10m-image checks files against the catalogs, but
//    not the signatures of the catalogs up to a root certificate. We have not read ci.dll; only a test package has it.
//  - Of the calls that take a handle, those are covered that call handle_rights(). Questions about a process
//    (NtQueryInformationProcess, NtQueryInformationThread) are not.
//  - The level is there for what NT itself does with it. NT's drivers that rely on it are not here.

#include "protection.hpp"

#include <arm_neon.h>
#include <asm/hwcap.h>
#include <fcntl.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <tuple>
#include <vector>

#include "../boot.hpp"
#include "../fs.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../syscall.hpp"
#include "security.hpp"
#include "token.hpp"

namespace pn {

namespace {

constexpr NTSTATUS kInvalidImageHash = 0xC0000428;
constexpr u32 kMaximumAllowed = 0x2000000, kAll = 0x1FFFFF;

struct Signer {
    u16 outranks;         // a bit for each signer
    u32 process, thread;  // rights that are refused
    u8 program, dll;      // the signing levels
};
constexpr Signer kSigners[] = {
    {0, 0, 0, 0, 0},                    // none
    {0x002, 0xFC7FE, 0xFE3FD, 4, 4},    // Authenticode
    {0x004, 0xFC7FE, 0xFE3FD, 11, 6},   // CodeGen
    {0x108, 0xFC7FF, 0xFE3FF, 7, 7},    // Antimalware
    {0x010, 0xFC7FF, 0xFE3FF, 12, 8},   // Lsa
    {0x03E, 0xFC7FF, 0xFE3FD, 12, 12},  // Windows
    {0x17E, 0xFC7FF, 0xFE3FF, 14, 12},  // WinTcb
    {0x1FE, 0xFEFFF, 0xFF7FF, 14, 12},  // WinSystem
    {0x000, 0xFC6FE, 0xFE3FD, 6, 6},    // App
};

u32 type_of(u8 level) { return level & 7; }
const Signer& signer_of(u8 level) { return kSigners[std::min<size_t>(level >> 4, std::size(kSigners) - 1)]; }

// Whether a file with that signing level will do. ci.dll compares them (SeCompareSigningLevels only calls it). They rise
// from Authenticode to Windows TCB, but 7 (antimalware) and 11 (generated code) stand for signatures of a kind of their
// own, which signed.tsv does not know: no file has them here.
bool enough(u8 level, u8 need) { return level >= need && need != 7 && need != 11; }

bool may_access(u8 who, u8 whom) {
    if (!type_of(whom)) return true;
    if (type_of(who) < type_of(whom)) return false;
    return signer_of(who).outranks >> (whom >> 4) & 1;
}

// Single rights for the generic ones, and those that come with others (both open procedures).
u32 single_rights(u32 access, bool thread) {
    u32 a = generic_rights(access, generic_of(thread ? ObjType::Thread : ObjType::Process));
    if (a & kMaximumAllowed) a = (a & ~kMaximumAllowed) | kAll;
    if (thread) {
        if (a & 0x40) a |= 0x800;
        if (a & 0x20) a |= 0x400;
        if (a & 2) a |= 0x1000;
    } else {
        if (a & 0x400 || (a & 0x28) == 0x28) a |= 0x1000;
        if (a & 0x200) a |= 0x2000;
    }
    return a;
}

// The other process that an object leads to, or null.
const Process* process_behind(const Object& o) {
    const Process* p = nullptr;
    if (o.type == ObjType::Process) p = static_cast<const Process*>(&o);
    else if (o.type == ObjType::Thread) p = static_cast<const Thread&>(o).remote.get();
    return p && p->remote ? p : nullptr;
}

// ---- SHA-256 ------------------------------------------------------------------------------

using Hash = std::array<u8, 32>;

constexpr u32 K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

void blocks_plain(u32* h, const u8* p, size_t n) {
    auto ror = [](u32 v, int by) { return v >> by | v << (32 - by); };
    for (; n; --n, p += 64) {
        u32 w[64];
        for (int i = 0; i < 16; ++i) w[i] = u32(p[4 * i]) << 24 | u32(p[4 * i + 1]) << 16 | u32(p[4 * i + 2]) << 8 | p[4 * i + 3];
        for (int i = 16; i < 64; ++i)
            w[i] = w[i - 16] + (ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ w[i - 15] >> 3) + w[i - 7] + (ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ w[i - 2] >> 10);
        u32 s[8];
        std::memcpy(s, h, sizeof s);
        for (int i = 0; i < 64; ++i) {
            const u32 t = s[7] + (ror(s[4], 6) ^ ror(s[4], 11) ^ ror(s[4], 25)) + ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i];
            const u32 u = (ror(s[0], 2) ^ ror(s[0], 13) ^ ror(s[0], 22)) + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
            std::memmove(s + 1, s, 28);
            s[4] += t;
            s[0] = t + u;
        }
        for (int i = 0; i < 8; ++i) h[i] += s[i];
    }
}

__attribute__((target("sha2"))) void blocks_arm(u32* h, const u8* p, size_t n) {
    uint32x4_t a = vld1q_u32(h), e = vld1q_u32(h + 4);
    for (; n; --n, p += 64) {
        uint32x4_t w[4], a0 = a, e0 = e;
        for (int i = 0; i < 4; ++i) w[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16 * i)));
        for (int i = 0; i < 16; ++i) {
            const uint32x4_t k = vaddq_u32(w[i & 3], vld1q_u32(K + 4 * i)), was = a;
            if (i < 12) w[i & 3] = vsha256su1q_u32(vsha256su0q_u32(w[i & 3], w[(i + 1) & 3]), w[(i + 2) & 3], w[(i + 3) & 3]);
            a = vsha256hq_u32(a, e, k);
            e = vsha256h2q_u32(e, was, k);
        }
        a = vaddq_u32(a, a0);
        e = vaddq_u32(e, e0);
    }
    vst1q_u32(h, a);
    vst1q_u32(h + 4, e);
}

bool hash_file(int fd, Hash& out) {
    static const auto blocks = getauxval(AT_HWCAP) & HWCAP_SHA2 ? blocks_arm : blocks_plain;
    u32 h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::vector<u8> buf((256 << 10) + 128);
    size_t have = 0;
    u64 at = 0;
    for (;;) {
        const ssize_t n = pread(fd, buf.data() + have, (256 << 10) - have, static_cast<off_t>(at));
        if (n < 0) return false;
        if (n == 0) break;
        at += static_cast<u64>(n);
        have += static_cast<size_t>(n);
        blocks(h, buf.data(), have / 64);
        std::memmove(buf.data(), buf.data() + have / 64 * 64, have % 64);
        have %= 64;
    }
    buf[have++] = 0x80;
    const size_t end = have <= 56 ? 64 : 128;
    std::memset(buf.data() + have, 0, end - have);
    for (int i = 0; i < 8; ++i) buf[end - 1 - i] = static_cast<u8>(at * 8 >> (8 * i));
    blocks(h, buf.data(), end / 64);
    for (int i = 0; i < 32; ++i) out[i] = static_cast<u8>(h[i / 4] >> (24 - 8 * (i % 4)));
    return true;
}

}  // namespace

// S-1-15-3-1024- and the SHA-256 of the name in capitals.
Sid capability_sid(std::u16string name) {
    for (char16_t& ch : name) if (ch >= u'a' && ch <= u'z') ch = static_cast<char16_t>(ch - 32);
    std::vector<u8> b(name.size() * 2);
    std::memcpy(b.data(), name.data(), b.size());
    b.push_back(0x80);
    while (b.size() % 64 != 56) b.push_back(0);
    for (int i = 7; i >= 0; --i) b.push_back(static_cast<u8>(u64(name.size()) * 16 >> (8 * i)));
    u32 h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    blocks_plain(h, b.data(), b.size() / 64);
    for (u32& x : h) x = __builtin_bswap32(x);  // a SID has the bytes of the hash, four at a time
    return Sid(15, {3, 1024, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]});
}

namespace {

// ---- signed.tsv ---------------------------------------------------------------------------

struct Signature {
    Hash hash;
    u8 level;  // 12: Windows, 14: Windows TCB
    u8 kinds;  // bit 0: may run as a light protected process, 1: as a full one
};

// Its lines: SHA-256, signing level, kinds, path. The path is for people.
const std::vector<Signature>& signatures() {
    static const std::vector<Signature> all = [] {
        std::vector<Signature> v;
        const char* named = std::getenv("POCKETNT_SIGNED");
        const std::string path = named ? named : fs_root().substr(0, fs_root().find_last_of('/')) + "/signed.tsv";
        int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        std::string text;
        struct stat sb {};
        if (fd >= 0 && fstat(fd, &sb) == 0) {
            text.resize(static_cast<size_t>(sb.st_size));
            const ssize_t n = pread(fd, text.data(), text.size(), 0);
            text.resize(n > 0 ? static_cast<size_t>(n) : 0);
        }
        if (fd >= 0) ::close(fd);
        auto digit = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
        for (size_t at = 0, end; at < text.size(); at = end + 1) {
            end = std::min(text.find('\n', at), text.size());
            Signature s{};
            bool good = end - at > 68 && text[at + 64] == '\t';
            for (size_t i = 0; good && i < 32; ++i) {
                const int a = digit(text[at + 2 * i]), b = digit(text[at + 2 * i + 1]);
                good = a >= 0 && b >= 0;
                s.hash[i] = static_cast<u8>(a << 4 | b);
            }
            if (!good) continue;
            char* rest;
            s.level = static_cast<u8>(std::strtoul(&text[at + 65], &rest, 10));
            s.kinds = static_cast<u8>(std::strtoul(rest, nullptr, 10));
            v.push_back(s);
        }
        std::sort(v.begin(), v.end(), [](const Signature& a, const Signature& b) { return a.hash < b.hash; });
        // A service that Windows marks as protected refuses to start without it, and whoever calls it then waits for ever.
        if (v.empty()) logf("[protection] there is no %s: processes run without protection, ClipSVC does not run, and the installation of apps never ends", path.c_str());
        return v;
    }();
    return all;
}

// What a file is signed for; level 0 if it is none of the system's.
Signature signature_of(int fd) {
    using Key = std::tuple<u64, u64, int64_t, int64_t, int64_t, int64_t, int64_t>;
    static std::mutex mutex;
    static std::map<Key, Signature> known;
    struct stat sb;
    if (fd < 0 || fstat(fd, &sb) != 0) return {};
    const Key key{sb.st_dev, sb.st_ino, sb.st_size, sb.st_mtim.tv_sec, sb.st_mtim.tv_nsec, sb.st_ctim.tv_sec, sb.st_ctim.tv_nsec};
    std::lock_guard lk(mutex);
    if (auto it = known.find(key); it != known.end()) return it->second;
    Signature s{};
    if (!hash_file(fd, s.hash)) return {};
    auto& all = signatures();
    auto it = std::lower_bound(all.begin(), all.end(), s, [](const Signature& a, const Signature& b) { return a.hash < b.hash; });
    if (it != all.end() && it->hash == s.hash) s = *it;
    return known[key] = s;
}

}  // namespace

// ---- levels -------------------------------------------------------------------------------

u8 protection_of(const Process& p) {
    // System is a full one of WinSystem. smss.exe starts csrss.exe and wininit.exe at its own level.
    if (p.stand_in) return p.pid == 4 ? 0x72 : p.pid == 0x40 /*winlogon.exe*/ ? 0 : 0x61;
    return p.cell ? p.cell->kept.protection : 0;
}

u8 smss_protection(const std::u16string& image_dos) {
    if (upcase(image_dos) != u"C:\\WINDOWS\\SYSTEM32\\WININIT.EXE") return 0;
    NTSTATUS s;
    const u8 want = 0x61;
    u8 level = 0;
    auto program = open_image_section(u"\\??\\" + image_dos, s);
    if (!program || !nt_success(new_protection(true, &want, *program, level))) logf("[protection] wininit.exe runs without protection");
    return level;
}

NTSTATUS new_protection(bool flag, const u8* asked, const Section& program, u8& level) {
    const u8 want = asked ? *asked : flag ? 0x12 : 0;
    level = 0;
    if (!want) return st::SUCCESS;
    if (!flag) return st::INVALID_PARAMETER;
    const u32 signer = want >> 4, type = type_of(want);
    if (!type || type > 2 || !signer || signer >= std::size(kSigners)) return st::INVALID_PARAMETER;
    if (signatures().empty()) return st::SUCCESS;  // said in the log
    const Signature s = signature_of(program.fd);
    if (!enough(s.level, kSigners[signer].program) || !(s.kinds & type)) {
        logf("[protection] %s may not run at level %x: it is signed for %u, kinds %u", narrow(program.nt_path).c_str(), want, s.level, s.kinds);
        return kInvalidImageHash;
    }
    level = want;
    return st::SUCCESS;
}

bool may_inherit_all(u8 child) {
    const u8 mine = process().cell->kept.protection;
    return !(signer_of(mine).process & PROCESS_DUP_HANDLE) || may_access(child, mine);
}

NTSTATUS maker_rights(u8 level, bool thread, u32& access) {
    if (may_access(process().cell->kept.protection, level)) {
        access = single_rights(access, thread);
        return st::SUCCESS;
    }
    const u32 refused = thread ? signer_of(level).thread : signer_of(level).process;
    if (access & kMaximumAllowed) access = ((~refused & kAll) | access) & ~kMaximumAllowed;
    access = single_rights(access, thread);
    return access & refused ? st::ACCESS_DENIED : st::SUCCESS;
}

NTSTATUS check_image(const Section& image) {
    const u8 level = process().cell ? process().cell->kept.protection : 0;
    if (!type_of(level)) return st::SUCCESS;
    const Signature s = signature_of(image.fd);
    if (enough(s.level, signer_of(level).dll)) return st::SUCCESS;
    logf("[protection] %s is not for a process at level %x: it is signed for %u", narrow(image.nt_path).c_str(), level, s.level);
    return kInvalidImageHash;
}

// ---- rights -------------------------------------------------------------------------------

NTSTATUS open_rights(const Object& o, u32& access) {
    const Process* p = process_behind(o);
    if (!p) return st::SUCCESS;
    const u8 level = protection_of(*p);
    if (!type_of(level)) return st::SUCCESS;
    const bool thread = o.type == ObjType::Thread;
    u32 refused = thread ? signer_of(level).thread : signer_of(level).process;
    if (!thread && p->cell && p->cell->parent == process().pid) refused &= ~PROCESS_TERMINATE;  // its own child
    const u32 a = single_rights(access, thread);
    const u8 mine = process().cell->kept.protection;
    if (a & refused && !may_access(mine, level)) {
        PN_INFO("[protection] a process at level %x gets no handle with %x to a %s of %llu, at level %x", mine, access,
                thread ? "thread" : "process", (unsigned long long)p->pid, level);
        return st::ACCESS_DENIED;
    }
    access = a;
    return st::SUCCESS;
}

NTSTATUS handle_rights(u64 handle, u32 need) {
    HandleEntry e;
    if (handle == kCurrentProcess || handle == kCurrentThread || !handles().entry(handle, e)) return st::SUCCESS;
    const Process* p = process_behind(*e.obj);
    if (!p) return st::SUCCESS;
    const bool thread = e.obj->type == ObjType::Thread;
    if ((single_rights(e.access, thread) & need) == need) return st::SUCCESS;
    if (type_of(protection_of(*p))) return st::ACCESS_DENIED;
    static std::atomic<u32> said[2]{};  // once for each right
    if ((said[thread].fetch_or(need) & need) != need)
        PN_INFO("[protection] a handle to a %s with %x is used for what needs %x; NT would refuse", thread ? "thread" : "process", e.access, need);
    return st::SUCCESS;
}

}  // namespace pn
