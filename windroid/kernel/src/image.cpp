#include "image.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "file.hpp"
#include "log.hpp"
#include "vm.hpp"
#include "wow/wow.hpp"

namespace pn {

Section::~Section() {
    if (fd >= 0) ::close(fd);
}

int reopen_file(int fd, bool to_read) {
    char path[32];
    std::snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    int mode = to_read ? O_RDONLY : fcntl(fd, F_GETFL);
    int own = mode < 0 ? -1 : ::open(path, (mode & O_ACCMODE) | O_CLOEXEC);
    return own >= 0 || to_read ? own : dup(fd);
}

void Section::use_file(int file) {
    fd = file;
    if (fd >= 0) section_open(fd, image);
}

template <typename T>
static T rd(const u8* p) {
    T v;
    std::memcpy(&v, p, sizeof(T));
    return v;
}

static bool full_pread(int fd, void* dst, size_t len, off_t off) {
    auto* p = static_cast<u8*>(dst);
    while (len) {
        ssize_t n = pread(fd, p, len, off);
        if (n <= 0) return false;
        p += n;
        len -= n;
        off += n;
    }
    return true;
}

static bool read_rva(int fd, const ImageInfo& img, u32 rva, void* dst, u32 len) {
    for (auto& s : img.sections)
        if (rva >= s.va && u64{rva} + len <= u64{s.va} + s.raw_size) return full_pread(fd, dst, len, s.raw_off + (rva - s.va));
    return false;
}

// The ARM64 view of an ARM64X file: the load configuration leads to the dynamic relocation table, where
// the entries with symbol 6 say what differs from the view on disk.
static void read_arm64x(int fd, ImageInfo& img, u32 config_rva) {
    u8 cfg[0xE6];
    if (!config_rva || !read_rva(fd, img, config_rva, cfg, sizeof cfg) || rd<u32>(cfg) < sizeof cfg) return;
    u32 off = rd<u32>(cfg + 0xE0);
    u16 section = rd<u16>(cfg + 0xE4);
    if (!section || section > img.sections.size()) return;
    const u32 table = img.sections[section - 1].va + off;
    u8 head[8];
    if (!read_rva(fd, img, table, head, 8) || rd<u32>(head) != 1) return;
    const u32 size = rd<u32>(head + 4);
    if (size > (16u << 20)) return;
    std::vector<u8> t(size);
    if (!read_rva(fd, img, table + 8, t.data(), size)) return;
    for (size_t at = 0; at + 12 <= t.size();) {
        const u64 symbol = rd<u64>(&t[at]);
        const size_t end = at + 12 + rd<u32>(&t[at + 8]);
        at += 12;
        if (end > t.size()) return;
        if (symbol != 6) {
            at = end;
            continue;
        }
        while (at + 8 <= end) {
            const u32 page = rd<u32>(&t[at]), block = rd<u32>(&t[at + 4]);
            if (block < 8 || at + block > end) return;
            for (size_t e = at + 8; e + 2 <= at + block;) {
                const u16 v = rd<u16>(&t[e]);
                e += 2;
                if (!v) break;  // padding
                ImageInfo::Change c{page + (v & 0xFFFu), 0, false, 0};
                const u32 kind = (v >> 12) & 3, arg = v >> 14;
                if (kind == 2) {  // add or subtract a multiple of 4 or 8
                    if (e + 2 > at + block) return;
                    const i64 d = i64{rd<u16>(&t[e])} * ((arg & 2) ? 8 : 4);
                    e += 2;
                    c.size = 4, c.add = true, c.value = static_cast<u64>((arg & 1) ? -d : d);
                } else {  // zeros, or a value that follows
                    c.size = static_cast<u8>(1u << arg);
                    if (kind == 1) {
                        if (e + c.size > at + block) return;
                        std::memcpy(&c.value, &t[e], c.size);
                        e += c.size;
                    }
                }
                img.changes.push_back(c);
            }
            at += block;
        }
        at = end;
    }
}

static void make_changes(u8* image, u64 size, const std::vector<ImageInfo::Change>& changes) {
    for (auto& c : changes) {
        if (u64{c.rva} + c.size > size) continue;
        u64 v = c.value;
        if (c.add) v += rd<u32>(image + c.rva);
        std::memcpy(image + c.rva, &v, c.size);
    }
}

static NTSTATUS parse_headers(int fd, const u8* hdr, ssize_t n, ImageInfo& out, u32& config_rva) {
    if (n < 0x40 || hdr[0] != 'M' || hdr[1] != 'Z') return 0xC000012F;  // STATUS_INVALID_IMAGE_NOT_MZ: a script, say
    u32 lfanew = rd<u32>(hdr + 0x3C);
    if (lfanew + 0x18 + 0x70 > static_cast<u32>(n) || rd<u32>(hdr + lfanew) != 0x4550) return st::INVALID_IMAGE_FORMAT;
    const u8* fh = hdr + lfanew + 4;
    const u8* oh = fh + 20;
    out.machine = rd<u16>(fh + 0);
    u16 nsec = rd<u16>(fh + 2);
    u16 opt_size = rd<u16>(fh + 16);
    out.characteristics = rd<u16>(fh + 18);
    const u16 magic = rd<u16>(oh);
    if (magic != 0x20B && magic != 0x10B) return st::INVALID_IMAGE_FORMAT;
    const bool wide = magic == 0x20B;  // PE32+
    out.entry_rva = rd<u32>(oh + 0x10);
    out.image_base = wide ? rd<u64>(oh + 0x18) : rd<u32>(oh + 0x1C);
    out.os_major = rd<u16>(oh + 0x28);
    out.os_minor = rd<u16>(oh + 0x2A);
    out.subsystem_major = rd<u16>(oh + 0x30);
    out.subsystem_minor = rd<u16>(oh + 0x32);
    out.size_of_image = rd<u32>(oh + 0x38);
    out.size_of_headers = rd<u32>(oh + 0x3C);
    out.checksum = rd<u32>(oh + 0x40);
    out.subsystem = rd<u16>(oh + 0x44);
    out.dll_characteristics = rd<u16>(oh + 0x46);
    out.stack_reserve = wide ? rd<u64>(oh + 0x48) : rd<u32>(oh + 0x48);
    out.stack_commit = wide ? rd<u64>(oh + 0x50) : rd<u32>(oh + 0x4C);
    out.loader_flags = rd<u32>(oh + (wide ? 0x68 : 0x58));
    const u8* dirs = oh + (wide ? 0x70 : 0x60);
    const u32 ndirs = rd<u32>(dirs - 4);
    auto dir = [&](u32 i) { return i < ndirs && dirs + 8 * i + 8 <= hdr + n ? rd<u32>(dirs + 8 * i) : 0u; };
    out.reloc_rva = dir(5);
    out.reloc_size = out.reloc_rva ? rd<u32>(dirs + 5 * 8 + 4) : 0;
    config_rva = dir(10);
    const u8* sh = oh + opt_size;
    if (sh + nsec * 40 > hdr + n) return st::INVALID_IMAGE_FORMAT;
    out.sections.clear();
    out.contains_code = false;
    for (u16 i = 0; i < nsec; ++i, sh += 40) {
        ImageInfo::Sec s{};
        std::memcpy(s.name, sh, 8);
        s.vsize = rd<u32>(sh + 8);
        s.va = rd<u32>(sh + 12);
        s.raw_size = rd<u32>(sh + 16);
        s.raw_off = rd<u32>(sh + 20);
        s.chars = rd<u32>(sh + 36);
        if (s.chars & 0x20) out.contains_code = true;  // IMAGE_SCN_CNT_CODE
        out.sections.push_back(s);
    }
    if (!wide) {
        // COMIMAGE_FLAGS_ILONLY 1, 32BITREQUIRED 2, which together with 32BITPREFERRED 0x20000 is a wish.
        u32 flags = 0;
        out.il_only = dir(14) && read_rva(fd, out, dir(14) + 16, &flags, 4) && flags & 1;
        out.il_32 = out.il_only && flags & 2;
        out.il_32_wish = out.il_32 && flags & 0x20000;
        out.arm32 = !out.il_only && out.machine == IMAGE_FILE_MACHINE_ARMNT;
        if (!out.il_only && !out.arm32) return st::INVALID_IMAGE_FORMAT;
    }
    if (!out.size_of_image || out.size_of_headers > out.size_of_image) return st::INVALID_IMAGE_FORMAT;
    return st::SUCCESS;
}

NTSTATUS read_image_info(int fd, ImageInfo& out) {
    u8 hdr[4096];
    ssize_t n = pread(fd, hdr, sizeof(hdr), 0);
    u32 config_rva = 0;
    NTSTATUS s = parse_headers(fd, hdr, n, out, config_rva);
    if (!nt_success(s)) return s;
    if (out.machine == IMAGE_FILE_MACHINE_AMD64) {
        read_arm64x(fd, out, config_rva);
        if (!out.changes.empty()) {
            make_changes(hdr, static_cast<u64>(n), out.changes);
            s = parse_headers(fd, hdr, n, out, config_rva);
            if (!nt_success(s)) return s;
        }
    }
    struct stat sb;
    out.file_size = fstat(fd, &sb) == 0 ? static_cast<u32>(sb.st_size) : 0;
    return st::SUCCESS;
}

static u32 section_protection(u32 chars) {
    bool x = chars & 0x20000000, r = chars & 0x40000000, w = chars & 0x80000000;
    if (x) return w ? PAGE_EXECUTE_WRITECOPY : PAGE_EXECUTE_READ;
    if (w) return PAGE_WRITECOPY;
    (void)r;
    return PAGE_READONLY;
}

static bool runs_code(const ImageInfo::Sec& s) { return s.chars & 0x20000000; }

// An address in a pair of Thumb instructions, movw and movt: imm4:i:imm3:imm8 is a half of it.
static void move_thumb(u8* at, u32 delta) {
    u16 h[4];
    std::memcpy(h, at, sizeof h);
    auto get = [](const u16* p) { return (p[0] & 0xFu) << 12 | (p[0] & 0x400u) << 1 | (p[1] & 0x7000u) >> 4 | (p[1] & 0xFFu); };
    auto put = [](u16* p, u32 v) {
        p[0] = static_cast<u16>((p[0] & ~0x40Fu) | (v >> 12 & 0xF) | (v >> 1 & 0x400));
        p[1] = static_cast<u16>((p[1] & ~0x70FFu) | (v << 4 & 0x7000) | (v & 0xFF));
    };
    const u32 v = (get(h) | get(h + 2) << 16) + delta;
    put(h, v & 0xFFFF);
    put(h + 2, v >> 16);
    std::memcpy(at, h, sizeof h);
}

// before(page) is called for each page that is going to change.
template <class F>
static void relocate(u8* image, const ImageInfo& img, u64 delta, F&& before) {
    if (!img.reloc_rva || !img.reloc_size || u64{img.reloc_rva} + img.reloc_size > img.size_of_image) return;
    const u8 *p = image + img.reloc_rva, *end = p + img.reloc_size;
    while (p + 8 <= end) {
        const u32 page = rd<u32>(p), block = rd<u32>(p + 4);
        if (block < 8 || p + block > end) break;
        if (page < img.size_of_image) before(page);
        for (const u8* e = p + 8; e + 2 <= p + block; e += 2) {
            const u16 v = rd<u16>(e);
            const u32 rva = page + (v & 0xFFF);
            if (u64{rva} + 8 > img.size_of_image) continue;
            u8* at = image + rva;
            switch (v >> 12) {
                case 0: break;  // IMAGE_REL_BASED_ABSOLUTE
                case 3: { u32 x = rd<u32>(at) + static_cast<u32>(delta); std::memcpy(at, &x, 4); break; }  // HIGHLOW
                case 10: { u64 x = rd<u64>(at) + delta; std::memcpy(at, &x, 8); break; }                   // DIR64
                case 7: move_thumb(at, static_cast<u32>(delta)); break;                                    // THUMB_MOV32
                default: logf("[image] unsupported relocation type %u", v >> 12);
            }
        }
        p += block;
    }
}

// The mapped headers carry the actual base, as the Windows memory manager does.
static void write_base(u8* image, const ImageInfo& img, u64 base) {
    u8* oh = image + rd<u32>(image + 0x3C) + 24;
    if (img.wide()) return void(std::memcpy(oh + 0x18, &base, 8));
    const u32 low = static_cast<u32>(base);
    std::memcpy(oh + 0x1C, &low, 4);
}

// Office Mobile 17.7668 ships an identical Mso98Imm.dll across Word, Excel, PowerPoint and OneNote whose embedded offline
// fallback tokens and self-signed signing certificate all expired on 2020-01-01, causing LicExitOfficeProcess to fail-fast
// with 0xC0000602. Also make Mso98Imm's local IsPPIDevice() thunk return 1 so LIC::LaunchCatalyst selects and accepts the
// embedded walk-up editing token (6d9bee48) offline without requiring Microsoft's retired sign-in servers, while keeping
// normal Windows Mobile phone UI everywhere outside licensing.
static void patch_office_licensing(const Section& sec, u8* image) {
    const ImageInfo& img = sec.img;
    if (!img.arm32 || img.file_size != 2248720 || img.image_base != 0x10000000) return;
    const auto slash = sec.host_path.find_last_of('/');
    const char* name = slash == std::string::npos ? sec.host_path.c_str() : sec.host_path.c_str() + slash + 1;
    if (strcasecmp(name, "Mso98Imm.dll") != 0) return;

    // 1. Token::ValidateData (RVA 0x03D448): ble +0x14 (0a dd) -> b +0x14 (0a e0)
    static constexpr u8 kTokenCtx[] = {0x00, 0x28, 0x4f, 0xf4, 0xc3, 0x61, 0x02, 0x93, 0x18, 0x4b, 0x03, 0x93, 0x0a, 0xdd};
    // 2. Cert::ValidateExpiry (RVA 0x047D16): bgt +0x22 (11 dc) -> nop (00 bf)
    static constexpr u8 kCertCtx[] = {0x17, 0xf1, 0x20, 0x01, 0x17, 0xf1, 0x28, 0x00, 0xae, 0xf0, 0x62, 0xfd, 0x00, 0x28, 0x11, 0xdc};
    // 3. Mso20Imm!#1261 (IsPPIDevice) import thunk (RVA 0x0F6D00): ldr.w pc, [r12] at +8 (dc f8 00 f0)
    //    Called after relocate() so the THUMB_MOV32 relocation on +0..+7 has already run.
    static constexpr u8 kPpiLdr[] = {0xdc, 0xf8, 0x00, 0xf0};

    if (0x03D44A <= img.size_of_image && std::memcmp(image + 0x03D43C, kTokenCtx, sizeof kTokenCtx) == 0 &&
        0x047D18 <= img.size_of_image && std::memcmp(image + 0x047D08, kCertCtx, sizeof kCertCtx) == 0) {
        image[0x03D449] = 0xE0;  // ble -> b
        image[0x047D16] = 0x00;  // bgt -> nop
        image[0x047D17] = 0xBF;
        if (0x0F6D0C <= img.size_of_image && std::memcmp(image + 0x0F6D08, kPpiLdr, sizeof kPpiLdr) == 0) {
            // movs r0, #1; bx lr
            image[0x0F6D00] = 0x01;
            image[0x0F6D01] = 0x20;
            image[0x0F6D02] = 0x70;
            image[0x0F6D03] = 0x47;
        }
        PN_INFO("[image] patched expired 2020-01-01 offline licensing checks in Mso98Imm.dll");
    }
}

// The image as it is in memory when it is at `base`, into writable zeros.
static bool lay_out(const Section& sec, u8* image, u64 base) {
    const ImageInfo& img = sec.img;
    if (!full_pread(sec.fd, image, std::min<u32>(img.size_of_headers, img.file_size), 0)) return false;
    for (auto& sc : img.sections) {
        u32 raw = std::min<u32>(sc.raw_size, sc.vsize ? static_cast<u32>(align_up(sc.vsize, 0x200)) : sc.raw_size);
        raw = std::min<u32>(raw, img.size_of_image - std::min(sc.va, img.size_of_image));
        if (raw && sc.raw_off && !full_pread(sec.fd, image + sc.va, raw, sc.raw_off)) return false;
    }
    make_changes(image, img.size_of_image, img.changes);
    if (base != img.image_base) {
        relocate(image, img, base - img.image_base, [](u32) {});
        write_base(image, img, base);
    }
    patch_office_licensing(sec, image);
    return true;
}

static void protect_section(u64 at, const ImageInfo& img, const ImageInfo::Sec& sc, u32 prot) {
    u64 sb = at + align_down(sc.va, kPage);
    u64 ss = align_up(at + sc.va + std::max(sc.vsize, sc.raw_size), kPage) - sb;
    u32 old;
    if (sb + ss > at + img.size_of_image) ss = at + img.size_of_image - sb;
    if (sb < at + img.size_of_image && ss) AddressSpace::get().protect(sb, ss, prot, old);
}

// ---- images that processes share ----
//
// Sections in Windows' files are not aligned to pages, so a file cannot be mapped as it is. For what is installed,
// a copy that can is kept next to the root: laid out as in memory, and relocated to an address of its own that is the
// same in every process. Then the phone has the pages of a DLL once, however many programs use it, and can drop and
// read them again. After the image comes a page that tells what it was made from.

namespace {

struct Origin {
    char magic[8];
    u64 base;
    u64 device, inode, size;
    i64 changed_s, changed_ns;
    u32 image_size, path_len;
};
constexpr char kOriginMagic[8] = {'P', 'N', 'T', 'I', 'M', 'G', '0', '1'};
// Where they go: above what programs usually get, below the session (win32k::kSessionBase).
constexpr u64 kSharedLow = 0x2000000000, kSharedHigh = 0x2F00000000;
constexpr u64 kSharedLow32 = 0x50000000, kSharedHigh32 = 0x7E000000;  // for ARM32 images

std::string g_images;  // the directory; empty: none
std::vector<std::string> g_installed;  // the directories whose images are kept

bool origin_of(int fd, const std::string& path, Origin& o) {
    struct stat sb;
    if (fstat(fd, &sb) != 0) return false;
    std::memset(&o, 0, sizeof o);
    std::memcpy(o.magic, kOriginMagic, 8);
    o.device = sb.st_dev, o.inode = sb.st_ino, o.size = static_cast<u64>(sb.st_size);
    o.changed_s = sb.st_ctim.tv_sec, o.changed_ns = sb.st_ctim.tv_nsec;
    o.path_len = static_cast<u32>(path.size());
    return true;
}

bool same_origin(const Origin& a, const Origin& b) {
    return !std::memcmp(a.magic, b.magic, 8) && a.device == b.device && a.inode == b.inode && a.size == b.size &&
           a.changed_s == b.changed_s && a.changed_ns == b.changed_ns && a.path_len == b.path_len;
}

std::string shared_name(const std::string& path) {
    u64 h = 0xCBF29CE484222325;
    for (unsigned char c : path) h = (h ^ c) * 0x100000001B3;
    char name[24];
    std::snprintf(name, sizeof name, "/%016llx", static_cast<unsigned long long>(h));
    return g_images + name;
}

// The next address for an image, for good: they do not overlap until all have been given out.
u64 new_base(u64 size, bool arm32) {
    const u64 low = arm32 ? kSharedLow32 : kSharedLow, high = arm32 ? kSharedHigh32 : kSharedHigh;
    int fd = ::open((g_images + (arm32 ? "/next32" : "/next")).c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    flock(fd, LOCK_EX);
    u64 next = 0;
    if (pread(fd, &next, sizeof next, 0) != sizeof next || next < low || next + size > high) {
        u32 r = 0;
        if (getentropy(&r, sizeof r) != 0) r = static_cast<u32>(getpid());
        next = low + (u64{r & (arm32 ? 0xFF : 0xFFFF)} << 16);
    }
    u64 after = align_up(next + size, kAllocationGranularity);
    if (pwrite(fd, &after, sizeof after, 0) != sizeof after) next = 0;
    ::close(fd);
    return next;
}

int make_shared_image(const Section& sec, const std::string& name, Origin& o) {
    const ImageInfo& img = sec.img;
    const u64 size = align_up(img.size_of_image, kPage);
    const bool moves = img.reloc_rva && img.reloc_size;
    o.base = moves ? new_base(size, img.arm32) : img.image_base;
    o.image_size = img.size_of_image;
    if (!o.base) return -1;
    void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return -1;
    auto* image = static_cast<u8*>(p);
    std::string temp = g_images + "/new.XXXXXX";
    int fd = -1;
    bool ok = lay_out(sec, image, o.base) && (fd = mkostemp(temp.data(), O_CLOEXEC)) >= 0 &&
              ftruncate(fd, static_cast<off_t>(size + kPage)) == 0;
    static const u8 zeros[kPage] = {};
    for (u64 at = 0; ok && at < size;) {
        if (!std::memcmp(image + at, zeros, kPage)) {
            at += kPage;
            continue;
        }
        u64 end = at + kPage;
        while (end < size && std::memcmp(image + end, zeros, kPage)) end += kPage;
        while (ok && at < end) {
            ssize_t n = pwrite(fd, image + at, end - at, static_cast<off_t>(at));
            if (n > 0) at += static_cast<u64>(n);
            else ok = n < 0 && errno == EINTR;
        }
    }
    munmap(p, size);
    // What it was made from is written last, when the rest is safe.
    std::string tail(reinterpret_cast<char*>(&o), sizeof o);
    tail += sec.host_path;
    ok = ok && tail.size() <= kPage && fdatasync(fd) == 0 &&
         pwrite(fd, tail.data(), tail.size(), static_cast<off_t>(size)) == static_cast<ssize_t>(tail.size()) &&
         rename(temp.c_str(), name.c_str()) == 0;
    if (!ok && fd >= 0) {
        unlink(temp.c_str());
        ::close(fd);
        fd = -1;
    }
    return fd;
}

int shared_image(const Section& sec, Origin& o) {
    if (g_images.empty() || sec.img.il_only || sec.img.size_of_image < kPage) return -1;
    bool installed = false;
    for (auto& d : g_installed) installed |= sec.host_path.compare(0, d.size(), d) == 0;
    if (!installed || !origin_of(sec.fd, sec.host_path, o)) return -1;
    const std::string name = shared_name(sec.host_path);
    int fd = ::open(name.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        Origin there;
        if (pread(fd, &there, sizeof there, static_cast<off_t>(align_up(sec.img.size_of_image, kPage))) == sizeof there &&
            same_origin(o, there) && there.image_size == sec.img.size_of_image) {
            o = there;
            return fd;
        }
        ::close(fd);
    }
    return make_shared_image(sec, name, o);
}

NTSTATUS map_shared_image(const std::shared_ptr<Section>& sec, int fd, u64 made_for, u64& base) {
    const ImageInfo& img = sec->img;
    auto& as = AddressSpace::get();
    u64 at = base ? base : made_for;
    NTSTATUS s = as.map_view(at, img.size_of_image, MEM_IMAGE, PAGE_READONLY, fd, 0, false, sec);
    if (!nt_success(s)) {
        if (base) return s;
        if (!img.reloc_rva && !(img.dll_characteristics & 0x40)) return st::CONFLICTING_ADDRESSES;
        at = 0;
        s = as.map_view(at, img.size_of_image, MEM_IMAGE, PAGE_READONLY, fd, 0, false, sec, img.arm32 ? wow::kZeroBits : 0);
        if (!nt_success(s)) return s;
    }
    // Code first: it stays as it is in the file.
    for (auto& sc : img.sections)
        if (runs_code(sc)) protect_section(at, img, sc, section_protection(sc.chars));
    if (at != made_for) {
        u64 b = at, n = img.size_of_headers;
        u32 old;
        as.protect(b, n, PAGE_READWRITE, old);
        for (auto& sc : img.sections)
            if (!runs_code(sc)) protect_section(at, img, sc, PAGE_READWRITE);
        relocate(gp<u8>(at), img, at - made_for, [&](u32 page) {
            for (auto& sc : img.sections) {
                if (!runs_code(sc) || page < sc.va || page >= sc.va + sc.vsize) continue;
                u64 p = at + page, two = 2 * kPage;  // a value may reach into the next page
                as.protect(p, two, PAGE_READWRITE, old);
            }
        });
        write_base(gp<u8>(at), img, at);
        for (auto& sc : img.sections)
            if (runs_code(sc)) protect_section(at, img, sc, section_protection(sc.chars));
        b = at, n = img.size_of_headers;
        as.protect(b, n, PAGE_READONLY, old);
    }
    for (auto& sc : img.sections)
        if (!runs_code(sc)) protect_section(at, img, sc, section_protection(sc.chars));
    base = at;
    return st::SUCCESS;
}

// Once a day: what was made from files that are gone or have changed.
void tidy_shared_images() {
    const std::string mark = g_images + "/tidied";
    struct stat sb;
    const time_t now = time(nullptr);
    if (stat(mark.c_str(), &sb) == 0 && now >= sb.st_mtime && now - sb.st_mtime < 86400) return;
    int m = ::open(mark.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (m < 0 || write(m, "1", 1) != 1) return void(m >= 0 && ::close(m));
    ::close(m);
    DIR* d = opendir(g_images.c_str());
    if (!d) return;
    while (dirent* e = readdir(d)) {
        const std::string name = e->d_name, path = g_images + "/" + name;
        if (name.compare(0, 4, "new.") == 0) {
            if (stat(path.c_str(), &sb) == 0 && now - sb.st_mtime > 3600) unlink(path.c_str());
            continue;
        }
        if (name.size() != 16) continue;
        int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char tail[kPage + 1] = {};
        bool good = fstat(fd, &sb) == 0 && sb.st_size > static_cast<off_t>(kPage) &&
                    pread(fd, tail, kPage, sb.st_size - static_cast<off_t>(kPage)) == static_cast<ssize_t>(kPage);
        ::close(fd);
        Origin was, is;
        std::memcpy(&was, tail, sizeof was);
        const std::string from = tail + sizeof was;
        int src = good ? ::open(from.c_str(), O_RDONLY | O_CLOEXEC) : -1;
        good = src >= 0 && origin_of(src, from, is) && same_origin(was, is);
        if (src >= 0) ::close(src);
        if (!good) unlink(path.c_str());
    }
    closedir(d);
}

}  // namespace

void images_init(const std::string& root, bool tidy) {
    if (const char* e = std::getenv("POCKETNT_SHARED_IMAGES"); e && *e == '0') return;
    g_images = root + ".images";
    if (mkdir(g_images.c_str(), 0700) != 0 && errno != EEXIST) return g_images.clear();
    for (const char* d : {"/Windows/", "/Program Files/", "/Program Files (x86)/", "/Program Files (Arm)/"})
        g_installed.push_back(root + d);
    if (tidy) tidy_shared_images();
}

NTSTATUS map_image(const std::shared_ptr<Section>& sec, u64& base) {
    const ImageInfo& img = sec->img;
    Origin o;
    if (int fd = shared_image(*sec, o); fd >= 0) {
        NTSTATUS s = map_shared_image(sec, fd, o.base, base);
        ::close(fd);
        return s;
    }
    auto& as = AddressSpace::get();
    u64 at = base ? base : img.image_base;
    NTSTATUS s = as.map_view(at, img.size_of_image, MEM_IMAGE, PAGE_READWRITE, -1, 0, false, sec);
    if (!nt_success(s)) {
        if (base) return s;  // caller asked for a fixed address
        if (!img.reloc_rva && !(img.dll_characteristics & 0x40)) return st::CONFLICTING_ADDRESSES;
        at = 0;
        s = as.map_view(at, img.size_of_image, MEM_IMAGE, PAGE_READWRITE, -1, 0, false, sec,
                        img.arm32 || (img.il_only && wow::active()) ? wow::kZeroBits : img.il_only ? 0xFFFFFFFF : 0);
        if (!nt_success(s)) return s;
    }
    if (!lay_out(*sec, gp<u8>(at), at)) {
        as.unmap_view(at);
        return st::INVALID_IMAGE_FORMAT;
    }
    // Page protections: headers read-only, then each section.
    u64 hb = at, hs = align_up(img.size_of_headers, kPage);
    u32 old;
    as.protect(hb, hs, PAGE_READONLY, old);
    for (auto& sc : img.sections) protect_section(at, img, sc, section_protection(sc.chars));
    base = at;
    return st::SUCCESS;
}

SectionImageInformation image_information(const ImageInfo& img) {
    SectionImageInformation i{};
    i.TransferAddress = img.image_base + img.entry_rva;
    i.MaximumStackSize = img.stack_reserve;
    i.CommittedStackSize = img.stack_commit;
    i.SubSystemType = img.subsystem;
    i.SubSystemMinorVersion = img.subsystem_minor;
    i.SubSystemMajorVersion = img.subsystem_major;
    i.MinorOperatingSystemVersion = img.os_minor;
    i.MajorOperatingSystemVersion = img.os_major;
    i.ImageCharacteristics = img.characteristics;
    i.DllCharacteristics = img.dll_characteristics;
    i.Machine = img.machine;
    i.ImageContainsCode = img.contains_code;
    i.ImageFlags = (img.il_only ? 2 : 0) | (img.il_32_wish ? 0x20 : 0);  // ComPlusILOnly, ComPlusPrefer32bit
    i.LoaderFlags = img.loader_flags;
    i.ImageFileSize = img.file_size;
    i.CheckSum = img.checksum;
    return i;
}

void pe_exports(u64 base, const std::function<void(const char*, u64)>& fn) {
    u32 lfanew = *gp<u32>(base + 0x3C);
    u64 oh = base + lfanew + 24;
    const u64 dir = oh + (*gp<u16>(oh) == 0x20B ? 0x70 : 0x60);
    u32 rva = *gp<u32>(dir), size = *gp<u32>(dir + 4);
    if (!rva || !size) return;
    u64 ed = base + rva;
    u32 nnames = *gp<u32>(ed + 0x18);
    u64 funcs = base + *gp<u32>(ed + 0x1C);
    u64 names = base + *gp<u32>(ed + 0x20);
    u64 ords = base + *gp<u32>(ed + 0x24);
    for (u32 i = 0; i < nnames; ++i) {
        const char* name = gp<const char>(base + *gp<u32>(names + 4 * i));
        u16 ord = *gp<u16>(ords + 2 * i);
        u32 frva = *gp<u32>(funcs + 4 * ord);
        if (frva >= rva && frva < rva + size) continue;  // forwarder
        fn(name, base + frva);
    }
}

u64 pe_export(u64 base, const char* want) {
    u64 found = 0;
    pe_exports(base, [&](const char* name, u64 va) {
        if (!found && std::strcmp(name, want) == 0) found = va;
    });
    return found;
}

std::vector<u8> pe_section_bytes(const std::string& host_path, const char* name) {
    int fd = ::open(host_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    ImageInfo img;
    std::vector<u8> out;
    if (nt_success(read_image_info(fd, img))) {
        for (auto& s : img.sections) {
            if (std::strncmp(s.name, name, 8) == 0) {
                out.resize(std::max(s.vsize, s.raw_size));
                full_pread(fd, out.data(), std::min<u32>(s.raw_size, out.size()), s.raw_off);
                break;
            }
        }
    }
    ::close(fd);
    return out;
}

u32 pe_build_number(const std::string& host_path) {
    auto rsrc = pe_section_bytes(host_path, ".rsrc");
    // VS_FIXEDFILEINFO: signature, structure version, then the file version, high part first.
    for (size_t at = 0; at + 16 <= rsrc.size(); at += 4) {
        u32 info[4];
        std::memcpy(info, &rsrc[at], sizeof(info));
        if (info[0] == 0xFEEF04BD) return info[3] >> 16;
    }
    return 0;
}

}  // namespace pn
