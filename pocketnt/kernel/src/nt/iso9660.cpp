#include "iso9660.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace pn::optical {

namespace {

u32 read_le32(const u8* p) {
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

u16 read_le16(const u8* p) { return static_cast<u16>(u16(p[0]) | (u16(p[1]) << 8)); }

// Joliet's names, UTF-16 with the high byte first.
std::string from_utf16(const u8* raw, size_t len) {
    std::string out;
    for (size_t i = 0; i + 1 < len; i += 2) {
        u32 c = u32(raw[i]) << 8 | raw[i + 1];
        if (c >= 0xD800 && c < 0xDC00 && i + 3 < len) {
            const u32 low = u32(raw[i + 2]) << 8 | raw[i + 3];
            if (low >= 0xDC00 && low < 0xE000) c = 0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00), i += 2;
        }
        if (c < 0x80) out += static_cast<char>(c);
        else if (c < 0x800) out += {static_cast<char>(0xC0 | c >> 6), static_cast<char>(0x80 | (c & 0x3F))};
        else if (c < 0x10000) out += {static_cast<char>(0xE0 | c >> 12), static_cast<char>(0x80 | (c >> 6 & 0x3F)), static_cast<char>(0x80 | (c & 0x3F))};
        else out += {static_cast<char>(0xF0 | c >> 18), static_cast<char>(0x80 | (c >> 12 & 0x3F)), static_cast<char>(0x80 | (c >> 6 & 0x3F)), static_cast<char>(0x80 | (c & 0x3F))};
    }
    return out;
}

std::string strip_iso_name(const u8* raw, u8 len, bool joliet) {
    std::string s = joliet ? from_utf16(raw, len) : std::string(reinterpret_cast<const char*>(raw), len);
    // Strip ISO9660 version suffix ";1".
    if (size_t semi = s.find(';'); semi != std::string::npos) s.resize(semi);
    if (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}

std::string upper_copy(std::string s) {
    for (char& ch : s) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    return s;
}

std::string trim_spaces(const u8* p, size_t n) {
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\0')) --n;
    return std::string(reinterpret_cast<const char*>(p), n);
}

bool parse_dir_entry(const u8* rec, size_t avail, bool joliet, IsoEntry& out, u8& rec_len) {
    if (avail < 34) return false;
    rec_len = rec[0];
    if (rec_len == 0) return false;
    if (rec_len < 34 || rec_len > avail) return false;
    const u8 name_len = rec[32];
    if (33u + name_len > rec_len) return false;
    out.lba = read_le32(rec + 2);
    out.size = read_le32(rec + 10);
    out.extents = {{out.lba, out.size}};
    out.is_dir = (rec[25] & 0x02) != 0;
    if (name_len == 1 && (rec[33] == 0x00 || rec[33] == 0x01)) {
        out.name = rec[33] == 0x00 ? "." : "..";
    } else {
        out.name = strip_iso_name(rec + 33, name_len, joliet);
    }
    return true;
}

}  // namespace

Iso9660Reader::Iso9660Reader(BlockDevice& dev) : dev_(dev) {}

bool Iso9660Reader::mount() {
    mounted_ = false;
    std::vector<u8> sec(dev_.block_size());
    if (sec.size() < kSectorSize) return false;
    // Primary Volume Descriptor lives at sector 16.
    if (!dev_.read_blocks(16, 1, sec.data())) return false;
    if (sec[0] != 0x01 || std::memcmp(sec.data() + 1, "CD001", 5) != 0 || sec[6] != 0x01) return false;
    const u16 blk = read_le16(sec.data() + 128);
    if (blk < 512 || (blk & (blk - 1)) != 0 || blk > 8192) return false;
    sector_size_ = blk;
    volume_sectors_ = read_le32(sec.data() + 80);
    volume_id_ = trim_spaces(sec.data() + 40, 32);
    u8 root_len = 0;
    if (!parse_dir_entry(sec.data() + 156, 34, false, root_, root_len) || !root_.is_dir) return false;
    // A supplementary descriptor of Joliet has the same files with their long names.
    joliet_ = false;
    for (u64 at = 17; at < 32 && dev_.read_blocks(at, 1, sec.data()) && std::memcmp(sec.data() + 1, "CD001", 5) == 0 && sec[0] != 0xFF; ++at) {
        IsoEntry root;
        const u8* escape = sec.data() + 88;
        if (sec[0] != 2 || escape[0] != '%' || escape[1] != '/' || (escape[2] != '@' && escape[2] != 'C' && escape[2] != 'E')) continue;
        if (!parse_dir_entry(sec.data() + 156, 34, false, root, root_len) || !root.is_dir) continue;
        root_ = root;
        joliet_ = true;
        std::string id = from_utf16(sec.data() + 40, 32);
        while (!id.empty() && (id.back() == ' ' || id.back() == '\0')) id.pop_back();
        if (volume_id_.empty() || id.size() >= volume_id_.size()) volume_id_ = id;
        break;
    }
    mounted_ = true;
    return true;
}

bool Iso9660Reader::read_dir_record(u32 dir_lba, u64 dir_size, std::vector<IsoEntry>& out) {
    out.clear();
    if (!mounted_ || dir_size == 0 || dir_size > (16u << 20)) return false;
    const u32 num_sectors = static_cast<u32>((dir_size + sector_size_ - 1) / sector_size_);
    if (volume_sectors_ && (dir_lba >= volume_sectors_ || num_sectors > volume_sectors_ - dir_lba)) return false;
    std::vector<u8> buf(static_cast<size_t>(num_sectors) * sector_size_);
    if (!read_bytes(dev_, u64(dir_lba) * sector_size_, static_cast<u32>(buf.size()), buf.data())) return false;
    // Records do not cross the end of a sector, which may be several logical blocks.
    const size_t sector = std::max(sector_size_, kSectorSize);
    size_t pos = 0;
    bool goes_on = false;  // the last file has more extents
    while (pos < dir_size) {
        const size_t sec_end = std::min<size_t>(dir_size, ((pos / sector) + 1) * sector);
        if (buf[pos] == 0) {
            pos = sec_end;  // padding to end of sector
            continue;
        }
        IsoEntry e;
        u8 rec_len = 0;
        if (!parse_dir_entry(buf.data() + pos, sec_end - pos, joliet_, e, rec_len)) return false;
        const bool more = buf[pos + 25] & 0x80;
        if (goes_on && !out.empty() && out.back().name == e.name) {
            out.back().size += e.size;
            out.back().extents.push_back(e.extents[0]);
        } else if (e.name != "." && e.name != "..") {
            out.push_back(std::move(e));
        }
        goes_on = more;
        pos += rec_len;
    }
    return true;
}

bool Iso9660Reader::find_entry(const std::string& path, IsoEntry& out) {
    if (!mounted_) return false;
    IsoEntry cur = root_;
    size_t i = 0;
    size_t depth = 0;
    while (i < path.size()) {
        while (i < path.size() && (path[i] == '/' || path[i] == '\\')) ++i;
        if (i >= path.size()) break;
        if (++depth > 64) return false;  // guard against cyclic directory images
        size_t j = path.find_first_of("/\\", i);
        const std::string part = upper_copy(path.substr(i, j == std::string::npos ? path.size() - i : j - i));
        i = j == std::string::npos ? path.size() : j + 1;
        if (!cur.is_dir) return false;
        std::vector<IsoEntry> kids;
        if (!read_dir_record(cur.lba, cur.size, kids)) return false;
        bool matched = false;
        for (const IsoEntry& e : kids) {
            if (upper_copy(e.name) == part) {
                cur = e;
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }
    out = cur;
    return true;
}

bool Iso9660Reader::list_dir(const std::string& path, std::vector<IsoEntry>& out) {
    IsoEntry dir;
    if (!find_entry(path, dir) || !dir.is_dir) return false;
    return read_dir_record(dir.lba, dir.size, out);
}

bool Iso9660Reader::read_file(const IsoEntry& entry, u64 offset, u32 len, void* out, u32& out_read) {
    out_read = 0;
    if (!mounted_ || entry.is_dir || !out) return false;
    if (offset >= entry.size || len == 0) return true;
    u64 left = std::min<u64>(len, entry.size - offset);
    u8* dst = static_cast<u8*>(out);
    for (const DiscExtent& e : entry.extents) {
        if (!left) break;
        if (offset >= e.length) {
            offset -= e.length;
            continue;
        }
        const u32 n = static_cast<u32>(std::min<u64>(left, e.length - offset));
        if (!read_bytes(dev_, e.at * sector_size_ + offset, n, dst)) return false;
        dst += n;
        out_read += n;
        left -= n;
        offset = 0;
    }
    return true;
}

}  // namespace pn::optical
