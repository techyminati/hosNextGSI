#include "udf.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace pn::optical {

namespace {

u16 read_le16(const u8* p) { return static_cast<u16>(u16(p[0]) | (u16(p[1]) << 8)); }

u32 read_le32(const u8* p) {
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

u64 read_le64(const u8* p) {
    return static_cast<u64>(read_le32(p)) | (static_cast<u64>(read_le32(p + 4)) << 32);
}

std::string upper_copy(std::string s) {
    for (char& ch : s) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    return s;
}

// Decodes OSTA Compressed Unicode (CS0): leading byte 8 = Latin-1, 16 = UTF-16BE. Returns UTF-8.
std::string decode_dstring(const u8* data, size_t len) {
    if (len == 0) return {};
    const u8 comp = data[0];
    std::string out;
    if (comp == 8) {
        for (size_t i = 1; i < len; ++i) {
            if (data[i] < 0x80) {
                out.push_back(static_cast<char>(data[i]));
            } else {
                out.push_back(static_cast<char>(0xC0 | (data[i] >> 6)));
                out.push_back(static_cast<char>(0x80 | (data[i] & 0x3F)));
            }
        }
    } else if (comp == 16) {
        for (size_t i = 1; i + 1 < len; i += 2) {
            u16 cp = static_cast<u16>((u16(data[i]) << 8) | data[i + 1]);
            if (cp < 0x80) {
                out.push_back(static_cast<char>(cp));
            } else if (cp < 0x800) {
                out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else {
                out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }
        }
    }
    return out;
}

std::string decode_fixed_dstring(const u8* field, size_t field_size) {
    if (field_size == 0) return {};
    const u8 len = field[field_size - 1];
    if (len == 0 || len > field_size - 1) return {};
    return decode_dstring(field, len);
}

u16 tag_id(const u8* sec) { return read_le16(sec); }

// Adds the extents of a list of short_ad (8 bytes) or long_ad (16). `next` is the block where the list goes on,
// if it does.
void parse_alloc_descs(const u8* ad, u32 ad_len, u32 step, std::vector<UdfExtent>& extents, bool& more, u32& next) {
    more = false;
    for (u32 off = 0; off + step <= ad_len; off += step) {
        const u32 raw_len = read_le32(ad + off);
        const u32 lbn = read_le32(ad + off + 4);
        const u32 type = raw_len >> 30;
        const u32 len = raw_len & 0x3FFFFFFFu;
        if (!len) return;  // the end of the list
        if (type == 3) {
            more = true;
            next = lbn;
            return;
        }
        extents.push_back({lbn, len, type == 0});
    }
}

}  // namespace

UdfReader::UdfReader(BlockDevice& dev) : dev_(dev) {}

bool UdfReader::mount() {
    mounted_ = false;
    sector_size_ = dev_.block_size();
    if (sector_size_ < kSectorSize || (sector_size_ & (sector_size_ - 1)) != 0 || sector_size_ > 8192) return false;
    std::vector<u8> sec(sector_size_);

    // Locate Anchor Volume Descriptor Pointer (Tag ID 2): usually sector 256, or last / last-256.
    const u64 total = dev_.block_count();
    std::vector<u64> candidates;
    if (total == 0 || total > 256) candidates.push_back(256);
    if (total > 1) candidates.push_back(total - 1);
    if (total > 257) candidates.push_back(total - 257);

    u32 vds_loc = 0, vds_len = 0;
    bool got_avdp = false;
    for (u64 lba : candidates) {
        if (!dev_.read_blocks(lba, 1, sec.data())) continue;
        if (tag_id(sec.data()) == 2) {
            vds_len = read_le32(sec.data() + 16);  // an extent_ad: its length comes first
            vds_loc = read_le32(sec.data() + 20);
            got_avdp = (vds_len >= sector_size_);
            if (got_avdp) break;
        }
    }
    if (!got_avdp) return false;

    const u32 vds_sectors = std::min<u32>(vds_len / sector_size_, 64);
    bool got_part = false, got_lvd = false;
    u32 fsd_lbn = 0;
    for (u32 i = 0; i < vds_sectors; ++i) {
        if (!dev_.read_blocks(u64(vds_loc) + i, 1, sec.data())) break;
        const u16 tid = tag_id(sec.data());
        if (tid == 8) break;  // Terminating Descriptor
        if (tid == 1) {       // Primary Volume Descriptor
            std::string vid = decode_fixed_dstring(sec.data() + 24, 32);
            if (!vid.empty()) volume_id_ = std::move(vid);
        } else if (tid == 5) {  // Partition Descriptor
            partition_start_ = read_le32(sec.data() + 188);
            partition_length_ = read_le32(sec.data() + 192);
            got_part = true;
        } else if (tid == 6) {  // Logical Volume Descriptor
            const u32 lbn_size = read_le32(sec.data() + 212);
            if (lbn_size >= 512 && (lbn_size & (lbn_size - 1)) == 0 && lbn_size <= 8192) sector_size_ = lbn_size;
            // LogicalVolumeContentsUse starts at +248 as a long_ad pointing to the File Set Descriptor.
            fsd_lbn = read_le32(sec.data() + 252);
            got_lvd = true;
        }
    }
    if (!got_part || !got_lvd) return false;

    // Read File Set Descriptor (Tag ID 256) at partition_start + fsd_lbn.
    if (!read_block(fsd_lbn, sec)) return false;
    if (tag_id(sec.data()) != 256) return false;
    // Root Directory ICB long_ad at +400 (lbn at +404).
    root_icb_lbn_ = read_le32(sec.data() + 404);
    mounted_ = true;
    return true;
}

bool UdfReader::read_block(u32 lbn, std::vector<u8>& out) {
    const u64 at = u64(lbn) * sector_size_, device = dev_.block_size();
    if (partition_length_ && at + sector_size_ > partition_length_ * device) return false;
    out.resize(sector_size_);
    return read_bytes(dev_, partition_start_ * device + at, sector_size_, out.data());
}

bool UdfReader::read_fe(u32 icb_lbn, bool& is_dir, u64& info_len, std::vector<UdfExtent>& extents, std::vector<u8>& inline_data) {
    if (!mounted_) return false;
    std::vector<u8> sec;
    if (!read_block(icb_lbn, sec)) return false;
    const u16 tid = tag_id(sec.data());
    if (tid != 261 && tid != 266) return false;  // FE (261) or Extended FE (266)
    const u8 ftype = sec[27];
    is_dir = (ftype == 4);
    if (ftype != 4 && ftype != 5) return false;
    const u16 icb_flags = read_le16(sec.data() + 34);
    const u8 ad_type = static_cast<u8>(icb_flags & 0x07);
    info_len = read_le64(sec.data() + 56);
    const size_t ea_off = (tid == 266) ? 208 : 168;
    const size_t ad_off = (tid == 266) ? 212 : 172;
    const size_t base = (tid == 266) ? 216 : 176;
    const u32 ea_len = read_le32(sec.data() + ea_off);
    const u32 ad_len = read_le32(sec.data() + ad_off);
    if (base + u64(ea_len) + u64(ad_len) > sec.size()) return false;
    extents.clear();
    inline_data.clear();
    const u8* ad = sec.data() + base + ea_len;
    if (ad_type == 3) {  // Inline data embedded directly in FE/EFE
        inline_data.assign(ad, ad + ad_len);
        return true;
    }
    if (ad_type > 1) return false;
    const u32 step = ad_type == 0 ? 8 : 16;
    bool more = false;
    u32 next = 0;
    parse_alloc_descs(ad, ad_len, step, extents, more, next);
    for (int blocks = 0; more; ++blocks) {
        // An Allocation Extent Descriptor (Tag ID 258). A damaged list may lead back to itself.
        if (blocks == 10000 || !read_block(next, sec) || tag_id(sec.data()) != 258) return false;
        const u32 len = read_le32(sec.data() + 20);
        if (len > sec.size() - 24) return false;
        parse_alloc_descs(sec.data() + 24, len, step, extents, more, next);
    }
    return true;
}

bool UdfReader::read_extent_data(const std::vector<UdfExtent>& extents, const std::vector<u8>& inline_data,
                                 u64 info_len, u64 offset, u32 len, void* out, u32& out_read) {
    out_read = 0;
    if (!out) return false;
    if (offset >= info_len || len == 0) return true;
    const u32 to_read = static_cast<u32>(std::min<u64>(len, info_len - offset));
    u8* dst = static_cast<u8*>(out);
    if (!inline_data.empty()) {
        const u32 avail = static_cast<u32>(std::min<u64>(to_read, offset < inline_data.size() ? inline_data.size() - offset : 0));
        if (avail) std::memcpy(dst, inline_data.data() + offset, avail);
        out_read = avail;
        return true;
    }
    u64 logical = 0;
    u64 cur_off = offset;
    u32 left = to_read;
    std::vector<u8> sec(sector_size_);
    for (const UdfExtent& ext : extents) {
        if (left == 0) break;
        const u64 ext_end = logical + ext.length;
        if (cur_off >= ext_end) {
            logical = ext_end;
            continue;
        }
        u64 rel = cur_off - logical;
        while (left > 0 && rel < ext.length) {
            const u64 lbn = u64(ext.lbn) + (rel / sector_size_);
            const u32 in_sec = static_cast<u32>(rel % sector_size_);
            const u32 avail = static_cast<u32>(std::min<u64>(sector_size_ - in_sec, ext.length - rel));
            const u32 chunk = std::min<u32>(left, avail);
            if (ext.recorded) {
                if (lbn > 0xFFFFFFFFull || !read_block(static_cast<u32>(lbn), sec)) return false;
                std::memcpy(dst, sec.data() + in_sec, chunk);
            } else {
                std::memset(dst, 0, chunk);
            }
            dst += chunk;
            rel += chunk;
            cur_off += chunk;
            left -= chunk;
            out_read += chunk;
        }
        logical = ext_end;
    }
    return true;
}

bool UdfReader::read_dir(u32 icb_lbn, std::vector<UdfEntry>& out) {
    out.clear();
    bool is_dir = false;
    u64 dir_size = 0;
    std::vector<UdfExtent> extents;
    std::vector<u8> inline_data;
    if (!read_fe(icb_lbn, is_dir, dir_size, extents, inline_data) || !is_dir) return false;
    if (dir_size == 0 || dir_size > (16u << 20)) return false;
    std::vector<u8> buf(static_cast<size_t>(dir_size));
    u32 got = 0;
    if (!read_extent_data(extents, inline_data, dir_size, 0, static_cast<u32>(dir_size), buf.data(), got) || got < dir_size)
        return false;

    size_t pos = 0;
    while (pos + 38 <= buf.size()) {
        const u8* fid = buf.data() + pos;
        if (tag_id(fid) != 257) return false;  // File Identifier Descriptor
        const u8 chars = fid[18];
        const u8 id_len = fid[19];
        const u32 child_icb = read_le32(fid + 24);  // long_ad.extentLocation.logicalBlockNum
        const u16 imp_len = read_le16(fid + 36);
        const size_t rec_len = (38u + imp_len + id_len + 3u) & ~3u;
        if (rec_len > buf.size() - pos) return false;
        const bool is_parent = (chars & 0x08) != 0;
        const bool is_deleted = (chars & 0x04) != 0;
        if (!is_parent && !is_deleted && id_len > 0) {
            UdfEntry e;
            e.name = decode_dstring(fid + 38 + imp_len, id_len);
            e.icb_lbn = child_icb;
            e.is_dir = (chars & 0x02) != 0;
            bool child_dir = e.is_dir;
            u64 child_size = 0;
            std::vector<UdfExtent> unused_ext;
            std::vector<u8> unused_inline;
            if (read_fe(child_icb, child_dir, child_size, unused_ext, unused_inline)) {
                e.is_dir = child_dir;
                e.size = child_size;
            } else {
                continue;  // skip unreadable or malformed child descriptor
            }
            if (!e.name.empty()) out.push_back(std::move(e));
        }
        pos += rec_len;
    }
    return true;
}

bool UdfReader::find_entry(const std::string& path, UdfEntry& out) {
    if (!mounted_) return false;
    UdfEntry cur{"", root_icb_lbn_, 0, true};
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
        std::vector<UdfEntry> kids;
        if (!read_dir(cur.icb_lbn, kids)) return false;
        bool matched = false;
        for (const UdfEntry& e : kids) {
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

bool UdfReader::list_dir(const std::string& path, std::vector<UdfEntry>& out) {
    UdfEntry dir;
    if (!find_entry(path, dir) || !dir.is_dir) return false;
    return read_dir(dir.icb_lbn, out);
}

bool UdfReader::where(const UdfEntry& entry, std::vector<DiscExtent>& out, std::vector<u8>& contents) {
    bool is_dir = false;
    u64 left = 0;
    std::vector<UdfExtent> extents;
    if (!read_fe(entry.icb_lbn, is_dir, left, extents, contents) || is_dir) return false;
    out.clear();
    for (const UdfExtent& e : extents) {
        const u64 n = std::min<u64>(e.length, left);
        if (!n) break;
        const u64 at = u64(partition_start_) * dev_.block_size() + u64(e.lbn) * sector_size_;
        out.push_back({e.recorded ? at : kZeros, n});
        left -= n;
    }
    return true;
}

bool UdfReader::read_file(const UdfEntry& entry, u64 offset, u32 len, void* out, u32& out_read) {
    out_read = 0;
    if (!mounted_ || entry.is_dir || !out) return false;
    bool is_dir = false;
    u64 info_len = 0;
    std::vector<UdfExtent> extents;
    std::vector<u8> inline_data;
    if (!read_fe(entry.icb_lbn, is_dir, info_len, extents, inline_data) || is_dir) return false;
    return read_extent_data(extents, inline_data, info_len, offset, len, out, out_read);
}

}  // namespace pn::optical
