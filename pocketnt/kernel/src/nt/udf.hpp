// Minimal clean-room read-only UDF (ECMA-167 / OSTA UDF 1.02+) reader over optical::BlockDevice.
// Supports commercial video DVDs (VIDEO_TS) and ISO9660/UDF bridge discs.
#pragma once
#include <string>
#include <vector>

#include "usb_optical.hpp"

namespace pn::optical {

struct UdfExtent {
    u32 lbn = 0;  // relative to partition_start
    u32 length = 0;
    bool recorded = true;  // otherwise it reads as zeros
};

struct UdfEntry {
    std::string name;
    u32 icb_lbn = 0;
    u64 size = 0;
    bool is_dir = false;
};

class UdfReader {
public:
    explicit UdfReader(BlockDevice& dev);

    bool mount();
    bool mounted() const { return mounted_; }
    const std::string& volume_id() const { return volume_id_; }
    u32 sector_size() const { return sector_size_; }

    bool list_dir(const std::string& path, std::vector<UdfEntry>& out);
    bool find_entry(const std::string& path, UdfEntry& out);
    // Where the contents are, or the contents themselves when they are within the file's entry.
    bool where(const UdfEntry& entry, std::vector<DiscExtent>& out, std::vector<u8>& contents);
    bool read_file(const UdfEntry& entry, u64 offset, u32 len, void* out, u32& out_read);

private:
    bool read_block(u32 lbn, std::vector<u8>& out);
    bool read_fe(u32 icb_lbn, bool& is_dir, u64& info_len, std::vector<UdfExtent>& extents, std::vector<u8>& inline_data);
    bool read_extent_data(const std::vector<UdfExtent>& extents, const std::vector<u8>& inline_data, u64 info_len,
                          u64 offset, u32 len, void* out, u32& out_read);
    bool read_dir(u32 icb_lbn, std::vector<UdfEntry>& out);

    BlockDevice& dev_;
    bool mounted_ = false;
    u32 sector_size_ = kSectorSize;
    u32 partition_start_ = 0;  // these two in sectors of the device, not in logical blocks
    u32 partition_length_ = 0;
    u32 root_icb_lbn_ = 0;
    std::string volume_id_;
};

}  // namespace pn::optical
