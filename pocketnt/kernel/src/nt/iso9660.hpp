// Minimal clean-room read-only ISO9660 reader over optical::BlockDevice.
#pragma once
#include <string>
#include <vector>

#include "usb_optical.hpp"

namespace pn::optical {

struct IsoEntry {
    std::string name;
    u32 lba = 0;
    u64 size = 0;
    std::vector<DiscExtent> extents;  // in sectors from the start; more than one from 4 GB on
    bool is_dir = false;
};

class Iso9660Reader {
public:
    explicit Iso9660Reader(BlockDevice& dev);

    bool mount();
    bool mounted() const { return mounted_; }
    const std::string& volume_id() const { return volume_id_; }
    u32 sector_size() const { return sector_size_; }

    bool list_dir(const std::string& path, std::vector<IsoEntry>& out);
    bool find_entry(const std::string& path, IsoEntry& out);
    bool read_file(const IsoEntry& entry, u64 offset, u32 len, void* out, u32& out_read);

private:
    bool read_dir_record(u32 dir_lba, u64 dir_size, std::vector<IsoEntry>& out);

    BlockDevice& dev_;
    bool mounted_ = false;
    u32 sector_size_ = kSectorSize;
    u32 volume_sectors_ = 0;
    bool joliet_ = false;  // long names, in UTF-16
    IsoEntry root_{};
    std::string volume_id_;
};

}  // namespace pn::optical
