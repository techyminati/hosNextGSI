#include "optical_volume.hpp"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <limits>

namespace pn::optical {

FileBlockDevice::FileBlockDevice(u32 block_size) : block_size_(block_size ? block_size : kSectorSize) {}

FileBlockDevice::~FileBlockDevice() { close(); }

bool FileBlockDevice::open(const std::string& path) {
    close();
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        ::close(fd);
        return false;
    }
    fd_ = fd;
    byte_size_ = static_cast<u64>(st.st_size);
    return true;
}

void FileBlockDevice::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    byte_size_ = 0;
}

bool FileBlockDevice::read_blocks(u64 lba, u32 count, void* out) {
    if (fd_ < 0 || !out || count == 0 || block_size_ == 0) return false;
    if (lba > std::numeric_limits<u64>::max() / block_size_) return false;
    const u64 offset = lba * block_size_;
    if (count > std::numeric_limits<u64>::max() / block_size_) return false;
    const u64 total = u64(count) * block_size_;
    if (offset >= byte_size_ || total > byte_size_ - offset) return false;
    if (offset > static_cast<u64>(std::numeric_limits<off_t>::max())) return false;

    u8* dst = static_cast<u8*>(out);
    u64 done = 0;
    while (done < total) {
        const ssize_t n = ::pread(fd_, dst + done, static_cast<size_t>(total - done), static_cast<off_t>(offset + done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += static_cast<u64>(n);
    }
    return true;
}

OpticalVolume::OpticalVolume(std::shared_ptr<BlockDevice> dev) : dev_(std::move(dev)) {}

bool OpticalVolume::mount() {
    mounted_ = false;
    is_udf_ = false;
    udf_.reset();
    iso_.reset();
    if (!dev_) return false;

    // Prefer UDF 1.02+ for commercial video DVDs (VIDEO_TS) and ISO9660/UDF bridge discs.
    auto u = std::make_unique<UdfReader>(*dev_);
    if (u->mount()) {
        sector_size_ = u->sector_size();
        volume_id_ = u->volume_id();
        udf_ = std::move(u);
        is_udf_ = true;
        mounted_ = true;
    } else {
        auto i = std::make_unique<Iso9660Reader>(*dev_);
        if (!i->mount()) return false;
        sector_size_ = i->sector_size();
        volume_id_ = i->volume_id();
        iso_ = std::move(i);
        is_udf_ = false;
        mounted_ = true;
    }
    total_bytes_ = dev_->block_count() * u64(sector_size_);
    return true;
}

bool OpticalVolume::list_dir(const std::string& path, std::vector<OpticalEntry>& out) {
    out.clear();
    if (!mounted_) return false;
    if (is_udf_) {
        std::vector<UdfEntry> items;
        if (!udf_->list_dir(path, items)) return false;
        out.reserve(items.size());
        for (const UdfEntry& u : items) {
            OpticalEntry e;
            e.name = u.name;
            e.size = u.size;
            e.is_dir = u.is_dir;
            e.is_udf = true;
            e.udf = u;
            out.push_back(std::move(e));
        }
        return true;
    }
    std::vector<IsoEntry> items;
    if (!iso_->list_dir(path, items)) return false;
    out.reserve(items.size());
    for (const IsoEntry& it : items) {
        OpticalEntry e;
        e.name = it.name;
        e.size = it.size;
        e.is_dir = it.is_dir;
        e.is_udf = false;
        e.iso = it;
        out.push_back(std::move(e));
    }
    return true;
}

bool OpticalVolume::find_entry(const std::string& path, OpticalEntry& out) {
    if (!mounted_) return false;
    if (is_udf_) {
        UdfEntry u;
        if (!udf_->find_entry(path, u)) return false;
        out = {};
        out.name = u.name;
        out.size = u.size;
        out.is_dir = u.is_dir;
        out.is_udf = true;
        out.udf = u;
        return true;
    }
    IsoEntry it;
    if (!iso_->find_entry(path, it)) return false;
    out = {};
    out.name = it.name;
    out.size = it.size;
    out.is_dir = it.is_dir;
    out.is_udf = false;
    out.iso = it;
    return true;
}

bool OpticalVolume::where(const OpticalEntry& entry, std::vector<DiscExtent>& out, std::vector<u8>& contents) {
    if (!mounted_ || entry.is_dir) return false;
    if (entry.is_udf) return udf_->where(entry.udf, out, contents);
    out = entry.iso.extents;
    for (DiscExtent& e : out) e.at *= sector_size_;
    return true;
}

bool OpticalVolume::read_file(const OpticalEntry& entry, u64 offset, u32 len, void* out, u32& out_read) {
    out_read = 0;
    if (!mounted_ || entry.is_dir) return false;
    if (entry.is_udf) return udf_->read_file(entry.udf, offset, len, out, out_read);
    return iso_->read_file(entry.iso, offset, len, out, out_read);
}

}  // namespace pn::optical
