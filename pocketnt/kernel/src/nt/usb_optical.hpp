// User-space USB Mass Storage Bulk-Only Transport (BOT) and SCSI/MMC optical drive commands.
// Operates on a file descriptor obtained from Android's UsbManager (UsbOptical.java) without root.
#pragma once
#include <cstdint>
#include <string>

#include "../nt.hpp"

namespace pn::optical {

constexpr u32 kSectorSize = 2048;

// A piece of a file on the disc.
struct DiscExtent {
    u64 at, length;  // bytes from the start of the disc; kZeros: nothing was recorded, it reads as zeros
};
constexpr u64 kZeros = ~u64{0};

// Abstract block reader so ISO9660/UDF parsing can be tested against files or USB optical drives alike.
class BlockDevice {
public:
    virtual ~BlockDevice() = default;
    virtual u32 block_size() const = 0;
    virtual u64 block_count() const = 0;
    virtual bool read_blocks(u64 lba, u32 count, void* out) = 0;
};

// Reads bytes from anywhere on the disc: the blocks of a file system need not have the size of the device's.
bool read_bytes(BlockDevice& dev, u64 at, u32 len, void* out);

struct InquiryInfo {
    u8 peripheral_type = 0;  // 0x05 == CD/DVD/BD MMC device
    bool removable = false;
    std::string vendor;
    std::string product;
    std::string revision;
};

struct SenseInfo {
    u8 sense_key = 0;
    u8 asc = 0;
    u8 ascq = 0;
};

// Windows optical drive IOCTL constants for wiring into \Device\CdRom0.
constexpr u32 IOCTL_CDROM_CHECK_VERIFY = 0x00024800;
constexpr u32 IOCTL_CDROM_GET_DRIVE_GEOMETRY = 0x0002404C;
constexpr u32 IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
constexpr u32 DRIVE_CDROM = 5;

class UsbBotDrive final : public BlockDevice {
public:
    UsbBotDrive(int usb_fd, u8 ep_in, u8 ep_out, u8 lun = 0);

    bool valid() const { return fd_ >= 0; }
    u32 block_size() const override { return block_size_; }
    u64 block_count() const override { return block_count_; }

    bool test_unit_ready();
    bool request_sense(SenseInfo& out);
    bool inquiry(InquiryInfo& out);
    bool read_capacity_10();
    bool read_10(u32 lba, u16 count, void* out);
    bool read_12(u32 lba, u32 count, void* out);
    bool read_blocks(u64 lba, u32 count, void* out) override;

private:
    bool scsi_command(const u8* cdb, u8 cdb_len, void* data, u32 data_len, bool data_in, u32 timeout_ms = 5000);
    bool bulk_transfer(u8 ep, void* buf, u32 len, u32 timeout_ms, u32& transferred);

    int fd_ = -1;
    u8 ep_in_ = 0;
    u8 ep_out_ = 0;
    u8 lun_ = 0;
    u32 next_tag_ = 1;
    u32 block_size_ = kSectorSize;
    u64 block_count_ = 0;
};

}  // namespace pn::optical
