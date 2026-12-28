#include "usb_optical.hpp"

#include <linux/usbdevice_fs.h>
#include <sys/ioctl.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <vector>

namespace pn::optical {

namespace {

constexpr u32 kCbwSignature = 0x43425355u;  // "USBC"
constexpr u32 kCswSignature = 0x53425355u;  // "USBS"
constexpr u8 kDirIn = 0x80;

#pragma pack(push, 1)
struct Cbw {
    u32 signature;
    u32 tag;
    u32 transfer_len;
    u8 flags;
    u8 lun;
    u8 cb_len;
    u8 cb[16];
};
struct Csw {
    u32 signature;
    u32 tag;
    u32 data_residue;
    u8 status;
};
#pragma pack(pop)

static_assert(sizeof(Cbw) == 31, "USB BOT CBW must be 31 bytes");
static_assert(sizeof(Csw) == 13, "USB BOT CSW must be 13 bytes");

u32 read_be32(const u8* p) {
    return (u32(p[0]) << 24) | (u32(p[1]) << 16) | (u32(p[2]) << 8) | u32(p[3]);
}

void write_be32(u8* p, u32 v) {
    p[0] = static_cast<u8>(v >> 24);
    p[1] = static_cast<u8>(v >> 16);
    p[2] = static_cast<u8>(v >> 8);
    p[3] = static_cast<u8>(v);
}

void write_be16(u8* p, u16 v) {
    p[0] = static_cast<u8>(v >> 8);
    p[1] = static_cast<u8>(v);
}

std::string trim_ascii(const u8* p, size_t n) {
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\0')) --n;
    return std::string(reinterpret_cast<const char*>(p), n);
}

}  // namespace

bool read_bytes(BlockDevice& dev, u64 at, u32 len, void* out) {
    const u32 block = dev.block_size();
    if (!block || !out) return false;
    u8* dst = static_cast<u8*>(out);
    std::vector<u8> part;
    while (len > 0) {
        const u32 skip = static_cast<u32>(at % block);
        u32 n;
        if (skip == 0 && len >= block) {
            n = len - len % block;
            if (!dev.read_blocks(at / block, n / block, dst)) return false;
        } else {
            n = std::min(len, block - skip);
            part.resize(block);
            if (!dev.read_blocks(at / block, 1, part.data())) return false;
            std::memcpy(dst, part.data() + skip, n);
        }
        dst += n;
        at += n;
        len -= n;
    }
    return true;
}

UsbBotDrive::UsbBotDrive(int usb_fd, u8 ep_in, u8 ep_out, u8 lun)
    : fd_(usb_fd), ep_in_(ep_in), ep_out_(ep_out), lun_(lun) {}

bool UsbBotDrive::bulk_transfer(u8 ep, void* buf, u32 len, u32 timeout_ms, u32& transferred) {
    transferred = 0;
    if (fd_ < 0) return false;
    usbdevfs_bulktransfer bt{};
    bt.ep = ep;
    bt.len = len;
    bt.timeout = timeout_ms;
    bt.data = buf;
    int rc;
    do {
        rc = ::ioctl(fd_, USBDEVFS_BULK, &bt);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) return false;
    transferred = static_cast<u32>(rc);
    return true;
}

bool UsbBotDrive::scsi_command(const u8* cdb, u8 cdb_len, void* data, u32 data_len, bool data_in, u32 timeout_ms) {
    if (fd_ < 0 || !cdb || cdb_len == 0 || cdb_len > 16) return false;
    const u32 tag = next_tag_++;
    if (!next_tag_) next_tag_ = 1;

    Cbw cbw{};
    cbw.signature = kCbwSignature;
    cbw.tag = tag;
    cbw.transfer_len = data_len;
    cbw.flags = data_in ? kDirIn : 0;
    cbw.lun = lun_ & 0x0F;
    cbw.cb_len = cdb_len;
    std::memcpy(cbw.cb, cdb, cdb_len);

    u32 xfer = 0;
    if (!bulk_transfer(ep_out_, &cbw, sizeof cbw, timeout_ms, xfer) || xfer != sizeof cbw) return false;

    if (data && data_len > 0) {
        u8* p = static_cast<u8*>(data);
        u32 remaining = data_len;
        while (remaining > 0) {
            u32 chunk = std::min<u32>(remaining, 64u << 10);
            if (!bulk_transfer(data_in ? ep_in_ : ep_out_, p, chunk, timeout_ms, xfer)) return false;
            if (xfer == 0) break;
            p += xfer;
            remaining -= xfer;
            if (xfer < chunk) break;
        }
    }

    Csw csw{};
    if (!bulk_transfer(ep_in_, &csw, sizeof csw, timeout_ms, xfer) || xfer != sizeof csw) return false;
    return csw.signature == kCswSignature && csw.tag == tag && csw.status == 0;
}

bool UsbBotDrive::test_unit_ready() {
    const u8 cdb[6] = {0x00, 0, 0, 0, 0, 0};
    return scsi_command(cdb, sizeof cdb, nullptr, 0, true);
}

bool UsbBotDrive::request_sense(SenseInfo& out) {
    u8 cdb[6] = {0x03, 0, 0, 0, 18, 0};
    u8 buf[18] = {};
    if (!scsi_command(cdb, sizeof cdb, buf, sizeof buf, true)) return false;
    out.sense_key = buf[2] & 0x0F;
    out.asc = buf[12];
    out.ascq = buf[13];
    return true;
}

bool UsbBotDrive::inquiry(InquiryInfo& out) {
    u8 cdb[6] = {0x12, 0, 0, 0, 36, 0};
    u8 buf[36] = {};
    if (!scsi_command(cdb, sizeof cdb, buf, sizeof buf, true)) return false;
    out.peripheral_type = buf[0] & 0x1F;
    out.removable = (buf[1] & 0x80) != 0;
    out.vendor = trim_ascii(buf + 8, 8);
    out.product = trim_ascii(buf + 16, 16);
    out.revision = trim_ascii(buf + 32, 4);
    return true;
}

bool UsbBotDrive::read_capacity_10() {
    const u8 cdb[10] = {0x25};
    u8 buf[8] = {};
    if (!scsi_command(cdb, sizeof cdb, buf, sizeof buf, true)) return false;
    const u32 last_lba = read_be32(buf);
    const u32 blk_size = read_be32(buf + 4);
    if (blk_size == 0 || blk_size > (64u << 10)) return false;
    block_count_ = static_cast<u64>(last_lba) + 1;
    block_size_ = blk_size;
    return true;
}

bool UsbBotDrive::read_10(u32 lba, u16 count, void* out) {
    if (!out || !count) return false;
    u8 cdb[10] = {0x28};
    write_be32(cdb + 2, lba);
    write_be16(cdb + 7, count);
    const u32 bytes = u32(count) * block_size_;
    return scsi_command(cdb, sizeof cdb, out, bytes, true, 15000);
}

bool UsbBotDrive::read_12(u32 lba, u32 count, void* out) {
    if (!out || !count) return false;
    u8 cdb[12] = {0xA8};
    write_be32(cdb + 2, lba);
    write_be32(cdb + 6, count);
    const u64 bytes = u64(count) * block_size_;
    if (bytes > 0xFFFFFFFFull) return false;
    return scsi_command(cdb, sizeof cdb, out, static_cast<u32>(bytes), true, 15000);
}

bool UsbBotDrive::read_blocks(u64 lba, u32 count, void* out) {
    if (!out || !count || lba > 0xFFFFFFFFull) return false;
    if (block_count_ && (lba >= block_count_ || count > block_count_ - lba)) return false;
    u8* dst = static_cast<u8*>(out);
    u32 left = count;
    u32 cur = static_cast<u32>(lba);
    while (left > 0) {
        u16 chunk = static_cast<u16>(std::min<u32>(left, 32));  // 64 KiB per transfer at 2048 B/sector
        if (!read_10(cur, chunk, dst)) return false;
        dst += u64(chunk) * block_size_;
        cur += chunk;
        left -= chunk;
    }
    return true;
}

}  // namespace pn::optical
