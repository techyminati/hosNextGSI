#pragma once
#include "../file.hpp"
#include "../fs.hpp"

namespace pn {

// Which part of the disk an open file is (File::part). A plain file or directory is none.
enum class DiskPart : u8 {
    File,
    Volume,      // the volume itself: \\.\C:
    MountPoint,  // the directory that a volume is mounted in, opened as what it is and not as the volume's root
};

// Requests to the disk (no volume), or to a volume.
NTSTATUS disk_ioctl(const Volume* v, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
// File system requests to a volume. INVALID_DEVICE_REQUEST: not one of those.
NTSTATUS volume_fsctl(u32 code, u64 out, u32 out_len, u64& info);
// What the mount point of v holds: a REPARSE_DATA_BUFFER.
constexpr u32 IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003;
NTSTATUS mount_point_data(const Volume& v, u64 out, u32 out_len, u64& info);

}  // namespace pn
