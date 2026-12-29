// The phone's disk and the volumes on it, as drivers and the mount manager describe them.
//
// Nothing is stored on this disk: files are the host's. It exists because services find their volumes from it. storsvc
// looks for the disk with the id that Microsoft's image tools give a phone's main storage, in its partition table for
// a partition by name (MAINOS, EFIESP), and from there for the volume. So all answers come from one table, the volumes
// in fs.cpp, and agree with each other: layout, extents, device numbers, ids and names. Reading and writing sectors is
// refused, and so is everything that would change the disk.
#include "disk.hpp"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "../log.hpp"
#include "../syscall.hpp"

namespace pn {

namespace {

constexpr u8 kDiskId[16] = {0x40, 0x00, 0x42, 0xae, 0xdd, 0x13, 0xf2, 0x41, 0xae, 0x7f, 0x0d, 0xc3, 0x58, 0x54, 0xc8, 0xd7};
constexpr u8 kBasicData[16] = {0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7};
constexpr u32 kGpt = 1;                             // PARTITION_STYLE_GPT
constexpr u64 kNoDriveLetter = 0x8000000000000000;  // GPT_BASIC_DATA_ATTRIBUTE_NO_DRIVE_LETTER
constexpr u32 kFixedMedia = 12, kRemovableMedia = 11;
constexpr u32 kDeviceDisk = 7;                      // FILE_DEVICE_DISK
constexpr u32 kBusMmc = 0xD, kBusSd = 0xC;          // STORAGE_BUS_TYPE: soldered in, and a card

struct Geometry {  // DISK_GEOMETRY
    u64 cylinders;
    u32 media, tracks_per_cylinder, sectors_per_track, bytes_per_sector;
};

struct PartitionInfo {  // PARTITION_INFORMATION_EX
    u32 style, pad;
    u64 start, length;
    u32 number;
    u8 rewrite, service, pad1[2];
    u8 type[16], id[16];
    u64 attributes;
    char16_t name[36];
};
static_assert(sizeof(PartitionInfo) == 144);

struct Layout {  // DRIVE_LAYOUT_INFORMATION_EX, before the partitions
    u32 style, count;
    u8 id[16];
    u64 usable_start, usable_length;
    u32 max_partitions, pad;
};
static_assert(sizeof(Layout) == 48);

PartitionInfo partition_info(const Volume& v) {
    PartitionInfo p{};
    p.style = kGpt;
    p.start = v.start;
    p.length = v.size;
    p.number = v.number;
    std::memcpy(p.type, kBasicData, 16);
    std::memcpy(p.id, v.guid.data(), 16);
    p.attributes = v.letter ? 0 : kNoDriveLetter;
    v.label.copy(p.name, 35);
    return p;
}

// Copies as much of an answer as there is room for, if that is at least `least`.
NTSTATUS answer(const void* data, u32 size, u32 least, u64 out, u32 out_len, u64& info) {
    if (out_len < least) return st::BUFFER_TOO_SMALL;
    info = std::min(size, out_len);
    std::memcpy(gp<void>(out), data, info);
    return st::SUCCESS;
}
template <class T>
NTSTATUS answer(const T& data, u64 out, u32 out_len, u64& info) { return answer(&data, sizeof data, sizeof data, out, out_len, info); }

// IOCTL_STORAGE_QUERY_PROPERTY: {property, 0 to have it or 1 to ask whether there is one}
NTSTATUS property(bool removable, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    if (in_len < 8) return st::INVALID_PARAMETER;
    const u32 id = gp<u32>(in)[0];
    const bool exists = gp<u32>(in)[1] == 1;
    switch (id) {
    case 0: {  // StorageDeviceProperty: STORAGE_DEVICE_DESCRIPTOR, and the strings it points to
        if (exists) return st::SUCCESS;
        struct {
            u32 version = 0x28, size = sizeof *this;
            u8 type = 0, modifier = 0, removable = 0, queueing = 1;
            u32 vendor = 0x28, product = 0x30, revision = 0x38, serial = 0x3C;
            u32 bus = kBusMmc, raw = 0;
            u32 pad = 0;
            char text[28] = "PNT\0    Phone\0  1.0\0000001";
        } d;
        static_assert(offsetof(decltype(d), text) == 0x28);
        d.removable = removable;
        if (removable) d.bus = kBusSd;
        return answer(&d, sizeof d, 8, out, out_len, info);
    }
    case 6: {  // StorageAccessAlignmentProperty
        if (exists) return st::SUCCESS;
        const u32 d[7] = {0x1C, 0x1C, 0, 0, kSector, 4096, 0};
        return answer(d, sizeof d, 8, out, out_len, info);
    }
    case 7:    // StorageDeviceSeekPenaltyProperty: none, it is flash
    case 8: {  // StorageDeviceTrimProperty
        if (exists) return st::SUCCESS;
        const u32 d[3] = {12, 12, id == 8};
        return answer(d, sizeof d, 8, out, out_len, info);
    }
    }
    return st::NOT_SUPPORTED;
}

}  // namespace

NTSTATUS disk_ioctl(const Volume* v, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    const bool on_disk = !v || v->size, removable = v && v->removable;
    const u64 length = v ? v->size : disk_size();
    switch (code) {
    case 0x2D1400: return property(removable, in, in_len, out, out_len, info);
    case 0x2D0C14: {  // IOCTL_STORAGE_GET_HOTPLUG_INFO
        const struct { u32 size; u8 media_removable, media_hotplug, device_hotplug, cache_override; } h{8, removable, removable, removable, 0};
        return answer(h, out, out_len, info);
    }
    case 0x70024: return st::SUCCESS;  // IOCTL_DISK_IS_WRITABLE
    case 0x74800:                      // IOCTL_DISK_CHECK_VERIFY, IOCTL_STORAGE_CHECK_VERIFY and _CHECK_VERIFY2: there is a medium
    case 0x2D4800:
    case 0x2D0800: return st::SUCCESS;
    }
    if (on_disk) switch (code) {
    case 0x70000:      // IOCTL_DISK_GET_DRIVE_GEOMETRY
    case 0x700A0: {    // ..._EX: the size, and what the partition table is
        struct {
            Geometry g;
            u64 size;
            u32 table_size, style;
            u8 id[16];
        } d{{disk_size() / (255 * 63 * kSector), removable ? kRemovableMedia : kFixedMedia, 255, 63, kSector}, disk_size(), 24, kGpt, {}};
        std::memcpy(d.id, kDiskId, 16);
        return code == 0x70000 ? answer(d.g, out, out_len, info) : answer(&d, sizeof d, 32, out, out_len, info);
    }
    case 0x7405C: return answer(length, out, out_len, info);  // IOCTL_DISK_GET_LENGTH_INFO
    case 0x2D1080: {  // IOCTL_STORAGE_GET_DEVICE_NUMBER: {type, disk, partition}
        const u32 n[3] = {kDeviceDisk, 0, v ? v->number : 0};
        return answer(n, out, out_len, info);
    }
    case 0x70050: {  // IOCTL_DISK_GET_DRIVE_LAYOUT_EX, of the disk a volume is on, too
        std::vector<PartitionInfo> parts;
        for (auto& p : volumes())
            if (p.size) parts.push_back(partition_info(p));
        const u64 first = parts.front().start;
        Layout l{kGpt, static_cast<u32>(parts.size()), {}, first, disk_size() - 2 * first, 128, 0};
        std::memcpy(l.id, kDiskId, 16);
        const u32 need = static_cast<u32>(sizeof l + parts.size() * sizeof parts[0]);
        if (out_len < need) return st::BUFFER_TOO_SMALL;
        std::memcpy(gp<void>(out), &l, sizeof l);
        std::memcpy(gp<void>(out + sizeof l), parts.data(), need - sizeof l);
        info = need;
        return st::SUCCESS;
    }
    case 0x70048: {  // IOCTL_DISK_GET_PARTITION_INFO_EX; the whole disk counts as partition 0
        PartitionInfo p{};
        if (v) p = partition_info(*v);
        else p.style = kGpt, p.length = length;
        return answer(p, out, out_len, info);
    }
    }
    if (v) switch (code) {
    case 0x4D0000:    // IOCTL_MOUNTDEV_QUERY_UNIQUE_ID: {u16 bytes, id}
    case 0x4D0008: {  // ..._DEVICE_NAME: {u16 bytes, name}
        std::string data;
        if (code == 0x4D0000) {
            const auto& id = v->guid;
            data = "DMIO:ID:" + std::string(id.begin(), id.end());
        } else {
            const std::u16string name = v->device();
            data.assign(reinterpret_cast<const char*>(name.data()), name.size() * 2);
        }
        if (out_len < 4) return st::INVALID_PARAMETER;
        *gp<u16>(out) = static_cast<u16>(data.size());
        info = 4;
        if (out_len < data.size() + 2) return st::BUFFER_OVERFLOW;
        std::memcpy(gp<void>(out + 2), data.data(), data.size());
        info = data.size() + 2;
        return st::SUCCESS;
    }
    case 0x4D0018: return answer(v->guid, out, out_len, info);  // IOCTL_MOUNTDEV_QUERY_STABLE_GUID
    case 0x560010: return st::UNSUCCESSFUL;                       // IOCTL_VOLUME_IS_OFFLINE
    case 0x56C008: return st::SUCCESS;                            // IOCTL_VOLUME_ONLINE
    case 0x560048: return answer(u8{0}, out, out_len, info);      // IOCTL_VOLUME_IS_DYNAMIC
    }
    if (v && v->size) switch (code) {
    case 0x560000: {  // IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: {count, {disk, start, length}...}
        const u64 e[4] = {1, 0, v->start, v->size};
        return answer(e, out, out_len, info);
    }
    case 0x560028: return st::SUCCESS;  // IOCTL_VOLUME_IS_PARTITION
    case 0x560038: return answer(partition_info(*v).attributes, out, out_len, info);  // IOCTL_VOLUME_GET_GPT_ATTRIBUTES
    }
    PN_REFUSED("[disk] request 0x%x to %s not supported", code, v ? narrow(v->device()).c_str() : "the disk");
    return st::INVALID_DEVICE_REQUEST;
}

NTSTATUS volume_fsctl(u32 code, u64 out, u32 out_len, u64& info) {
    switch (code) {
    case 0x90028: return st::SUCCESS;                                    // FSCTL_IS_VOLUME_MOUNTED
    case 0x90078: return answer(u32{0}, out, out_len, info);             // FSCTL_IS_VOLUME_DIRTY
    case 0x9001C: return st::SUCCESS;                                    // FSCTL_UNLOCK_VOLUME
    case 0x90018:                                                        // FSCTL_LOCK_VOLUME, _DISMOUNT_VOLUME: files are open
    case 0x90020: return st::ACCESS_DENIED;
    }
    return st::INVALID_DEVICE_REQUEST;
}

NTSTATUS mount_point_data(const Volume& v, u64 out, u32 out_len, u64& info) {
    // {tag, u16 bytes that follow, 0, {offset, bytes} of the target and of the name to show, both ended by a zero}
    const std::u16string target = u"\\??\\" + v.name() + u"\\";
    const u16 bytes = static_cast<u16>(target.size() * 2);
    const u32 need = 16 + bytes + 4;
    if (out_len < 8) return st::BUFFER_TOO_SMALL;
    std::vector<u8> d(need);
    *reinterpret_cast<u32*>(&d[0]) = IO_REPARSE_TAG_MOUNT_POINT;
    *reinterpret_cast<u16*>(&d[4]) = static_cast<u16>(need - 8);
    *reinterpret_cast<u16*>(&d[10]) = bytes;
    *reinterpret_cast<u16*>(&d[12]) = bytes + 2;
    std::memcpy(&d[16], target.data(), bytes);
    info = std::min(need, out_len);
    std::memcpy(gp<void>(out), d.data(), info);
    return info < need ? st::BUFFER_OVERFLOW : st::SUCCESS;
}

}  // namespace pn
