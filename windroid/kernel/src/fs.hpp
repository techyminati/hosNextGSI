// NT path names and the host file system.
//
// The phone has one disk. Its partitions are the volumes DPP, EFIESP, MainOS, MMOS and Data; MainOS is drive C:, the
// Windows root directory, and the others are mounted in directories of it (C:\Data). More may be given with --drive.
// NT paths such as \??\C:\Windows, \SystemRoot\System32 and \Device\HarddiskVolume1\... all resolve here, and none leads
// to any other place on the host: there a program would be past the rights of files, and in the kernel's own files. For
// development, --host-drive makes the host's "/" drive Z:, and then everything can be reached.
// What the disk and the volumes answer when they are asked is in nt/disk.cpp.
// Lookups are case-insensitive, like NTFS, even though the host file system is not.
#pragma once
#include <array>
#include <string>
#include <vector>

#include "nt.hpp"

namespace pn {

void fs_init(const std::string& root, bool host_drive);
const std::string& fs_root();

struct Volume {
    char16_t letter;       // 0: it has none
    u32 number;            // of \Device\HarddiskVolume, and the end of the volume's name; on the disk also the partition's
    std::string host;      // its directory, without a slash at the end
    std::u16string label;  // on the disk also the partition's name
    bool removable;        // no recycle bin on it
    bool listed;           // among the drives; the others can be used all the same
    std::u16string mount;  // where programs see it: C: or C:\Data
    std::array<u8, 16> guid;  // in its name; on the disk also the partition's
    u64 start = 0, size = 0;  // its place on the disk, in bytes; no size: it is not on the disk

    std::u16string device() const;
    std::u16string name() const;           // Volume{...}
    std::u16string interface_name() const;  // as Plug and Play calls it: STORAGE#Volume#...
    // What stands for it under \??\, all links to the device: the drive or the name first.
    std::vector<std::u16string> links() const;
    u32 serial() const { return 0x504E5430 + number; }
};
const std::vector<Volume>& volumes();
constexpr u64 kSector = 512;
constexpr char16_t kDiskInterface[] = u"SD#Disk&Ven_PNT&Prod_Phone#0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
u64 disk_size();
// LETTER=DIRECTORY, or LETTER=DIRECTORY=LABEL. The first one takes the place of Z: in the list of drives.
bool add_drive(const std::string& spec);
const Volume* volume_of(const std::string& host);
// The volume mounted in this directory, or null. A drive's root is not one.
const Volume* mounted_at(const std::string& host);
// \Device\HarddiskVolume3\... of C:\... or \??\C:\..., anything else as it is.
std::u16string device_path(const std::u16string& path);

enum class PathKind { File, Device, Unknown };

struct ResolvedPath {
    std::string host;       // host path; final component may not exist yet
    bool exists = false;
    bool parent_exists = false;
    std::u16string device;  // set for devices such as \Device\Null, CONOUT$
    bool mount_point = false;        // the path leads to the directory another volume is mounted in
    const Volume* volume = nullptr;  // the path is a volume's name with nothing after it: the volume, not its root directory
};

// Resolves an NT path. Returns OBJECT_PATH_SYNTAX_BAD / OBJECT_PATH_NOT_FOUND on failure.
NTSTATUS resolve_nt_path(const std::u16string& nt, ResolvedPath& out);
// The host path of a file or folder on drive C:, as "\\Windows\\system.ini". Windows gives folders the spelling it likes
// (AppRepository\PACKAGES), so the kernel itself must not put such a path together either.
// If a folder on the way is missing, it is the path of that one.
std::string path_on_c(const std::u16string& path);
// Makes a folder on drive C: with those above it, as far as they are missing.
void make_folder_on_c(const std::u16string& path);
// "C:\\Windows\\System32\\x.dll" form of a host path, empty if outside any drive.
std::u16string host_to_dos(const std::string& host);
// The path within its volume, "\\System32\\x.dll" or "\\", empty if it is outside any.
std::u16string path_in_volume(const std::string& host);
// \??\C:\... form of a DOS path.
inline std::u16string dos_to_nt(const std::u16string& dos) { return u"\\??\\" + dos; }

}  // namespace pn
