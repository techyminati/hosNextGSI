// A drive opened as a whole (\\.\C:): the list of all its files and the journal of what changed, as NTFS keeps them. Programs
// that search by name and count what fills a disk ask for these instead of going through every folder.
#pragma once
#include <memory>
#include <string>

#include "../file.hpp"
#include "../syscall.hpp"

namespace pn {

struct Volume;

void journal_init(const std::string& root);
// The volume that was opened as a whole, not just its root directory. Not for the drive with a disc.
const Volume* whole_volume(const File& f);
// Both: INVALID_DEVICE_REQUEST for what they do not know. They complete the request themselves if it succeeds.
NTSTATUS volume_ioctl(Call& c, const std::shared_ptr<File>& f, const Volume& v);
NTSTATUS volume_fsctl(Call& c, const std::shared_ptr<File>& f, const Volume& v);
// FSCTL_READ_FILE_USN_DATA, of any file.
NTSTATUS file_usn(Call& c, const std::shared_ptr<File>& f);

// Of the disk that Windows is on: 16 digits, the same as long as it is installed.
std::string disk_serial();

// What happened to a file, for the journal. Costs nothing while no program asked for one.
enum Reason : u32 { kDataChanged = 0x1, kCreated = 0x100, kDeleted = 0x200, kOldName = 0x1000, kNewName = 0x2000 };
void journal(const std::string& host, u32 reason);

}  // namespace pn
