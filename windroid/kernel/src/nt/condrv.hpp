// The console driver (\Device\ConDrv) between programs and Windows' own console host (condrv.cpp).
#pragma once
#include <memory>
#include <string>

#include "../file.hpp"
#include "../syscall.hpp"

namespace pn {

NTSTATUS condrv_open(const std::u16string& path, u64 attrs, u32 access, u32 options, u64 ea, u32 ea_len, std::shared_ptr<File>& out);
NTSTATUS condrv_ioctl(Call& c, const std::shared_ptr<File>& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
NTSTATUS condrv_transfer(File& f, u64 buf, u32 len, bool write, u64& done);
bool condrv_attached();  // this process has such a console
// The first extended attribute of an open: its value, and its name. And whether one of that name is among all of them.
std::string first_attribute(u64 ea, u32 len, std::string& name);
bool has_attribute(u64 ea, u32 len, const char* name);

// Handles that go to other processes. The descriptor travels beside this.
std::string condrv_encode(const File& f);
void condrv_decode(File& f, const std::string& s);
std::shared_ptr<File> condrv_reference();  // the console of this process, for one that attaches to it

// nt/spawn.cpp: starts conhost.exe with this server object.
NTSTATUS start_console_host(const std::shared_ptr<File>& server);
// Has the process run its console control handlers. False if it is gone.
bool console_control(u64 pid, u32 event);
// The part of that in the process itself (ke.cpp calls it).
NTSTATUS run_control_handlers(u32 event);

}  // namespace pn
