// Minimal virtual no-SIM RIL device (\Device\PntRil) so CellularAPI.dll / PhoneSvc creates a no-SIM cellular line
// and the Windows 10 Mobile Phone app (CallsApp.exe) opens cleanly without a hardware modem.
#pragma once
#include <memory>
#include <string>

#include "../file.hpp"
#include "../syscall.hpp"

namespace pn {

std::shared_ptr<File> ril_open(const std::u16string& device);
NTSTATUS ril_read(Call& c, const std::shared_ptr<File>& f, u64 buf, u32 len);
NTSTATUS ril_write(Call& c, const std::shared_ptr<File>& f, u64 buf, u32 len);

}  // namespace pn
