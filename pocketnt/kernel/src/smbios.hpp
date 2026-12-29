// A raw SMBIOS table (the 'RSMB' firmware table provider), built from what Android exposes.
// Windows utilities read vendor, product, processor, memory and the ARM64 ID registers from it.
#pragma once
#include <vector>

#include "nt.hpp"

namespace pn {

// RawSMBIOSData header (8 bytes) followed by the SMBIOS structures.
std::vector<u8> smbios_table();

}  // namespace pn
