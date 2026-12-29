// The devices of NDIS (ndis.cpp).
#pragma once
#include <memory>
#include <string>

#include "../file.hpp"

namespace pn {

// Android shows this address to apps in place of that of the device; so does this adapter.
constexpr u8 kHiddenMac[6] = {2, 0, 0, 0, 0, 0};

// `device`: "NDIS" or the GUID of an adapter, in capitals. Null if it is neither.
std::shared_ptr<File> ndis_open(const std::u16string& device);
NTSTATUS ndis_ioctl(const File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);

// The adapters as devices, of the class Net.
void announce_adapters();
// A device's key below Control\Class, with what the installation of a driver leaves there. `driver`: the device's
// property of that name, "{class}\0000". Null if it is not one of these.
struct Object;
std::shared_ptr<Object> adapter_key(const std::u16string& driver);

}  // namespace pn
