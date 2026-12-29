// \Device\NativeWiFiP and its adapter: the Wi-Fi driver as WlanSvc knows it, over what Android tells of Wi-Fi.
#pragma once
#include <memory>
#include <string>

#include "../file.hpp"
#include "../syscall.hpp"

namespace pn {

std::shared_ptr<File> wifi_open(const std::u16string& device);  // null: not such a device
NTSTATUS wifi_ioctl(Call& c, const std::shared_ptr<File>& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len);
NTSTATUS wifi_read(Call& c, const std::shared_ptr<File>& f, u64 buf, u32 len);

// Whether Windows gets the Wi-Fi adapter: only if WlanSvc and pntwifi (driver/wifi) may start on its drive. Without them, as
// on a drive that was made before there was an adapter, Wcmsvc would hear of no connection while Android is in a Wi-Fi
// network, and programs would think that they are offline. The session's first program finds that out for all, once it
// has the registry (wifi_init).
bool has_wifi_adapter();
void wifi_init();

// For the session's host: the line W (phone.hpp). The caller has the user lock.
bool wifi_line(const char* text);

}  // namespace pn
