// The phone's cameras: devices that Windows' media programs find, and behind them the memory in which our media source
// (driver/camera) and the one who brings the pictures meet (driver/common/camera.hpp).
#pragma once
#include <string>

#include "../nt.hpp"

namespace pn {

struct File;

namespace camera_source {  // our media source, which mfcore.dll loads for a device that names it
constexpr char16_t kFile[] = u"pntcamera.dll";
constexpr char16_t kClass[] = u"{2F6A7C1D-8E43-4B52-A0D9-61C35E7B9F24}";
}  // namespace camera_source

// The registry that belongs to the devices: when the registry is made, and once more in a session's first process, over what
// the journal has.
void camera_registry();
// \Device\DeviceApi\CMApi, the key of an interface: its path in the registry, empty if there is none.
std::u16string interface_key(const std::u16string& interface);

NTSTATUS camera_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);  // \Device\PntCamera

// In the session's host. The app says, each line as often as there is something new:
//   C <cameras>{; <1 if on the screen's side> <turn> <width>x<height> ...}   the one on the back and the one at the front, the largest size first
//   Q <0|1|2>                 whether the user allows it: not asked yet, yes; 2 is the answer no to "c ask"
//   O <0|90|180|270>          by how much the phone is turned clockwise from upright
//   S <stream> <state>        how it goes with the stream: camera::State
// and hears (tell_camera() in win32k/host.cpp):
//   c <stream> <0 back, 1 front> <width> <height> <rate>    pictures are wanted, with the first one the memory; stream 0: none are
//   c ask                                          the user is to be asked
void camera_host_init();
bool camera_line(const std::string& line);  // false: not such a line
struct CameraTold {  // to one display
    bool memory = false;
    u32 stream = 0, asked = 0;
};
bool camera_news(CameraTold& told, std::string& line);  // false: nothing new

}  // namespace pn
