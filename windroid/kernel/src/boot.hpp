#pragma once
#include <atomic>
#include <memory>
#include <string>
#include <vector>

#include "image.hpp"
#include "spawn.hpp"

namespace pn {

struct BootConfig {
    bool console_windows = false;  // console programs without a terminal get a window, from conhost.exe
    std::u16string cwd;  // if empty: the user's profile, or System32 when a phone boots
    u32 acp = 936, oemcp = 936;  // code pages of the installed Windows language
    u32 lcid = 0x804;
    u32 build = 0;  // of the installed Windows, from its ntdll.dll
    u32 cpus = 1;
    i32 screen_w = 1280, screen_h = 800;  // the display win32k draws on
    // --boot: the phone starts as it does by itself. wininit.exe runs, the registry's own list of services counts, and
    // nobody waits for services on a program's behalf.
    bool phone_boot = false;
};
extern BootConfig g_config;

// Windows 10 Mobile, whose last build this is. Besides older layouts it has a window manager of its own in each
// program (win32k/minuser.cpp), a security manager (nt/secmgr.cpp) and services that the desktop does without.
inline bool windows_mobile() { return g_config.build <= 15254; }

// Maps ntdll and the program, builds the PEB, TEB and parameters, and runs the first thread.
[[noreturn]] void boot(const BootSpec& spec);
// Joins arguments into a command line, quoting as the C runtime parses it.
std::u16string command_line(const std::vector<std::u16string>& argv);

// ACTIVATION_CONTEXT_DATA with the common controls, and the assemblies next to the program its manifest
// names (sxs.cpp).
std::vector<u8> default_activation_context(const std::u16string& program, u64 base);

std::shared_ptr<Section> open_image_section(const std::u16string& nt_path, NTSTATUS& status);
u64 system_time_100ns();
u64 interrupt_time_100ns();
// In the session's host: keeps the time that programs read from memory. busy: something is going on.
[[noreturn]] void keep_time(const std::atomic<bool>& busy);

}  // namespace pn
