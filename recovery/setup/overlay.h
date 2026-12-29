// SPDX-License-Identifier: AGPL-3.0-only
// Droidmony's own files laid over the firmware's, and the changes to the firmware's.
// From Droidmony's Firmware.kt.
#pragma once

#include <string>

namespace hosnext {

// msh.bin, which is a packed tar archive, held in memory.
class Archive;
const Archive& archive(const std::string& path);

// Lays what the archive has below `top` over a folder.
void lay(const Archive& a, const std::string& top, const std::string& root);

// Puts the runtime's files into a container and changes those of the firmware that need it: when
// it is made (`first`) and again whenever msh.bin is another.
void overlay(const std::string& dir, const std::string& kind, const Archive& mine, bool first);

// Everything after the images are laid out below dir/root, once.
void adjust(const std::string& dir, const std::string& kind, const Archive& mine);

}  // namespace hosnext
