// SPDX-License-Identifier: AGPL-3.0-only
// HUAWEI's update packages and the archives in them. From Droidmony's Firmware.kt.
#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "download.h"

namespace hosnext {

// What a package says about itself, and where its big file lies.
struct Pack {
    std::string models, code;
    uint64_t at = 0, packed = 0, size = 0;
};

// Reads the table at the end of the zip.
Pack look(Source& s);

struct Part {
    std::string name;
    uint64_t at, size;
    std::string sha;
};
// The list at the head of update.bin.
std::vector<Part> parts(const std::string& head, uint64_t whole);

// Goes through the package once and hands over each wanted image as a file in dir, checked against
// the sum in the package. `take` gets the file and has to delete it.
void unpack(Source& s, const Pack& p, const std::string& dir,
            const std::function<void(uint64_t)>& progress,
            const std::function<void(const std::string&, const std::string&)>& take);

// The recovery's own small system: a head of 2 KB, then a packed cpio archive.
void ramdisk(const std::string& image, const std::string& root);

}  // namespace hosnext
