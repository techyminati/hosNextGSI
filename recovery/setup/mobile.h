// SPDX-License-Identifier: GPL-3.0-or-later
// Windows 10 Mobile, from a windows.w10p that the user has copied to the phone. It is not
// downloaded: Microsoft has no server for it.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

// The name it is to have in the download folder.
inline constexpr char kPackName[] = "windows.w10p";

// Whether a file ends as a whole pack does: 56 bytes, of which the first number is where the index
// begins and the last eight are the format's name (windroid/crates/w10m-pack/src/index.rs).
inline bool whole_pack(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    unsigned char tail[56];
    const bool read = fseeko(f, -off_t(sizeof tail), SEEK_END) == 0 &&
                      std::fread(tail, 1, sizeof tail, f) == sizeof tail;
    const off_t size = read ? ftello(f) : 0;
    std::fclose(f);
    if (!read || std::memcmp(tail + 48, "W10MPAK1", 8) != 0) return false;
    uint64_t index = 0;
    for (int i = 7; i >= 0; i--) index = index << 8 | tail[i];
    return index <= static_cast<uint64_t>(size) - sizeof tail;
}
