// SPDX-License-Identifier: AGPL-3.0-only
// Where a package comes from: a file, or HUAWEI's server. Both can be read from any place.
// From Droidmony's Firmware.kt.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace hosnext {

class Stream {
public:
    virtual ~Stream() = default;
    // At least one byte, or 0 at the end. A source that fails ends the program.
    virtual size_t read(uint8_t* to, size_t n) = 0;
    void full(uint8_t* to, size_t n);  // exactly n bytes
};

class Source {
public:
    virtual ~Source() = default;
    virtual std::unique_ptr<Stream> open(uint64_t at) = 0;
    std::string bytes(uint64_t at, size_t n);
    uint64_t size = 0;
};

std::unique_ptr<Source> fileSource(const std::string& path);
// Only over https, only from HUAWEI's servers.
std::unique_ptr<Source> netSource(const std::string& url);

}  // namespace hosnext
