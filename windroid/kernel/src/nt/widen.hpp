#pragma once
// Requests of 32-bit programs to a driver. wow64.dll hands their buffers over as they are, and a driver of Windows knows
// both forms, as addresses, handles and sizes have 4 bytes in one and 8 in the other. Here the driver sees the wide form.
#include <cstring>

#include "../nt.hpp"

namespace pn {

class Widened {
public:
    // `fields` names them in their order: 'u' 4 bytes in both forms, 'p' an address, a handle or a size, '|' the end of a
    // structure inside, which in the wide form ends at a multiple of 8. What comes after them is copied.
    Widened(u64 in, u32 in_len, const char* fields) {
        u32 from = 0;
        for (const char* f = fields; *f; ++f) {
            if (*f != 'u') size_ = (size_ + 7) & ~7u;
            if (*f == '|') continue;
            const u32 wide = *f == 'p' ? 8 : 4;
            if (from + 4 > in_len || size_ + wide > sizeof block_) {
                size_ = 0;
                return;
            }
            std::memcpy(block_ + size_, gp<void>(in + from), 4);
            from += 4, size_ += wide;
        }
        size_ = (size_ + 7) & ~7u;
        const u32 rest = in_len - from;
        if (size_ + rest > sizeof block_) {
            size_ = 0;
            return;
        }
        std::memcpy(block_ + size_, gp<void>(in + from), rest);
        size_ += rest;
    }
    explicit operator bool() const { return size_ != 0; }  // false: the request is too short, or too long
    u64 at() const { return reinterpret_cast<u64>(block_); }
    u32 size() const { return size_; }

private:
    alignas(8) u8 block_[0x100] = {};
    u32 size_ = 0;
};

// An address or a handle in memory of the program: 4 bytes or 8.
inline u64 read_word(u64 at, bool narrow) { return narrow ? *gp<u32>(at) : *gp<u64>(at); }
inline void write_word(u64 at, u64 v, bool narrow) { narrow ? void(*gp<u32>(at) = static_cast<u32>(v)) : void(*gp<u64>(at) = v); }

}  // namespace pn
