#pragma once
// Code page conversion from the Windows NLS tables (System32\C_<cp>.NLS), plus UTF-8.
#include <string>

#include "nt.hpp"

namespace pn {

std::u16string cp_to_utf16(u32 cp, const std::string& bytes);
std::string cp_from_utf16(u32 cp, const std::u16string& text);
// Length in bytes of the character starting at s[0] in code page cp (1 or 2; UTF-8 up to 4).
size_t cp_char_len(u32 cp, const unsigned char* s, size_t avail);

// A language Windows is installed in.
struct Language {
    const char16_t* name;  // of its directories
    u16 lcid;
    u16 acp, oemcp;
    const char16_t* ui_font = u"Segoe UI";  // of the old "System" font
    const char* fallback = "msyh.ttc";      // the font for characters the others do not have
};
// The one System32 has the resources of; English besides another does not count.
const Language& installed_language();

}  // namespace pn
