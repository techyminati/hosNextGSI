// SPDX-License-Identifier: GPL-3.0-or-later
// The two Windows winGSI runs. Windows 11 is one version, in the languages PocketNT offers (its
// WindowsImage.java, with the download sizes). The names are in English: the UI's font has
// no other script for several of them. Windows 10 Mobile is the one version WinDroid's kernel is
// made for, and comes from a file of the user's.
#pragma once

#include <string>

namespace wingsi {

constexpr const char* kWindowsName = "Windows 11 Pro 26H2";
constexpr const char* kWindowsBuild = "26300.10251";
// What an install needs free, the download included.
constexpr long long kNeeded = 14000000000;

constexpr const char* kMobileName = "Windows 10 Mobile";
constexpr const char* kMobileBuild = "10.0.15254";
// 2.6 GB unpacked, its file, which stays until the first start is over, and room for that start. The
// unpacker looks again, to the megabyte.
constexpr long long kMobileNeeded = 4000000000;
// The file, in the download folder of /data/wingsi (recovery/setup/mobile.h), and where the setup
// moves it: it stays there until the first start is over.
constexpr const char* kMobileFile = "windows.w10p";
constexpr const char* kMobileKept = "mobile.w10p";

// persist.wingsi.system says which one starts: "mobile", or anything else for Windows 11.
enum class System { kDesktop, kMobile };

struct Language {
    // wingsi-setup -target takes it, and persist.wingsi.language keeps it.
    const char* key;
    const char* name;
    long long download;  // bytes
};

// English first: it is what is taken when no key is known.
constexpr Language kLanguages[] = {
        {"en-us", "English (United States)", 6439436127LL},
        {"zh-cn", "Chinese (Simplified)", 6661209114LL},
        {"cs-cz", "Czech", 6340174013LL},
        {"de-de", "German", 6469342677LL},
        {"es-es", "Spanish (Spain)", 6472373109LL},
        {"fr-fr", "French", 6489542634LL},
        {"it-it", "Italian", 6374838915LL},
        {"nl-nl", "Dutch", 6336109980LL},
        {"pl-pl", "Polish", 6369858361LL},
        {"pt-br", "Portuguese (Brazil)", 6418435708LL},
        {"ro-ro", "Romanian", 6292128484LL},
        {"tr-tr", "Turkish", 6351591531LL},
        {"ru-ru", "Russian", 6404653397LL},
        {"uk-ua", "Ukrainian", 6338432100LL},
        {"th-th", "Thai", 6351661769LL},
        {"ar-sa", "Arabic", 6404823326LL},
        {"ja-jp", "Japanese", 6563094951LL},
        {"ko-kr", "Korean", 6378238619LL},
        {"zh-tw", "Chinese (Traditional)", 6558194981LL},
};

inline const Language& languageFor(const std::string& key) {
    for (const auto& l : kLanguages) {
        if (key == l.key) return l;
    }
    return kLanguages[0];
}

}  // namespace wingsi
