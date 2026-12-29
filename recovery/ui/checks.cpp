// SPDX-License-Identifier: GPL-3.0-or-later
// Derived from iDroid (https://github.com/tiann/idroid); changed 2026-12.
#include "checks.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>

#include <android-base/file.h>

#include "windows.h"

namespace hosnext {
namespace {

long long downloadedBytes(const std::string& data) {
    long long total = 0;
    std::error_code e;
    for (std::filesystem::directory_iterator i(data + "/download", e), end; !e && i != end;
         i.increment(e)) {
        struct stat st;
        if (stat(i->path().c_str(), &st) == 0) total += st.st_blocks * 512LL;
    }
    return total;
}

// Whether the vendor declares Vulkan 1.3, as the feature PackageManager reads.
bool vulkan13() {
    constexpr long kVulkan13 = (1 << 22) | (3 << 12);
    for (const char* dir : {"/vendor/etc/permissions", "/odm/etc/permissions"}) {
        std::error_code e;
        for (std::filesystem::directory_iterator i(dir, e), end; !e && i != end; i.increment(e)) {
            std::string xml;
            if (!android::base::ReadFileToString(i->path().string(), &xml)) continue;
            size_t at = xml.find("\"android.hardware.vulkan.version\"");
            if (at == std::string::npos) continue;
            const size_t end_of = xml.find('>', at);
            at = xml.find("version=\"", at + 33);
            if (at != std::string::npos && at < end_of &&
                strtol(xml.c_str() + at + 9, nullptr, 0) >= kVulkan13) {
                return true;
            }
        }
    }
    return false;
}

}  // namespace

long long availableFor(const std::string& data) {
    std::error_code e;
    const auto space = std::filesystem::space(data, e);
    return e ? 0 : static_cast<long long>(space.available) + downloadedBytes(data);
}

std::vector<Check> phoneChecks(const std::string& data) {
    std::vector<Check> checks;

#if defined(__aarch64__)
    checks.push_back({"Processor", "64-bit ARM", Level::kOk, ""});
#else
    checks.push_back({"Processor", "Not a 64-bit ARM processor", Level::kFail, ""});
#endif

    // Windows's programs are laid out for 4 KB pages.
    const long page = sysconf(_SC_PAGESIZE);
    checks.push_back({"Page Size", std::to_string(page / 1024) + " KB" +
                                           (page == 4096 ? "" : ", Windows needs 4 KB"),
                      page == 4096 ? Level::kOk : Level::kFail, ""});

    // Storage, for an install.
    std::error_code e;
    const auto space = std::filesystem::space(data, e);
    if (!e) {
        char text[64];
        snprintf(text, sizeof(text), "%.0f GB free", space.available / 1e9);
        // An unfinished install takes room that hosnext-setup frees, and it checks again.
        const bool enough =
                access((data + "/rootfs/Windows/System32/ntdll.dll").c_str(), F_OK) == 0 ||
                access((data + "/rootfs.new").c_str(), F_OK) == 0 ||
                access((data + "/rootfs.old").c_str(), F_OK) == 0 ||
                access((data + "/mobile/.w10m-image").c_str(), F_OK) == 0 ||
                availableFor(data) >= kNeeded;
        // The smaller one may fit where the other does not.
        const bool some = enough || space.available >= static_cast<unsigned long long>(kMobileNeeded) ||
                          access((data + "/mobile.part").c_str(), F_OK) == 0;
        const long long need = (some ? kNeeded : kMobileNeeded) / 1000000000;
        const std::string more = ", " + std::to_string(need) + " GB needed" +
                                 (some ? " for Windows 11" : "");
        checks.push_back({"Storage", enough ? text : text + more,
                          enough ? Level::kOk : some ? Level::kWarn : Level::kFail, ""});
    }

    const bool vulkan = vulkan13();
    checks.push_back({"Graphics", vulkan ? "Vulkan 1.3" : "No Vulkan 1.3",
                      vulkan ? Level::kOk : Level::kWarn,
                      vulkan ? "" : "Direct3D will use the processor, which is slower."});
    return checks;
}

}  // namespace hosnext
