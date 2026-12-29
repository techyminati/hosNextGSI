// SPDX-License-Identifier: GPL-3.0-or-later
// Derived from iDroid (https://github.com/tiann/idroid); changed 2026-12.
#include "checks.h"

#include <stdio.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <filesystem>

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

}  // namespace

long long availableFor(const std::string& data) {
    std::error_code e;
    const auto space = std::filesystem::space(data, e);
    return e ? 0 : static_cast<long long>(space.available) + downloadedBytes(data);
}

std::vector<Check> phoneChecks(const std::string& data, const System& system) {
    std::vector<Check> checks;

#if defined(__aarch64__)
    checks.push_back({"Processor", "64-bit ARM", Level::kOk, ""});
#else
    checks.push_back({"Processor", "Not a 64-bit ARM processor", Level::kFail, ""});
#endif

    utsname u{};
    int major = 0, minor = 0;
    uname(&u);
    sscanf(u.release, "%d.%d", &major, &minor);
    const bool recent = major > 4 || (major == 4 && minor >= 19);
    checks.push_back({"Kernel",
                      std::to_string(major) + "." + std::to_string(minor) +
                              (recent ? "" : ", 4.19 or newer needed"),
                      recent ? Level::kOk : Level::kFail, ""});

    const long page = sysconf(_SC_PAGESIZE);
    checks.push_back({"Page Size", std::to_string(page / 1024) + " KB" +
                                           (page == 4096 ? "" : ", HarmonyOS needs 4 KB"),
                      page == 4096 ? Level::kOk : Level::kFail, ""});

    // The kernel keeps some for itself: a phone sold with 6 GB reports about 5.5.
    const double memory = double(sysconf(_SC_PHYS_PAGES)) * page;
    char text[64];
    snprintf(text, sizeof(text), "%.1f GB", memory / 1e9);
    const bool roomy = memory >= 5.2e9;
    checks.push_back({"Memory", roomy ? text : std::string(text) + ", 6 GB recommended",
                      roomy ? Level::kOk : Level::kWarn, ""});

    if (access("/dev/kgsl-3d0", F_OK) == 0) {
        checks.push_back({"Graphics", "Adreno", Level::kOk, ""});
    } else if (access("/dev/mali0", F_OK) == 0) {
        checks.push_back({"Graphics", "Mali, on trial", Level::kWarn,
                          "HarmonyOS on a Mali GPU is on trial."});
    } else {
        checks.push_back({"Graphics", "Not supported", Level::kFail,
                          "This GPU cannot run HarmonyOS yet."});
    }

    std::error_code e;
    const auto space = std::filesystem::space(data, e);
    if (!e) {
        const std::string c = data + "/" + system.kind;
        // An unfinished install takes room that hosnext-setup frees, and it checks again.
        const bool enough = access((c + "/installed").c_str(), F_OK) == 0 ||
                            access((c + "/root").c_str(), F_OK) == 0 ||
                            availableFor(data) >= static_cast<long long>(system.room);
        snprintf(text, sizeof(text), "%.0f GB free", space.available / 1e9);
        std::string result = text;
        if (!enough) {
            snprintf(text, sizeof(text), ", %.0f GB needed", system.room / 1e9);
            result += text;
        }
        // Not a failure: the other system needs another amount, and the setup checks again.
        checks.push_back({"Storage", result, enough ? Level::kOk : Level::kWarn, ""});
    }
    return checks;
}

}  // namespace hosnext
