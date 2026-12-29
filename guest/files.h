// SPDX-License-Identifier: GPL-3.0-or-later
// Reading and writing the container's files. Run as root (follow), whatever is made belongs to
// HarmonyOS' user.
#pragma once

#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

namespace hosnext {

constexpr uid_t kUser = 2900;

inline std::string readFile(const std::string& path) {
    std::string out;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return out;
    char buffer[4096];
    for (ssize_t n; (n = read(fd, buffer, sizeof(buffer))) > 0;) out.append(buffer, n);
    close(fd);
    return out;
}

inline bool exists(const std::string& path) { return access(path.c_str(), F_OK) == 0; }

inline bool isDirectory(const std::string& path) {
    struct stat s;
    return stat(path.c_str(), &s) == 0 && S_ISDIR(s.st_mode);
}

inline void own(const std::string& path) {
    if (geteuid() == 0 && lchown(path.c_str(), kUser, kUser) != 0) perror(path.c_str());
}

// mkdir -p.
inline void makeDirs(const std::string& path) {
    for (size_t at = 1; at <= path.size(); at++) {
        if (at < path.size() && path[at] != '/') continue;
        const std::string part = path.substr(0, at);
        if (mkdir(part.c_str(), 0755) == 0) own(part);
    }
}

// In place: the file stays the same one, for drivers that keep it open.
inline bool writeFile(const std::string& path, const std::string& text) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) {
        perror(path.c_str());
        return false;
    }
    const bool ok = write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()) &&
                    ftruncate(fd, text.size()) == 0;
    if (!ok) perror(path.c_str());
    close(fd);
    own(path);
    return ok;
}

// Whole or not at all, and only when it says something new: whoever watches it wakes up.
inline void replaceFile(const std::string& path, const std::string& text) {
    if (exists(path) && readFile(path) == text) return;
    const std::string next = path + ".new";
    if (writeFile(next, text) && rename(next.c_str(), path.c_str()) != 0) perror(path.c_str());
}

// Rewrites a file that is there, if `change` changes its text.
template <typename Change>
void edit(const std::string& path, Change change) {
    if (!exists(path)) return;
    const std::string was = readFile(path), now = change(was);
    if (now != was) writeFile(path, now);
}

}  // namespace hosnext
