// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's Firmware.kt.
#include "util.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

#include <openssl/sha.h>

namespace hosnext {

volatile sig_atomic_t g_stop = 0;
pid_t g_child = 0;
std::string g_unfinished;

void say(const std::string& line) {
    std::printf("%s\n", line.c_str());
    std::fflush(stdout);
}

void die(const std::string& why) {
    static bool dying = false;
    const std::string what = g_stop ? "stopped" : why;
    if (!dying) {
        dying = true;
        if (g_child > 0) {
            kill(g_child, SIGKILL);
            waitpid(g_child, nullptr, 0);
        }
        if (!g_unfinished.empty()) wipe(g_unfinished);
    }
    say("error " + what);
    _exit(1);  // threads that fetch may still run
}

static mode_t modeOf(const std::string& path) {
    struct stat st{};
    return lstat(path.c_str(), &st) == 0 ? st.st_mode : 0;
}

bool isLink(const std::string& path) { return S_ISLNK(modeOf(path)); }
bool isDir(const std::string& path) { return S_ISDIR(modeOf(path)); }

bool isFile(const std::string& path) {
    struct stat st{};
    return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool there(const std::string& path) { return isLink(path) || isFile(path); }

std::string parentOf(const std::string& path) {
    const size_t slash = path.rfind('/');
    return slash == std::string::npos ? "." : path.substr(0, slash);
}

void makeDirs(const std::string& path) {
    for (size_t at = 1; at <= path.size(); at++) {
        if (at < path.size() && path[at] != '/') continue;
        const std::string part = path.substr(0, at);
        if (mkdir(part.c_str(), 0755) != 0 && errno != EEXIST)
            die("cannot make " + part + ": " + strerror(errno));
    }
}

std::string readFile(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rbe");
    if (!f) die("cannot read " + path + ": " + strerror(errno));
    std::string data;
    char buf[1 << 16];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) data.append(buf, n);
    if (std::ferror(f)) die("cannot read " + path);
    std::fclose(f);
    return data;
}

void putFile(const std::string& path, const std::string& data, bool run) {
    const std::string fresh = path + ".msh-new";
    unlink(fresh.c_str());
    const int fd = open(fresh.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, run ? 0755 : 0644);
    if (fd < 0) die("cannot write " + path + ": " + strerror(errno));
    for (size_t at = 0; at < data.size();) {
        const ssize_t n = write(fd, data.data() + at, data.size() - at);
        if (n <= 0) die("cannot write " + path + ": " + strerror(errno));
        at += static_cast<size_t>(n);
    }
    if (close(fd) != 0 || std::rename(fresh.c_str(), path.c_str()) != 0)
        die("cannot write " + path + ": " + strerror(errno));
}

void makeLink(const std::string& path, const std::string& to) {
    if (there(path)) unlink(path.c_str());
    if (symlink(to.c_str(), path.c_str()) != 0)
        die("cannot link " + path + ": " + strerror(errno));
}

void moveFile(const std::string& from, const std::string& to) {
    if (std::rename(from.c_str(), to.c_str()) != 0)
        die("cannot move " + from + ": " + strerror(errno));
}

void wipe(const std::string& path) {
    struct stat st{};
    if (lstat(path.c_str(), &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        if ((st.st_mode & 0700) != 0700) chmod(path.c_str(), (st.st_mode & 07777) | 0700);
        if (DIR* d = opendir(path.c_str())) {
            while (const dirent* e = readdir(d))
                if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
                    wipe(path + "/" + e->d_name);
            closedir(d);
        }
    }
    if (std::remove(path.c_str()) != 0 && errno != ENOENT)
        die("cannot delete " + path + ": " + strerror(errno));
}

std::string below(const std::string& root, const std::string& name) {
    std::string out = root;
    std::string last;
    for (size_t at = 0; at <= name.size();) {
        size_t end = name.find('/', at);
        if (end == std::string::npos) end = name.size();
        const std::string part = name.substr(at, end - at);
        at = end + 1;
        if (part.empty() || part == ".") continue;
        if (part == "..") die("a bad path: " + name);
        if (!last.empty()) {
            out += "/" + last;
            if (isLink(out)) die("a link on the way: " + name);
            mkdir(out.c_str(), 0755);
        }
        last = part;
    }
    return last.empty() ? "" : out + "/" + last;
}

std::string hex(const unsigned char* p, size_t n) {
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += "0123456789abcdef"[p[i] >> 4];
        s += "0123456789abcdef"[p[i] & 15];
    }
    return s;
}

std::string sha256(const std::string& data) {
    unsigned char sum[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(data.data()), data.size(), sum);
    return hex(sum, sizeof sum);
}

}  // namespace hosnext
