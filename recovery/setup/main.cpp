// SPDX-License-Identifier: GPL-3.0-or-later
// hosnext-setup: downloads Windows 11 from Microsoft and installs it with pntsetup, or installs
// Windows 10 Mobile (-target mobile) from the file the user has put into the download folder.
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <vector>

#include "download.h"
#include "images.h"
#include "mobile.h"

namespace fs = std::filesystem;

volatile sig_atomic_t g_stop = 0;

namespace {

volatile sig_atomic_t g_child = 0;
std::string g_log;

void on_term(int) {
    g_stop = 1;
    if (g_child > 0) kill(g_child, SIGTERM);
}

void say(const std::string& line) {
    std::printf("%s\n", line.c_str());
    std::fflush(stdout);
}

[[noreturn]] void die(const std::string& why) {
    say("error " + (g_stop ? std::string("stopped") : why));
    std::exit(1);
}

void note(const std::string& line) {
    if (FILE* f = std::fopen(g_log.c_str(), "a")) {
        std::fprintf(f, "%s\n", line.c_str());
        std::fclose(f);
    }
}

bool present(const fs::path& p) {
    std::error_code ec;
    return fs::exists(fs::symlink_status(p, ec));
}

bool is_dir(const fs::path& p) {
    std::error_code ec;
    return fs::is_directory(fs::symlink_status(p, ec));
}

bool move(const fs::path& from, const fs::path& to) {
    return std::rename(from.c_str(), to.c_str()) == 0;
}

void remove_tree(const fs::path& p) {
    std::error_code ec;
    fs::remove_all(p, ec);
    if (ec) die("cannot delete " + p.string() + ": " + ec.message());
}

bool installed(const fs::path& root) {
    return present(root / "Windows/System32/ntdll.dll");
}

// Moves what is in from into to. Nothing is overwritten: a taken name gets " (old)".
bool carry(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    fs::create_directories(to, ec);
    if (ec) return false;
    std::vector<fs::path> entries;
    for (fs::directory_iterator it(from, ec), end; !ec && it != end; it.increment(ec)) entries.push_back(it->path());
    if (ec) return false;
    for (const fs::path& f : entries) {
        fs::path there = to / f.filename();
        if (is_dir(f) && is_dir(there)) {
            if (!carry(f, there)) return false;
            continue;
        }
        while (present(there)) there = to / (there.stem().string() + " (old)" + there.extension().string());
        if (!move(f, there)) return false;
    }
    return true;
}

// Brings the user's files over from rootfs.old and deletes it. It stays if anything cannot be moved.
bool tidy(const fs::path& dir) {
    const fs::path root = dir / "rootfs", old = dir / "rootfs.old";
    if (!present(old)) return true;
    if (!present(root)) return move(old, root);
    if (!installed(root)) return false;
    for (const char* name : {"Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos"}) {
        const fs::path from = old / "Users/user" / name;
        if (present(from) && !carry(from, root / "Users/user" / name)) return false;
    }
    remove_tree(old);
    return true;
}

// Runs a program; each line of its output goes to line(). Its stderr goes to the log.
template <class F>
bool run(const std::vector<std::string>& args, F line) {
    std::vector<char*> argv;
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    int fds[2];
    if (pipe(fds) != 0) return false;
    const pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        signal(SIGTERM, SIG_DFL);
        dup2(fds[1], 1);
        const int log = open(g_log.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (log >= 0) dup2(log, 2);
        close(fds[0]);
        close(fds[1]);
        execv(argv[0], argv.data());
        std::fprintf(stderr, "cannot run %s: %s\n", argv[0], std::strerror(errno));
        _exit(127);
    }
    g_child = pid;
    if (g_stop) kill(pid, SIGTERM);
    close(fds[1]);
    std::string pending;
    char buf[4096];
    while (true) {
        const ssize_t r = read(fds[0], buf, sizeof buf);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        pending.append(buf, static_cast<size_t>(r));
        for (size_t nl; (nl = pending.find('\n')) != std::string::npos; pending.erase(0, nl + 1)) line(pending.substr(0, nl));
    }
    close(fds[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    g_child = 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// The same edition as the PocketNT app takes: Professional, Client, ARM64.
std::string edition(const std::string& tool, const std::string& esd) {
    std::string found, why = "the image has no Windows Pro for ARM64";
    const bool ok = run({tool, "list", esd}, [&](const std::string& l) {
        if (l.rfind("error ", 0) == 0) why = l.substr(6);
        std::vector<std::string> f;  // index, id, name, language, architecture, build, type
        for (size_t a = 0; a <= l.size();) {
            size_t b = l.find('\t', a);
            if (b == std::string::npos) b = l.size();
            f.push_back(l.substr(a, b - a));
            a = b + 1;
        }
        if (found.empty() && f.size() >= 7 && f[1] == "Professional" && f[6] == "Client" && f[4] == "12") found = f[0];
    });
    if (!ok || found.empty()) die(why);
    return found;
}

// HosNextGSI's own Windows files, as updatePrograms() in PocketNT's Kernel.java places them.
void programs(const fs::path& root) {
    const char* env = std::getenv("HOSNEXT_GUEST");
    const fs::path guest = env ? env : "/system_ext/etc/hosnext/guest";
    const char* const ours[][2] = {
        {"pntshell.exe", "System32/pntshell.exe"},     {"pntd3d.dll", "System32/pntd3d.dll"},
        {"pntaudio.dll", "System32/pntaudio.dll"},     {"pntd3d64.dll", "System32/pntd3d64.dll"},
        {"pntaudio64.dll", "System32/pntaudio64.dll"}, {"pntshell.exe", "SysWOW64/pntshell.exe"},
        {"pntd3d32.dll", "SysWOW64/pntd3d.dll"},       {"pntaudio32.dll", "SysWOW64/pntaudio.dll"},
        {"pntsxs.dll", "System32/pntsxs.dll"},         {"pntsxs64.dll", "System32/pntsxs64.dll"},
        {"pntsxs32.dll", "SysWOW64/pntsxs.dll"}};
    for (const auto& one : ours) {
        const fs::path from = guest / one[0], to = root / "Windows" / one[1];
        if (!is_dir(to.parent_path())) continue;
        std::error_code ec;
        fs::copy_file(from, to, fs::copy_options::overwrite_existing, ec);
        if (ec) note("not installed: " + from.string() + ": " + ec.message());
    }
}

// Windows 10 Mobile. WinDroid's unpacker does the work, and goes on where it was interrupted. What
// is installed already is brought to the state of the pack, and keeps what is the user's.
int mobile(const fs::path& base, const std::string& bin) {
    std::error_code ec;
    const fs::path given = base / "download" / kPackName, pack = base / "mobile.w10p";
    if (present(given)) {
        if (!fs::is_regular_file(fs::symlink_status(given, ec))) die(std::string(kPackName) + " is not a file");
        if (access(given.c_str(), R_OK) != 0) die("cannot read " + given.string());
        if (!whole_pack(given)) die(std::string(kPackName) + " is not complete, or is not an image of Windows 10 Mobile");
        // Its place for each start until the first one is over (rootdir/hosnext-boot.sh).
        if (!move(given, pack)) die("cannot rename " + given.string());
    }
    if (!present(pack)) die(std::string("there is no ") + kPackName + " in " + (base / "download").string());
    remove_tree(base / "mobile.erased");  // what an erasing that was cut off has left
    say("step unpack");
    std::string why = "unpacking failed, see tmp/setup.log";
    // "p done total work stage": how much there is to do shows only after everything was looked at.
    const bool ok = run({bin + "/mobile/w10m-pack", "unpack", pack.string(), (base / "mobile").string(), "--update", "--progress"},
                        [&](const std::string& l) {
        unsigned long long n = 0, total = 0;
        char work[32] = "", stage[32] = "";
        if (std::sscanf(l.c_str(), "p %llu %llu %31s %31s", &n, &total, work, stage) == 4) {
            if (std::strcmp(stage, "checking") != 0 && total) say("progress " + std::to_string(n) + " " + std::to_string(total));
        } else if (l.rfind("e ", 0) == 0) {
            why = l.substr(2);
        } else {
            note(l);
        }
    });
    if (!ok || g_stop) die(why);
    if (!installed(base / "mobile/c")) die("the new Windows has no ntdll.dll");
    say("done");
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string dir, bin, target, url, sha;
    uint64_t size = 0;
    bool only = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "-download-only") {
            only = true;
            continue;
        }
        if (i + 1 >= argc) die("missing value for " + a);
        const std::string v = argv[++i];
        if (a == "-dir") dir = v;
        else if (a == "-bin") bin = v;
        else if (a == "-target") target = v;
        else if (a == "-url") url = v;
        else if (a == "-sha256") sha = v;  // tests only, with -url
        else if (a == "-size") size = std::strtoull(v.c_str(), nullptr, 10);
        else die("unknown option " + a);
    }
    const Image* image = nullptr;
    for (const Image& i : kImages)
        if (target == i.key) image = &i;
    const bool phone = target == "mobile";
    if (dir.empty() || bin.empty() || (!image && !phone)) die("usage: hosnext-setup -dir DIR -bin BIN -target LANG|mobile [-url URL] [-download-only]");
    if (url.empty() && image) {
        if (!sha.empty() || size) die("-sha256 and -size need -url");
        url = image->url;
    }
    // Another URL for the same file is still checked against the table, unless a test says otherwise.
    if (sha.empty() && image) {
        sha = image->sha256;
        size = image->size;
    }

    struct sigaction term{};
    term.sa_handler = on_term;
    sigaction(SIGTERM, &term, nullptr);
    signal(SIGPIPE, SIG_IGN);

    const fs::path base = dir, root = base / "rootfs", fresh = base / "rootfs.new", old = base / "rootfs.old";
    std::error_code ec;
    for (const char* d : {"download", "tmp"}) {
        fs::create_directories(base / d, ec);
        if (ec) die("cannot make " + (base / d).string() + ": " + ec.message());
    }
    g_log = (base / "tmp/setup.log").string();
    if (phone) return mobile(base, bin);
    if (!present(root) && present(old) && !move(old, root)) die("cannot restore the old Windows");

    const std::string esd = (base / "download" / (target + ".esd")).string(), part = esd + ".part";
    const bool reused = present(esd);
    uint64_t have = 0;
    if (const auto n = fs::file_size(reused ? esd : part, ec); !ec) have = n;
    const uint64_t need = (size > have ? size - have : 0) + (only ? 0 : 7ULL << 30);
    say("need " + std::to_string(need));
    struct statvfs vfs{};
    if (statvfs(dir.c_str(), &vfs) == 0 && static_cast<uint64_t>(vfs.f_bavail) * vfs.f_frsize < need) die("not enough free space");

    std::string error;
    if (!reused && !download(url, part, size, error)) die(error);
    say("verify " + target + ".esd");
    const std::string file = reused ? esd : part;
    const std::string got = sha256_file(file);
    if (got.empty()) die("cannot read " + file);
    if (got != sha) {
        fs::remove(file, ec);
        die("the image is damaged (SHA-256 differs); it was deleted");
    }
    if (!reused && !move(part, esd)) die("cannot rename " + part);
    if (only) {
        say("done");
        return 0;
    }

    // Files an earlier run could not carry over must not be lost to this one.
    if (!tidy(base)) die("cannot carry over the files in rootfs.old");
    say("step unpack");
    remove_tree(fresh);
    const std::string tool = bin + "/pntsetup";
    const std::string index = edition(tool, esd);
    std::string why = "unpacking failed, see tmp/setup.log";
    unsigned long long total = 0;
    const bool ok = run({tool, "install", esd, index, fresh.string(), "--edge"}, [&](const std::string& l) {
        unsigned long long n = 0;
        if (std::sscanf(l.c_str(), "total %llu", &n) == 1) total = n;
        else if (std::sscanf(l.c_str(), "done %llu", &n) == 1) say("progress " + std::to_string(n) + " " + std::to_string(total));
        else if (l.rfind("error ", 0) == 0) why = l.substr(6);
    });
    if (!ok || g_stop) {
        fs::remove_all(fresh, ec);
        die(why);
    }
    say("step programs");
    programs(fresh);
    if (g_stop) die("stopped");

    signal(SIGTERM, SIG_IGN);
    say("step finish");
    if (!installed(fresh)) die("the new Windows has no ntdll.dll");
    if (present(root) && !move(root, old)) die("cannot move the old Windows away");
    if (!move(fresh, root)) {
        if (present(old)) move(old, root);
        die("cannot put the new Windows in place");
    }
    if (!tidy(base)) note("some files stay in rootfs.old");
    if (!std::getenv("HOSNEXT_KEEP_IMAGE")) fs::remove(esd, ec);
    say("done");
    return 0;
}
