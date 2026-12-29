// SPDX-License-Identifier: AGPL-3.0-only
// hosnext-setup: installs HarmonyOS from HUAWEI's own update package, and upgrades, resets and
// erases it. From Droidmony's Installer.kt.
//
//   hosnext-setup install phone|pc [--file ZIP]
//   hosnext-setup upgrade|reset|erase phone|pc
#include <grp.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "chip.h"
#include "download.h"
#include "overlay.h"
#include "package.h"
#include "systems.h"
#include "util.h"

int imageMain(int argc, char** argv);  // image.cpp

namespace hosnext {
namespace {

constexpr uid_t kUid = 2900;
constexpr gid_t kInetGid = 3003;

// Tests run on another computer, without root and with folders of their own.
const char* setting(const char* name, const char* fallback) {
#ifdef HOSNEXT_TEST
    if (const char* v = std::getenv(name)) return v;
#else
    (void)name;
#endif
    return fallback;
}

std::string dataDir() { return setting("HOSNEXT_DATA", "/data/hosnext"); }
std::string mshBin() { return setting("HOSNEXT_MSH_BIN", "/system_ext/etc/hosnext/msh.bin"); }

void onTerm(int) {
    g_stop = 1;
    if (g_child > 0) kill(g_child, SIGTERM);
}

// Makes the folders, and goes on as HarmonyOS' user.
void settle() {
    const std::string d = dataDir();
    for (const std::string& f : {d, d + "/download", d + "/tmp"}) {
        makeDirs(f);
        if (getuid() == 0 && lchown(f.c_str(), kUid, kUid) != 0) die("cannot give away " + f);
    }
    if (getuid() != 0) return;
    const gid_t groups[] = {kInetGid};
    if (setgroups(1, groups) != 0 || setgid(kUid) != 0 || setuid(kUid) != 0) die("cannot drop root");
}

// The files of one image, taken out by a second process while the next one already comes in.
class Unpacker {
public:
    void start(const std::string& image, const std::string& name, const std::string& root) {
        finish();
        const bool system = name == "system";
        const std::string from = system ? "system" : "", as = system ? "" : "/" + name;
        const pid_t pid = fork();
        if (pid < 0) die("cannot start a process");
        if (pid == 0) {
            signal(SIGTERM, SIG_DFL);
            dup2(2, 1);  // what it prints is for the log, not for the protocol
            std::string skip = "/sys_prod/variant/region_comm/china/ai_model/llm";
            std::string args[] = {"image", image, from, as, root, skip};
            char* argv[6];
            for (int i = 0; i < 6; i++) argv[i] = args[i].data();
            const int status = imageMain(6, argv);
            std::fflush(stdout);
            _exit(status);
        }
        g_child = pid;
        mImage = image;
        mName = name;
    }

    void finish() {
        if (g_child <= 0) return;
        int status = 0;
        while (waitpid(g_child, &status, 0) < 0 && errno == EINTR) {
        }
        g_child = 0;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            die(mName + ": cannot be unpacked, see tmp/setup.log");
        unlink(mImage.c_str());
    }

private:
    std::string mImage, mName;
};

bool knows(const System& s, const std::string& models) {
    const std::string list = std::string(";") + s.models + ";";
    for (size_t a = 0; a <= models.size();) {
        size_t b = models.find(';', a);
        if (b == std::string::npos) b = models.size();
        if (b > a && list.find(";" + models.substr(a, b - a) + ";") != std::string::npos) return true;
        a = b + 1;
    }
    return false;
}

void install(const System& s, const std::string& zip) {
    const std::string c = dataDir() + "/" + s.kind, fresh = c + ".new", root = fresh + "/root";
    if (isFile(c + "/installed")) die(std::string(s.name) + " is installed already");
    // what a cut-off installation or erasing has left
    wipe(fresh);
    wipe(c + ".gone");
    wipe(c);

    std::unique_ptr<Source> source;
    if (zip.empty()) source = netSource(s.url);
    else source = fileSource(zip.find('/') == std::string::npos ? dataDir() + "/download/" + zip : zip);
    say("verify package");
    const Pack pack = look(*source);
    if (!knows(s, pack.models))
        die("this package is for " + pack.models + ", not for " + s.machine);
    say("need " + std::to_string(s.room));
    struct statvfs v{};
    const uint64_t room = strtoull(setting("HOSNEXT_ROOM", "0"), nullptr, 10);
    if (statvfs(dataDir().c_str(), &v) != 0 ||
        static_cast<uint64_t>(v.f_bavail) * v.f_frsize < (room ? room : s.room))
        die("not enough free space");

    g_unfinished = fresh;
    makeDirs(root);
    Unpacker images;
    if (!zip.empty()) say("step unpack");
    auto last = std::chrono::steady_clock::time_point{};
    unpack(*source, pack, fresh,
           [&](uint64_t n) {
               const auto now = std::chrono::steady_clock::now();
               if (n < pack.packed && now - last < std::chrono::milliseconds(250)) return;
               last = now;
               // from the server it is downloaded and unpacked in one go
               say((zip.empty() ? "download " : "progress ") + std::to_string(n) + " " +
                   std::to_string(pack.packed));
           },
           [&](const std::string& name, const std::string& file) {
               if (name.rfind("updater", 0) == 0) {
                   makeDirs(fresh + "/recovery");
                   ramdisk(file, fresh + "/recovery");
                   unlink(file.c_str());
               } else {
                   images.start(file, name, root);
               }
           });
    say("step unpack");
    images.finish();

    say("step adapt");
    const Archive& mine = archive(mshBin());
    adjust(fresh, s.kind, mine);
    makeDirs(fresh + "/recovery");
    lay(mine, "recovery", fresh + "/recovery");
    provision(root + "/dev/msh_tee");
    if (g_stop) die("stopped");

    signal(SIGTERM, SIG_IGN);
    say("step finish");
    if (!isFile(root + "/system/bin/init")) die("the new HarmonyOS has no init");
    putFile(fresh + "/msh.sha256", sha256(readFile(mshBin())) + "\n", false);
    // The mark goes along with the rest: cut off at any moment, it is all there or not at all.
    putFile(fresh + "/installed", std::string(s.version) + "\n", false);
    sync();
    moveFile(fresh, c);
    g_unfinished.clear();
}

void upgrade(const System& s) {
    const std::string c = dataDir() + "/" + s.kind;
    if (!isFile(c + "/installed")) die(std::string(s.name) + " is not installed");
    const std::string sum = sha256(readFile(mshBin())) + "\n";
    if (isFile(c + "/msh.sha256") && readFile(c + "/msh.sha256") == sum) return;
    say("step adapt");
    const Archive& mine = archive(mshBin());
    overlay(c, s.kind, mine, false);
    if (isDir(c + "/recovery")) lay(mine, "recovery", c + "/recovery");
    putFile(c + "/msh.sha256", sum, false);
}

// What HarmonyOS' own factory reset empties: the user's data, and that developer options are on.
// The security chip stays.
void reset(const System& s) {
    const std::string root = dataDir() + "/" + s.kind + "/root";
    if (!isDir(root)) die(std::string(s.name) + " is not installed");
    const std::string data = root + "/data", old = root + "/.wipe";
    wipe(old);
    if (isDir(data)) moveFile(data, old);
    makeDirs(data);
    if (!isLink(root + "/.fake") && !isLink(root + "/.fake/proc") && !isLink(root + "/.fake/proc/dsmm"))
        unlink((root + "/.fake/proc/dsmm/developer").c_str());
    wipe(old);
}

void erase(const System& s) {
    const std::string c = dataDir() + "/" + s.kind, gone = c + ".gone";
    wipe(c + ".new");
    wipe(gone);
    // renamed first, so that a cut-off erasing leaves nothing that looks installed
    if (isDir(c)) moveFile(c, gone);
    wipe(gone);
}

int run(int argc, char** argv) {
    umask(022);
    struct sigaction term{};
    term.sa_handler = onTerm;
    sigaction(SIGTERM, &term, nullptr);
    signal(SIGPIPE, SIG_IGN);

    const std::string usage = "usage: hosnext-setup install|upgrade|reset|erase phone|pc [--file ZIP]";
    if (argc < 3) die(usage);
    const std::string command = argv[1];
    const System* s = systemOf(argv[2]);
    std::string zip;
    if (argc == 5 && command == "install" && !strcmp(argv[3], "--file")) zip = argv[4];
    else if (argc != 3) die(usage);
    if (!s) die(usage);
    settle();
    // What goes wrong inside an image is written here.
    if (command == "install" && !std::freopen((dataDir() + "/tmp/setup.log").c_str(), "a", stderr))
        die("cannot write the log");

    if (command == "install") install(*s, zip);
    else if (command == "upgrade") upgrade(*s);
    else if (command == "reset") reset(*s);
    else if (command == "erase") erase(*s);
    else die(usage);
    say("done");
    return 0;
}

}  // namespace
}  // namespace hosnext

int main(int argc, char** argv) {
    return hosnext::run(argc, argv);
}
