// pocketnt: runs a 64-bit Windows program natively on Linux/Android, with this process
// standing in for the NT kernel.
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "boot.hpp"
#include "console.hpp"
#include "fs.hpp"
#include "log.hpp"
#include "nls.hpp"
#include "nt/disc.hpp"
#include "nt/volume.hpp"
#include "nt/token.hpp"
#include "thread.hpp"
#include "spawn.hpp"
#include "vm.hpp"
#include "win32k/session.hpp"

using namespace pn;

static void usage() {
    std::fprintf(stderr,
                 "usage: pocketnt [options] PROGRAM [ARGS...]\n"
                 "  --root DIR     Windows root directory (contains Windows\\System32); drive C:\n"
                 "  --drive D=DIR[=LABEL]  another drive\n"
                 "  --iso FILE     put this disc image into drive E:, where it stays\n"
                 "  --cwd PATH     current directory (default C:\\Users\\user)\n"
                 "  --acp N        ANSI code page (default: detected)\n"
                 "  --log FILE     write the kernel log to FILE\n"
                 "  --console      present the terminal as a Windows console (default on a terminal)\n"
                 "  --no-console   plain std handles even on a terminal\n"
                 "  --session NAME serve a desktop to a display on the abstract socket NAME; programs\n"
                 "                 are started through it (see win32k/host.cpp)\n"
                 "  --system       run PROGRAM as the system account, as services run\n"
                 "  -v, -vv        log more; -vv traces every system call\n"
                 "PROGRAM is a Windows path (C:\\Windows\\System32\\cmd.exe), a name in System32\n"
                 "(cmd.exe), or a host path, which is reachable as drive Z:.\n"
                 "Environment:\n"
                 "  POCKETNT_ROOT         the root, when --root is not given\n"
                 "  POCKETNT_SCREEN       where the display is written, as a 32bpp BMP\n"
                 "  POCKETNT_SCREEN_SIZE  WIDTHxHEIGHT of the display (default 1280x800)\n"
                 "  POCKETNT_DPI          its DPI, 96 to 480 (default 96)\n"
                 "  POCKETNT_INPUT        a FIFO or growing file of input lines (see win32k/input.cpp)\n"
                 "  POCKETNT_SESSION      set for programs that join a running session\n"
                 "  POCKETNT_GPU          0: no GPU adapter, Direct3D is drawn by WARP\n"
                 "docs/development.md has the ones for debugging.\n");
    std::exit(2);
}

static bool host_file(const std::string& p) {
    struct stat sb;
    return stat(p.c_str(), &sb) == 0 && S_ISREG(sb.st_mode);
}

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);  // a write to a closed pipe fails with EPIPE (STATUS_PIPE_BROKEN)
    std::string root;
    int i = 1;
    u32 acp = 0;
    int console = -1;  // -1: when a std handle is a terminal
    bool child = false, as_system = false;
    std::string session_socket, iso;
    std::vector<std::string> kernel_args;  // what every child kernel is started with
    for (; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--child") {
            child = true;
            continue;
        }
        if ((a == "--root" || a == "--drive" || a == "--acp" || a == "--log") && i + 1 < argc) {
            kernel_args.push_back(a);
            kernel_args.push_back(argv[i + 1]);
        } else if (a == "--console" || a == "--no-console" || a == "-v" || a == "-vv" || a == "-vvv") {
            kernel_args.push_back(a);
        }
        if (a == "--root" && i + 1 < argc) root = argv[++i];
        else if (a == "--drive" && i + 1 < argc) {
            if (!add_drive(argv[++i])) usage();
        } else if (a == "--iso" && i + 1 < argc) iso = argv[++i];
        else if (a == "--cwd" && i + 1 < argc) g_config.cwd = widen(argv[++i]);
        else if (a == "--session" && i + 1 < argc) session_socket = argv[++i];
        else if (a == "--acp" && i + 1 < argc) acp = std::strtoul(argv[++i], nullptr, 10);
        else if (a == "--log" && i + 1 < argc) log_open(argv[++i]);
        else if (a == "--system") as_system = true;
        else if (a == "--console") console = 1;
        else if (a == "--no-console") console = 0;
        else if (a == "-v") g_verbose = 1;
        else if (a == "-vv") g_verbose = 2;
        else if (a == "-vvv") g_verbose = 3;
        else if (a == "-h" || a == "--help") usage();
        else if (a.size() > 1 && a[0] == '-') usage();
        else break;
    }
    BootSpec spec;
    if (child) {
        if (!child_read_spec(spec)) {
            std::fprintf(stderr, "pocketnt: --child without a parent\n");
            return 2;
        }
    } else if (i >= argc && session_socket.empty()) {
        usage();
    }
    if (child || as_system) {
        char prefix[24];
        std::snprintf(prefix, sizeof(prefix), "<%d> ", static_cast<int>(getpid()));
        log_set_prefix(prefix);
    }
    if (const char* sz = std::getenv("POCKETNT_SCREEN_SIZE")) {
        // WIDTHxHEIGHT of the display win32k draws on
        int w = 0, h = 0;
        if (std::sscanf(sz, "%dx%d", &w, &h) == 2 && w >= 640 && h >= 400 && w <= 7680 && h <= 4320) {
            g_config.screen_w = w;
            g_config.screen_h = h;
        }
    }
    if (const char* dpi = std::getenv("POCKETNT_DPI")) {
        if (const int v = std::atoi(dpi); v >= 96 && v <= 480) g_config.dpi = static_cast<u32>(v);
    }
    if (root.empty()) {
        const char* env = std::getenv("POCKETNT_ROOT");
        root = env ? env : "rootfs";
    }
    {
        char buf[4096];
        if (realpath(root.c_str(), buf)) root = buf;
    }
    if (!child) {
        // The root goes to children as an absolute path.
        for (size_t k = 0; k + 1 < kernel_args.size(); ++k)
            if (kernel_args[k] == "--root") kernel_args[k + 1] = root;
        if (std::find(kernel_args.begin(), kernel_args.end(), "--root") == kernel_args.end()) {
            kernel_args.push_back("--root");
            kernel_args.push_back(root);
        }
    }
    if (!std::getenv("POCKETNT_SCREEN") && session_socket.empty())
        setenv("POCKETNT_SCREEN", (root + "/../screen.bmp").c_str(), 1);
    // Where the GPU's process keeps the pipelines it has made: an app's own directory is /, where nothing can be written.
    if (!child) setenv("POCKETNT_GPU_CACHE", (root + ".pipelines").c_str(), 0);
    // The desktop this program shares with others. Serving a socket, this does not return.
    win32k::session_init(g_config.screen_w, g_config.screen_h, session_socket, kernel_args);
    // Before any thread exists and before the seccomp filter: the zygote that starts children.
    spawn_init(kernel_args);
    disc_init(root);
    journal_init(root);
    fs_init(root);
    if (!iso.empty() && !child)
        if (const NTSTATUS s = disc_mount(iso); !nt_success(s)) {
            std::fprintf(stderr, "pocketnt: %s cannot be mounted (0x%08x)\n", iso.c_str(), s);
            return 2;
        }
    images_init(root, !child);
    if (console != 0) {
        if (spec.child) {
            ConsoleState cs = spec.console_state();
            console_init(console == 1, &cs);
        } else {
            console_init(console == 1);
        }
    }

    const Language& language = installed_language();
    g_config.lcid = language.lcid;
    g_config.acp = acp ? acp : language.acp;
    g_config.oemcp = acp ? acp : language.oemcp;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    g_config.cpus = n > 0 && n <= 64 ? static_cast<u32>(n) : 1;

    if (!child) {
        // The program: a Windows path, a System32 name, or a host file.
        std::u16string prog;
        std::string a0 = argv[i];
        if (a0.size() > 2 && a0[1] == ':') {
            prog = widen(a0);
        } else if (host_file(a0)) {
            char buf[4096];
            prog = host_to_dos(realpath(a0.c_str(), buf) ? buf : a0);
        } else {
            // As a shell would: System32, then the Windows directory (regedit, explorer).
            ResolvedPath rp;
            prog = u"C:\\Windows\\System32\\" + widen(a0);
            if (!nt_success(resolve_nt_path(prog, rp)) || !rp.exists) {
                std::u16string other = u"C:\\Windows\\" + widen(a0);
                if (nt_success(resolve_nt_path(other, rp)) && rp.exists) prog = other;
            }
        }
        std::vector<std::u16string> args{prog};
        for (int k = i + 1; k < argc; ++k) args.push_back(widen(argv[k]));
        spec.image = prog;
        spec.cmdline = command_line(args);
        spec.cwd = g_config.cwd;
    }

    // The system account, with the privileges a service starts with (all but a few).
    if (as_system) set_process_token(system_token_state());
    AddressSpace::get().init();
    win32k::session_register();
    trap_init();  // before any Windows code is mapped
    boot(spec);
}
