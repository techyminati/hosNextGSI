// NtCreateUserProcess: a new Windows process is a new host process (see spawn.hpp).
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <fcntl.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <thread>

#include "../boot.hpp"
#include "../budget.hpp"
#include "../console.hpp"
#include "../deaths.hpp"
#include "../file.hpp"
#include "../ke.hpp"
#include "../log.hpp"
#include "../spawn.hpp"
#include "../syscall.hpp"
#include "condrv.hpp"
#include "protection.hpp"
#include "security.hpp"
#include "token.hpp"

namespace pn {

namespace {

// RTL_USER_PROCESS_PARAMETERS offsets.
constexpr u32 kFlags = 0x8, kConsoleHandle = 0x10, kStdIn = 0x20, kStdOut = 0x28, kStdErr = 0x30, kCurDir = 0x38,
              kDllPath = 0x50, kImagePath = 0x60, kCmdLine = 0x70, kEnvironment = 0x80, kStartingX = 0x88,
              kShowWindow = 0xA8, kTitle = 0xB0, kDesktop = 0xC0, kShellInfo = 0xD0, kRuntimeData = 0xE0,
              kEnvironmentSize = 0x3F0;

constexpr u32 PROCESS_CREATE_FLAGS_INHERIT_HANDLES = 0x4;
constexpr u32 THREAD_CREATE_FLAGS_CREATE_SUSPENDED = 0x1;
constexpr u32 kObjInherit = 0x2;  // OBJ_INHERIT

// PS_ATTRIBUTE numbers (the low 16 bits of the attribute value).
constexpr u32 PsAttributeToken = 2, PsAttributeClientId = 3, PsAttributeTebAddress = 4, PsAttributeImageName = 5, PsAttributeImageInfo = 6, PsAttributeErrorMode = 9, PsAttributeStdHandleInfo = 10, PsAttributeHandleList = 11, PsAttributeProtectionLevel = 17, PsAttributeJobList = 19;

// PS_CREATE_INFO
constexpr u32 PsCreateFailOnFileOpen = 1, PsCreateFailExeFormat = 3, PsCreateSuccess = 6;

// A UNICODE_STRING in parameters that are normalized (absolute pointers) or not (offsets).
std::string ustr_bytes(u64 pp, u32 off, bool normalized) {
    auto* us = gp<UnicodeString>(pp + off);
    if (!us->Length || !us->Buffer) return {};
    u64 b = normalized ? us->Buffer : pp + us->Buffer;
    return std::string(gp<char>(b), us->Length);
}

std::u16string ustr(u64 pp, u32 off, bool normalized) {
    std::string b = ustr_bytes(pp, off, normalized);
    return std::u16string(reinterpret_cast<const char16_t*>(b.data()), b.size() / 2);
}

void set_create_state(u64 ci, u32 state) {
    if (ci) *gp<u32>(ci + 8) = state;
}

// Waits for the child's exit report and makes the process and its thread signaled.
void reap(std::shared_ptr<Process> proc, std::shared_ptr<Thread> th) {
    block_signals();
    ExitMsg m{};
    size_t got = 0;
    while (got < sizeof(m)) {
        ssize_t n = ::read(proc->ctl, reinterpret_cast<char*>(&m) + got, sizeof(m) - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    bool reported = got == sizeof(m) && m.magic == ExitMsg().magic;
    if (reported && console_enabled()) console_set_cursor(m.cursor_x, m.cursor_y);
    // One that was killed has not tidied up: the session's host does that. Who waits for the process finds nothing of it
    // afterwards, unless the host is gone, too.
    for (int i = 0; !reported && i < 2000 && ke::present(proc->host_pid); ++i) ::usleep(1000);
    std::lock_guard lk(wait_mutex());
    u32 status = proc->exit_status;
    if (status == st::PENDING) status = reported ? m.status : 0xC0000005;  // it died without a word
    proc->exit_status = status;
    proc->exited = true;
    th->exit_status = status;
    th->exited = true;
    ::close(proc->ctl);
    proc->ctl = -1;
    PN_INFO("[process] child %d exited with 0x%x", proc->host_pid, status);
    wake_waiters();
}

}  // namespace

std::shared_ptr<Thread> remote_thread(const std::shared_ptr<Process>& p, u64 tid) {
    auto t = std::make_shared<Thread>();
    t->tid = tid;
    t->remote = p;
    return t;
}

std::shared_ptr<Thread> open_thread(u64 pid, u64 tid) {
    if (auto t = find_thread(tid)) return t;
    u64 of = ke::process_of_thread(tid);
    if (!of || (pid && of != pid)) return nullptr;
    auto p = ke::open_process(of);
    return p && p->remote ? remote_thread(p, tid) : nullptr;
}

std::shared_ptr<Process> remote_process(u64 handle) {
    if (handle == kCurrentProcess) return nullptr;
    auto o = handles().get(handle);
    if (!o || o->type != ObjType::Process) return nullptr;
    auto p = std::static_pointer_cast<Process>(o);
    return p->remote ? p : nullptr;
}

// A child waits until everything about it is set up here; whether its thread runs then is another matter.
static void let_go(Process& child) {
    std::lock_guard lk(wait_mutex());
    const char go = 1;
    if (child.ctl >= 0) ::send(child.ctl, &go, 1, MSG_NOSIGNAL);
}

// Starts the kernel that runs the program, tells it what to run and waits until it is ready to. fds are its
// descriptors; the ones in `owned` are closed here. `place` was taken before anything was encoded for the child: what is
// counts as on its way until the child has it.
static NTSTATUS start_child(const BootSpec& spec, budget::Place& place, std::vector<int> fds, const std::vector<int>& owned,
                            const std::u16string& image_nt, const Section& sec, std::shared_ptr<Process>& proc, std::shared_ptr<Thread>& th) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return st::INSUFFICIENT_RESOURCES;
    fds[kChildCtlFd] = sv[1];
    int pid = spawn_child(fds);
    place.used();
    ::close(sv[1]);
    for (int d : owned) ::close(d);
    if (pid <= 0) {
        ::close(sv[0]);
        return st::INSUFFICIENT_RESOURCES;
    }
    int ctl = sv[0];
    std::string data = encode_spec(spec);
    u32 len = static_cast<u32>(data.size());
    data.insert(0, reinterpret_cast<const char*>(&len), sizeof(len));
    ReadyMsg ready{};
    bool ok = ::send(ctl, data.data(), data.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(data.size());
    size_t got = 0;
    while (ok && got < sizeof(ready)) {
        pollfd p{ctl, POLLIN, 0};
        int r = poll(&p, 1, 30000);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            ok = false;
            break;
        }
        ssize_t n = ::read(ctl, reinterpret_cast<char*>(&ready) + got, sizeof(ready) - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            ok = false;
            break;
        }
        got += static_cast<size_t>(n);
    }
    if (!ok || ready.magic != ReadyMsg().magic) {
        kill_at_boundary(pid);
        ::close(ctl);
        PN_INFO("[process] child %d for %s did not start", pid, narrow(image_nt).c_str());
        return 0xC0000142;  // STATUS_DLL_INIT_FAILED
    }

    proc = std::make_shared<Process>();
    proc->remote = true;
    proc->host_pid = pid;
    proc->pid = static_cast<u64>(pid) * 8;
    proc->peb = ready.peb;
    proc->params = ready.params;
    proc->peb32 = ready.peb32;
    proc->params32 = ready.params32;
    proc->main_tid = ready.tid;
    proc->image_path = image_nt;
    proc->command_line = spec.cmdline;
    proc->ctl = ctl;
    proc->image = image_information(sec.img);
    proc->image.TransferAddress = sec.img.image_base + sec.img.entry_rva;
    ke::adopt_process(proc->pid, proc);
    th = std::make_shared<Thread>();
    th->tid = ready.tid;
    th->remote = proc;
    return st::SUCCESS;
}

NTSTATUS start_console_host(const std::shared_ptr<File>& server) {
    const std::u16string image = u"\\??\\C:\\Windows\\System32\\conhost.exe";
    NTSTATUS s;
    auto sec = open_image_section(image, s);
    if (!sec) return s;
    BootSpec spec;
    spec.child = true;
    spec.parent_pid = process().pid;
    spec.token = token_state(process_token().get());
    spec.image = image.substr(4);
    spec.cmdline = image + u" 0x4";  // the handle of the server object
    spec.cwd = u"C:\\Windows";
    spec.console = ~0ull;
    spec.console_windows = true;
    SpecHandle h;
    h.value = 4;
    h.access = 0x1F01FF;
    std::vector<int> own;
    budget::Place place(image);
    if (!place || !ke::encode_object(server, h, own)) return st::INSUFFICIENT_RESOURCES;
    h.fd = 0;
    spec.handles.push_back(h);
    std::shared_ptr<Process> proc;
    std::shared_ptr<Thread> th;
    s = start_child(spec, place, {0, 1, 2, -1, own[0]}, own, image, *sec, proc, th);
    if (!nt_success(s)) return s;
    std::thread(reap, proc, th).detach();
    let_go(*proc);
    PN_INFO("[process] started the console host as child %d", proc->host_pid);
    return st::SUCCESS;
}

// (ProcessHandle, ThreadHandle, ProcessDesiredAccess, ThreadDesiredAccess, ProcessObjectAttributes,
//  ThreadObjectAttributes, ProcessFlags, ThreadFlags, ProcessParameters, CreateInfo, AttributeList)
NTSYS(NtCreateUserProcess) {
    u32 paccess = c.arg32(2), taccess = c.arg32(3);
    u32 pflags = c.arg32(6), tflags = c.arg32(7);
    u64 pp = c.arg(8), ci = c.arg(9), al = c.arg(10);
    if (!pp) return st::INVALID_PARAMETER;
    if (c.arg(4))
        if (NTSTATUS s = may_own(gp<ObjectAttributes>(c.arg(4))->SecurityDescriptor, u"a new process"); !nt_success(s)) return s;

    // The attribute list: the image name in, the client id and image information out.
    std::u16string image_nt;
    u64 client_id = 0, image_info = 0, teb_out = 0;
    std::shared_ptr<Object> token;
    std::vector<u64> list;  // the handles to inherit, if not all that can be
    bool listed = false;
    std::vector<std::shared_ptr<Object>> jobs;
    u32 error_mode = process().cell->kept.error_mode;
    u8 asked = 0, level = 0;  // of protection
    bool asks = false;
    u32 std_info[2] = {0, 0};  // whether to hand on our standard handles (1: if the image is of this subsystem, 2: always)
    if (al) {
        u64 total = *gp<u64>(al);
        for (u64 a = al + 8; a + 32 <= al + total; a += 32) {
            u64 attr = *gp<u64>(a), size = *gp<u64>(a + 8), val = *gp<u64>(a + 16);
            switch (attr & 0xFFFF) {
                case PsAttributeImageName:
                    image_nt.assign(gp<char16_t>(val), size / 2);
                    break;
                case PsAttributeToken:
                    token = handles().get(val);
                    if (token && token->type != ObjType::Token) token = nullptr;
                    break;
                case PsAttributeClientId:
                    if (size >= 16) client_id = val;
                    break;
                case PsAttributeImageInfo:
                    if (size >= sizeof(SectionImageInformation)) image_info = val;
                    break;
                case PsAttributeTebAddress:
                    if (size >= 8) teb_out = val;
                    break;
                case PsAttributeErrorMode:  // CREATE_DEFAULT_ERROR_MODE
                    if (size >= 4) error_mode = *gp<u32>(val);
                    break;
                case PsAttributeStdHandleInfo:
                    if (size >= 8) std::memcpy(std_info, gp<void>(val), 8);
                    break;
                case PsAttributeHandleList:
                    listed = true;
                    for (u64 k = 0; k + 8 <= size; k += 8) list.push_back(*gp<u64>(val + k));
                    break;
                case PsAttributeProtectionLevel:
                    asks = true;
                    asked = static_cast<u8>(val);
                    break;
                case PsAttributeJobList:
                    for (u64 k = 0; k + 8 <= size; k += 8) {
                        auto o = handles().get(*gp<u64>(val + k));
                        if (!o || o->type != ObjType::Job) return st::INVALID_HANDLE;
                        jobs.push_back(o);
                    }
                    break;
                default:
                    PN_TRACE("    process attribute %llx size %llx value %llx", (unsigned long long)attr,
                             (unsigned long long)size, (unsigned long long)val);
                    break;
            }
        }
    }
    while (!image_nt.empty() && image_nt.back() == 0) image_nt.pop_back();
    if (image_nt.empty()) return st::INVALID_PARAMETER;

    // The image must be one we can run.
    NTSTATUS s;
    auto sec = open_image_section(image_nt, s);
    if (!sec) {
        set_create_state(ci, s == 0xC000012F || s == st::INVALID_IMAGE_FORMAT ? PsCreateFailExeFormat
                                                                               : PsCreateFailOnFileOpen);
        if (ci && s != 0xC000012F && s != st::INVALID_IMAGE_FORMAT) *gp<u64>(ci + 0x10) = 0;  // FileHandle
        PN_INFO("[process] cannot start %s: 0x%x", narrow(image_nt).c_str(), s);
        return s;
    }
    if (!sec->img.runs()) {
        set_create_state(ci, PsCreateFailExeFormat);
        PN_INFO("[process] %s is not an ARM program (machine %x)", narrow(image_nt).c_str(), sec->img.machine);
        return st::INVALID_IMAGE_FORMAT;
    }

    s = new_protection(pflags & PROCESS_CREATE_FLAGS_PROTECTED_PROCESS, asks ? &asked : nullptr, *sec, level);
    if (nt_success(s) && pflags & PROCESS_CREATE_FLAGS_INHERIT_HANDLES && !listed && !may_inherit_all(level)) s = st::INVALID_PARAMETER;
    if (!paccess) paccess = 0x1FFFFF;
    if (!taccess) taccess = 0x1FFFFF;
    if (nt_success(s)) s = maker_rights(level, false, paccess);
    if (nt_success(s)) s = maker_rights(level, true, taccess);
    if (!nt_success(s)) return s;

    // What the child is told.
    bool normalized = *gp<u32>(pp + kFlags) & 1;
    BootSpec spec;
    spec.child = true;
    spec.parent_pid = process().pid;
    spec.error_mode = error_mode;
    spec.suspended = tflags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED;
    spec.protection = level;
    spec.token = token_state(token ? token.get() : process_token().get());
    spec.image = image_nt.rfind(u"\\??\\", 0) == 0 ? image_nt.substr(4) : image_nt;
    spec.cmdline = ustr(pp, kCmdLine, normalized);
    spec.cwd = ustr(pp, kCurDir, normalized);
    spec.dll_path = ustr(pp, kDllPath, normalized);
    spec.title = ustr(pp, kTitle, normalized);
    spec.desktop = ustr(pp, kDesktop, normalized);
    spec.shell_info = ustr(pp, kShellInfo, normalized);
    spec.runtime_data = ustr_bytes(pp, kRuntimeData, normalized);
    spec.window.assign(gp<char>(pp + kStartingX), kShowWindow + 4 - kStartingX);
    spec.process_flags = pflags;
    if (u64 env = *gp<u64>(pp + kEnvironment)) {
        if (!normalized) env += pp;
        u64 bytes = *gp<u64>(pp + kEnvironmentSize);
        if (!bytes) {  // find the double NUL
            u64 e = env;
            while (*gp<char16_t>(e) || *gp<char16_t>(e + 2)) e += 2;
            bytes = e - env + 4;
        }
        spec.environment.assign(gp<char16_t>(env), bytes / 2);
    }
    spec.std_in = *gp<u64>(pp + kStdIn);
    spec.std_out = *gp<u64>(pp + kStdOut);
    spec.std_err = *gp<u64>(pp + kStdErr);
    if ((std_info[0] & 3) == 2 || ((std_info[0] & 3) == 1 && std_info[1] == sec->img.subsystem)) {
        const u64 own = *gp<u64>(process().peb + 0x20);  // PEB.ProcessParameters
        spec.std_in = *gp<u64>(own + kStdIn);
        spec.std_out = *gp<u64>(own + kStdOut);
        spec.std_err = *gp<u64>(own + kStdErr);
    }
    spec.console = *gp<u64>(pp + kConsoleHandle);
    spec.console_windows = g_config.console_windows;
    if (console_enabled()) {
        ConsoleState cs = console_state();
        spec.cursor_x = cs.cx;
        spec.cursor_y = cs.cy;
        spec.attr = cs.attr;
        spec.in_cp = cs.in_cp;
        spec.out_cp = cs.out_cp;
        spec.in_mode = cs.in_mode;
        spec.out_mode = cs.out_mode;
        spec.con_title = cs.title;
    }

    budget::Place place(image_nt);
    if (!place) return st::INSUFFICIENT_RESOURCES;

    // Handles that go along: inheritable ones when asked, the std handles and the console always.
    std::vector<int> fds = {0, 1, 2, -1};
    std::vector<int> owned;  // descriptors we dup'ed for the child
    std::vector<u64> seen;
    auto pass = [&](u64 value) {
        if (!value || value >= 0xFFFFFFFFull || std::find(seen.begin(), seen.end(), value) != seen.end()) return;
        seen.push_back(value);
        HandleEntry e;
        if (!handles().entry(value, e)) return;
        SpecHandle h;
        h.value = value;
        h.access = e.access;
        h.attributes = e.attributes;
        std::vector<int> own;
        if (!ke::encode_object(e.obj, h, own)) {
            PN_TRACE("    handle %llx (%s) is not passed on", (unsigned long long)value, type_name(e.obj->type));
            return;
        }
        for (int d : own) {
            h.fd = static_cast<int>(fds.size()) - kChildFirstInheritedFd;
            owned.push_back(d);
            fds.push_back(d);
        }
        spec.handles.push_back(std::move(h));
    };
    if (pflags & PROCESS_CREATE_FLAGS_INHERIT_HANDLES)
        for (auto& [value, e] : handles().snapshot())
            if (e.attributes & kObjInherit && (!listed || std::find(list.begin(), list.end(), value) != list.end())) pass(value);
    pass(spec.std_in);
    pass(spec.std_out);
    pass(spec.std_err);
    pass(spec.console);

    std::shared_ptr<Process> proc;
    std::shared_ptr<Thread> th;
    s = start_child(spec, place, fds, owned, image_nt, *sec, proc, th);
    if (!nt_success(s)) return s;
    // Its descriptor: what its maker gives it, or else what the user it runs as has for new objects.
    const u64 sd = c.arg(4) ? gp<ObjectAttributes>(c.arg(4))->SecurityDescriptor : 0;
    const Token& user = token ? static_cast<Token&>(*token) : *process_token();
    secure(*proc, sd, true, user);
    // Its token's is what the token itself has for new objects (ntoskrnl inserts it as if it were made by the new process).
    Token its;
    its.process = proc;
    secure(its, 0, true, user);
    if (proc->cell) {
        ke::Guard g;
        ke::Job* mine = process().cell->job;
        bool breaks_away = mine && (mine->flags() & 0x1000 /*SILENT_BREAKAWAY_OK*/ || (pflags & 1 && mine->flags() & 0x800));
        if (mine && !breaks_away) ke::join(proc->cell, mine);
        for (auto& o : jobs)
            if (!ke::in_job(proc->cell, o->cell->job)) ke::join(proc->cell, o->cell->job);
    }

    *gp<u64>(c.arg(0)) = handles().insert(proc, paccess);
    *gp<u64>(c.arg(1)) = handles().insert(th, taccess);
    if (client_id) {
        *gp<u64>(client_id) = proc->pid;
        *gp<u64>(client_id + 8) = th->tid;
    }
    if (image_info) std::memcpy(gp<void>(image_info), &proc->image, sizeof(proc->image));
    if (teb_out) *gp<u64>(teb_out) = 0;
    if (ci) {
        set_create_state(ci, PsCreateSuccess);
        std::memset(gp<void>(ci + 0x10), 0, 0x48);
        *gp<u32>(ci + 0x10) = !level ? 0 : (level & 7) == 1 ? 0x11 : 1;  // InitFlags: protected, light
        *gp<u64>(ci + 0x28) = proc->params;  // UserProcessParametersNative
        *gp<u32>(ci + 0x34) = 1;             // CurrentParameterFlags: normalized
        *gp<u64>(ci + 0x38) = proc->peb;     // PebAddressNative
        *gp<u32>(ci + 0x30) = static_cast<u32>(proc->params32);  // UserProcessParametersWow64, PebAddressWow64
        *gp<u32>(ci + 0x40) = static_cast<u32>(proc->peb32);
    }
    std::thread(reap, proc, th).detach();
    let_go(*proc);
    PN_INFO("[process] started %s as child %d: %s", narrow(spec.image).c_str(), proc->host_pid, narrow(spec.cmdline).c_str());
    return st::SUCCESS;
}

NTSTATUS control_remote(Thread& th, bool suspend, u32& previous) {
    ke::Message q, a;
    q.op = RpcOp::ControlThread;
    q.a[0] = th.tid;
    q.a[1] = suspend;
    const bool answered = ke::call(th.remote->host_pid, q, a);
    previous = answered ? static_cast<u32>(a.a[0]) : 0;
    if (answered && a.status != st::THREAD_IS_TERMINATING) return a.status;
    return suspend ? st::THREAD_IS_TERMINATING : st::SUCCESS;  // it has ended: nothing to resume is no error
}

}  // namespace pn
