// A minimal stand-in for the Windows client/server runtime server (csrss).
//
// ntdll connects every Win32 process to csrss: it opens the session's
// SharedSection, connects to ApiPort with NtConnectPort, maps the shared
// section read-only and from then on sends API messages with
// NtAlpcSendWaitReceivePort. kernelbase reads its static server data (the
// Windows directory, the named object directory, ...) out of the shared
// section through PEB.ReadOnlyStaticServerData.
//
// We have no server process, so the kernel answers in place: the shared
// section is built here, the port is an object whose messages are handled
// synchronously by the sending thread.
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstring>
#include <mutex>

#include "../boot.hpp"
#include "../image.hpp"
#include "../log.hpp"
#include "../owner.hpp"
#include "../syscall.hpp"
#include "../win32k/win32k.hpp"
#include "../thread.hpp"
#include "../vm.hpp"
#include "alpc.hpp"
#include "condrv.hpp"

namespace pn {

namespace {

constexpr u64 kSharedSize = 0x10000;
constexpr u64 kServerBase = 0x7FF000000000ull;  // where the shared section is "in the server"
constexpr u64 kCsrProcessId = 0x1F0;  // reported as the server's process id

// PORT_MESSAGE (64-bit) followed by the CSR API header.
namespace msg {
constexpr u64 DataLength = 0x00;   // u16
constexpr u64 TotalLength = 0x02;  // u16
constexpr u64 Type = 0x04;         // u16
constexpr u64 ClientId = 0x08;     // CLIENT_ID
constexpr u64 MessageId = 0x18;    // u32
constexpr u64 CaptureBuffer = 0x28;
constexpr u64 ApiNumber = 0x30;    // u32: server dll index << 16 | api
constexpr u64 ReturnValue = 0x34;  // NTSTATUS
constexpr u64 Data = 0x40;         // API-specific body
}  // namespace msg

constexpr u16 kLpcReply = 2;

struct CsrPort : PortObject {
    CsrPort() : PortObject(nullptr) {}
};

struct SharedSection {
    std::shared_ptr<Section> section;
    std::shared_ptr<PortObject> dwm;
    std::shared_ptr<CsrPort> port;  // the namespace holds named objects weakly
    u8* host = nullptr;  // our writable alias
    u64 guest = 0;       // the server's address of the section
    u64 used = 0;
    u64 static_server_data = 0;  // guest address of the PVOID[] indexed by server dll

    u64 alloc(u64 n, u64 align = 8) {
        used = align_up(used, align);
        u64 at = used;
        used += n;
        if (used > kSharedSize) fatal("CSR shared section is full");
        return at;
    }
    // Writes a counted UTF-16 string into the section and a UNICODE_STRING describing it at off.
    void ustr(u64 off, const std::u16string& s) {
        u64 bytes = s.size() * 2;
        u64 at = alloc(bytes + 2, 2);
        std::memcpy(host + at, s.data(), bytes);
        *reinterpret_cast<u16*>(host + off) = static_cast<u16>(bytes);
        *reinterpret_cast<u16*>(host + off + 2) = static_cast<u16>(bytes + 2);
        *reinterpret_cast<u64*>(host + off + 8) = guest + at;
    }
};

SharedSection& shared() {
    static SharedSection ss;
    static std::once_flag once;
    std::call_once(once, [] {
        auto sec = std::make_shared<Section>();
        sec->size = kSharedSize;
        sec->prot = PAGE_READWRITE;
        sec->attrs = 0x8000000;  // SEC_COMMIT
        sec->fd = static_cast<int>(syscall(SYS_memfd_create, "csr-shared", MFD_CLOEXEC));
        if (sec->fd < 0 || ftruncate(sec->fd, kSharedSize) != 0) fatal("cannot create the CSR shared section");
        void* host = mmap(nullptr, kSharedSize, PROT_READ | PROT_WRITE, MAP_SHARED, sec->fd, 0);
        if (host == MAP_FAILED) fatal("cannot map the CSR shared section");
        ss.section = sec;
        ss.host = static_cast<u8*>(host);
        // Pointers inside are server addresses. Clients relocate them by (their view - this base), so the
        // view may go anywhere and this base is only a name.
        ss.guest = kServerBase;

        // PVOID ReadOnlyStaticServerData[16], one per server dll; 1 is basesrv.
        u64 table = ss.alloc(16 * 8);
        ss.static_server_data = ss.guest + table;

        // BASE_STATIC_SERVER_DATA. The leading fields have kept their layout since NT 4.
        constexpr u64 kBaseSize = 0x1000;
        u64 base = ss.alloc(kBaseSize, 16);
        u8* b = ss.host + base;
        ss.ustr(base + 0x00, u"C:\\Windows");
        ss.ustr(base + 0x10, u"C:\\Windows\\system32");
        ss.ustr(base + 0x20, session_path(u"\\BaseNamedObjects"));
        *reinterpret_cast<u16*>(b + 0x30) = 10;                                     // WindowsMajorVersion
        *reinterpret_cast<u16*>(b + 0x32) = 0;                                      // WindowsMinorVersion
        *reinterpret_cast<u16*>(b + 0x34) = static_cast<u16>(g_config.build);       // BuildNumber
        // INIFILE_MAPPING {FileNames, DefaultFileNameMapping, WinIniFileMapping}: nothing is mapped to
        // the registry, so .ini files are just files.
        *reinterpret_cast<u64*>(b + 0x170) = ss.guest + ss.alloc(0x20, 16);
        // The user's NLS settings come next, and later builds keep fewer of them: what follows has moved.
        const u64 tail = windows_mobile() ? 0xB30 : 0x9C8;
        // TermsrvClientTimeZoneId: no remote client whose time zone goes before the machine's.
        *reinterpret_cast<u32*>(b + tail) = ~0u;
        ss.ustr(base + tail + 0x10, u"\\Sessions\\" + widen(std::to_string(owner().session)) + u"\\AppContainerNamedObjects");
        // kernelbase relocates the string pointers above by (where the server says this block is) minus
        // this self pointer, so it must hold the block's own address.
        *reinterpret_cast<u64*>(b + tail + 0x20) = ss.guest + base;
        ss.ustr(base + tail + 0x28, session_path(u"\\BaseNamedObjects"));  // UserObjectsDirectory
        reinterpret_cast<u64*>(ss.host + table)[1] = ss.guest + base;

        std::shared_ptr<Object> ex;
        Namespace::get().insert(session_path(u"\\Windows\\SharedSection"), sec, ex);
        ss.port = std::make_shared<CsrPort>();
        Namespace::get().insert(session_path(u"\\Windows\\ApiPort"), ss.port, ex);
        ss.dwm = std::make_shared<PortObject>(nullptr);
        ss.dwm->dwm = true;
        Namespace::get().insert(session_path(u"\\Windows\\DwmApiPort"), ss.dwm, ex);
    });
    return ss;
}

NTSTATUS handle_api(u64 m) {
    u32 api = *gp<u32>(m + msg::ApiNumber);
    u32 dll = api >> 16, number = api & 0xFFFF;
    PN_TRACE("    csr api %u:%u", dll, number);
    switch (api) {
        case 0x00000000: {  // csrsrv ClientConnect: {ServerDllIndex, ConnectionInfo, ConnectionInfoSize}
            u32 server = *gp<u32>(m + msg::Data);
            u64 info = *gp<u64>(m + msg::Data + 8);
            u32 size = *gp<u32>(m + msg::Data + 0x10);
            if (server == 3 && info) return win32k::user_connect(info, size);  // the user server (winsrv)
            return st::SUCCESS;
        }
        case 0x0001001E: {
            // basesrv SxsCreateActivationContext, for a manifest found in a file or a resource. The
            // context every process starts with covers what manifests ask for, so all share it; it is
            // not a mapped view, so releasing it does nothing.
            u64 out = *gp<u64>(m + msg::Data + 0xB8);
            if (out) *gp<u64>(out) = *gp<u64>(*gp<u64>(t_self->teb + 0x60) + 0x2F8);
            return st::SUCCESS;
        }
        case 0x00030401: {
            // winsrv EndConsoleTask {status, window, process id, event, flags}: Ctrl+C or Ctrl+Break in a
            // console window, or it is being closed. Its host asks this for each program there.
            u64 pid = *gp<u64>(m + msg::Data + 0x10);
            u32 event = *gp<u32>(m + msg::Data + 0x18);
            return console_control(pid, event) ? st::SUCCESS : st::UNSUCCESSFUL;
        }
        default:
            PN_INFO("[csr] api %u:%u not handled", dll, number);
            return st::SUCCESS;
    }
}

}  // namespace

// Called while the namespace is being populated, so the section and port exist before ntdll looks.
void csr_init() { shared(); }

NTSYS(NtConnectPort) {
    // (PortHandle, PortName, SecurityQos, ClientView, ServerView, MaxMessageLength, ConnectionInformation,
    //  ConnectionInformationLength)
    SharedSection& ss = shared();
    std::u16string path = read_ustr(c.arg(1));
    auto o = Namespace::get().lookup(path);
    if (!o || o->type != ObjType::Port || static_cast<PortObject*>(o.get())->port) return lpc_connect(c, path);  // not ours
    if (static_cast<PortObject*>(o.get())->dwm) {
        if (u64 mml = c.arg(5)) *gp<u32>(mml) = 0x1000;
        *gp<u64>(c.arg(0)) = handles().insert(o, 0x1F0001);
        return st::SUCCESS;
    }

    // The client's port memory: map its section and tell it where, at the same address on "both sides".
    if (u64 view = c.arg(3)) {
        NTSTATUS s;
        auto sec = ref_as<Section>(*gp<u64>(view + 0x08), ObjType::Section, s);
        if (!sec) return s;
        u64 size = *gp<u64>(view + 0x18);
        if (!size) size = sec->size;
        u64 base = 0;
        s = AddressSpace::get().map_view(base, size, MEM_MAPPED, PAGE_READWRITE, sec->fd, 0, true, sec, 0);
        if (!nt_success(s)) return s;
        *gp<u64>(view + 0x18) = size;
        *gp<u64>(view + 0x20) = base;
        *gp<u64>(view + 0x28) = base;
    }
    if (u64 sv = c.arg(4)) {  // REMOTE_PORT_VIEW {Length, ViewSize, ViewBase}: the server shares nothing
        *gp<u64>(sv + 0x08) = 0;
        *gp<u64>(sv + 0x10) = 0;
    }
    if (u64 mml = c.arg(5)) *gp<u32>(mml) = 0x3B8;
    // CSR_API_CONNECTINFO {SharedSectionBase, SharedStaticServerData, SharedSectionHeap, DebugFlags,
    //                      SizeOfPebData, SizeOfTebData, NumberOfServerDllNames, ServerProcessId}
    if (u64 info = c.arg(6)) {
        u32 len = c.arg(7) ? *gp<u32>(c.arg(7)) : 0;
        std::memset(gp<void>(info), 0, len);
        if (len >= 0x18) {
            *gp<u64>(info + 0x00) = ss.guest;
            *gp<u64>(info + 0x08) = ss.static_server_data;
            *gp<u64>(info + 0x10) = 0;
        }
        if (len >= 0x30) *gp<u64>(info + 0x28) = kCsrProcessId;
    }
    *gp<u64>(c.arg(0)) = handles().insert(o, 0x1F0001);
    return st::SUCCESS;
}

NTSYS(NtSecureConnectPort) {
    // Same as NtConnectPort with a RequiredServerSid inserted after ServerView.
    PN_INFO("[port] NtSecureConnectPort to %s", narrow(read_ustr(c.arg(1))).c_str());
    return st::OBJECT_NAME_NOT_FOUND;
}

// The desktop window manager's port: win32k/dwm.cpp. The message is
// {header, u32 function, HRESULT, the request}, and comes back with the answer.
NTSTATUS dwm_send(u64 send, u64 recv) {
    if (!send) return st::INVALID_PARAMETER;
    u32 total = *gp<u16>(send + msg::TotalLength);
    if (total < 0x30) return st::INVALID_PARAMETER;
    u32 result = win32k::dwm_request(send + 0x30, total - 0x30);
    if (recv) {
        if (recv != send) std::memmove(gp<void>(recv), gp<void>(send), total);
        *gp<u16>(recv + msg::Type) = kLpcReply;
        *gp<u32>(recv + 0x2C) = result;
    }
    return st::SUCCESS;
}

NTSTATUS csr_send(u64 h, u64 send, u64 recv) {
    NTSTATUS s;
    auto port = ref_as<CsrPort>(h, ObjType::Port, s);
    if (!port) return s;
    if (!send) return st::INVALID_PARAMETER;
    NTSTATUS result = handle_api(send);
    if (recv) {
        if (recv != send) {
            u16 total = *gp<u16>(send + msg::TotalLength);
            std::memmove(gp<void>(recv), gp<void>(send), total);
        }
        *gp<u16>(recv + msg::Type) = kLpcReply;
        *gp<u32>(recv + msg::ReturnValue) = result;
    }
    return st::SUCCESS;
}

}  // namespace pn
