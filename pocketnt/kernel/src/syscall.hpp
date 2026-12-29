// System call registration and dispatch.
//
// Handlers register by their exported Nt* name. At startup the kernel reads the `svc`
// immediate of each Nt* stub exported by ntdll.dll (and later win32u.dll) to learn the
// service numbers of the Windows build it runs, so no build-specific number is hardcoded.
#pragma once
#include <string_view>
#include <atomic>

#include "image.hpp"
#include "thread.hpp"

namespace pn {

// The result goes to x0 whole: win32k services return 64-bit values (LRESULTs, handles).
using Handler = u64 (*)(Call&);

struct SyscallRegistration {
    SyscallRegistration(const char* name, Handler h);
};

// Binds every Nt* export of a loaded image that is a system call stub.
void bind_syscalls(u64 image_base, const char* image_name);

// Windows' DLLs call a service with svc #number, which the seccomp filter of trap.cpp turns into a signal. Where Linux does not pass
// every one to the filter, map_image() makes them hvc #number, which no program may use, so that it faults.
constexpr u32 kSvc = 0xD4000001, kHvc = 0xD4000002;
inline bool g_untrapped = false;
constexpr bool is_service_call(u32 insn) { return (insn & 0xFFE0001F) == kSvc || (insn & 0xFFE0001F) == kHvc; }
void dispatch_syscall(u32 ssn, Call& c);
void log_recent_syscalls(u32 count);  // the last ones, kept at -v and above
const char* syscall_name(u32 ssn);
u32 syscall_number(std::string_view name);  // of ntdll.dll

#define NTSYS(Name)                                                     \
    static ::pn::u64 sys_##Name(::pn::Call& c);                         \
    static ::pn::SyscallRegistration reg_##Name(#Name, sys_##Name);     \
    static ::pn::u64 sys_##Name([[maybe_unused]] ::pn::Call& c)

// Guest pointer helpers used by handlers.
template <typename T>
inline T* out_ptr(u64 p) { return p ? reinterpret_cast<T*>(p) : nullptr; }
inline void put_iosb(u64 iosb, NTSTATUS s, u64 info) {
    if (!iosb) return;
    auto* io = reinterpret_cast<IoStatusBlock*>(iosb);
    io->Status = s;
    io->Information = info;
}
// Whether a structure is one that wow64.dll or wow64win.dll made for the call, on the 64-bit stack, or the program's own.
inline bool programs_own(u64 p) { return g_wow && !(t_self && p >= t_self->stack_alloc && p < t_self->stack_base); }

// A handle, an address or a size for the caller, whose 32-bit variable may be what the pointer is to.
inline void put_word(u64 p, u64 v) {
    if (programs_own(p)) *gp<u32>(p) = static_cast<u32>(v);
    else *gp<u64>(p) = v;
}
inline u64 get_word(u64 p) { return programs_own(p) ? *gp<u32>(p) : *gp<u64>(p); }

// The status block of a request whose call returns before it is done. That of a 32-bit program's call is wow64.dll's, and gone
// by then: it begins with the address of the program's own, which has two fields of 32 bits.
struct LateStatus {
    u64 at = 0;
    bool narrow = false;
    void pend() {
        if (!g_wow || !at) return;
        at = *reinterpret_cast<const u32*>(at);
        narrow = true;
    }
    void put(NTSTATUS s, u64 info) const {
        if (!at) return;
        if (narrow) reinterpret_cast<u32*>(at)[1] = static_cast<u32>(info);
        else reinterpret_cast<u64*>(at)[1] = info;
        std::atomic_thread_fence(std::memory_order_release);
        *reinterpret_cast<u32*>(at) = static_cast<u32>(s);  // last: it is what programs watch
    }
};
// The full NT path named by an OBJECT_ATTRIBUTES, with RootDirectory resolved.
NTSTATUS object_path(u64 attrs, std::u16string& out);
// The same for an object that is made: with an empty name it has none, whatever directory is given.
NTSTATUS new_object_path(u64 attrs, std::u16string& out);
void ensure_namespace();  // the kernel's own directories and objects (nt/system.cpp)
// Looks at objects as NtWaitForMultipleObjects does, without waiting: st::TIMEOUT when not signaled.
bool resolve_wait_objects(const u64* handles, u32 n, std::vector<std::shared_ptr<Object>>& out);
NTSTATUS poll_objects(Call& c, const std::vector<std::shared_ptr<Object>>& objs, bool all, bool alertable);
// Creates the CSR shared section and API port in the object namespace.
void csr_init();

}  // namespace pn
