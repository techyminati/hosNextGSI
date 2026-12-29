// System call registration and dispatch.
//
// Handlers register by their exported Nt* name. At startup the kernel reads the `svc`
// immediate of each Nt* stub exported by ntdll.dll (and later win32u.dll) to learn the
// service numbers of the Windows build it runs, so no build-specific number is hardcoded.
#pragma once
#include "log.hpp"
#include "thread.hpp"

namespace pn {

// The result goes to x0 whole: win32k services return 64-bit values (LRESULTs, handles).
using Handler = u64 (*)(Call&);

struct SyscallRegistration {
    // Services of win32k run with the user lock, except those with locks of their own.
    enum Locks { UserLock, OwnLocks };
    SyscallRegistration(const char* name, Handler h, Locks locks = UserLock);
};

// Binds every Nt* export of a loaded image that is a system call stub.
void bind_syscalls(u64 image_base, const char* image_name);
void bind_service(u32 ssn, const char* name);  // one that no stub names
void dispatch_syscall(u32 ssn, Call& c);
void log_recent_syscalls(u32 count);  // the last ones, kept at -v and above
const char* syscall_name(u32 ssn);

#define NTSYS(Name)                                                     \
    static ::pn::u64 sys_##Name(::pn::Call& c);                         \
    static ::pn::SyscallRegistration reg_##Name(#Name, sys_##Name);     \
    static ::pn::u64 sys_##Name([[maybe_unused]] ::pn::Call& c)

// Guest pointer helpers used by handlers.
template <typename T>
inline T* out_ptr(u64 p) { return p ? reinterpret_cast<T*>(p) : nullptr; }
// Where the outcome of a request goes. With this bit it is the block of a 32-bit program, {u32 Status, Information}
// (own_status_block in nt/file.cpp), else an IoStatusBlock.
constexpr u64 kNarrowBlock = 1ull << 63;
inline u64 block_address(u64 iosb) { return iosb & ~kNarrowBlock; }
// The status comes last: another thread may be looking at it to learn that the rest is there.
inline void put_iosb(u64 iosb, NTSTATUS s, u64 info) {
    if (!iosb) return;
    if (iosb & kNarrowBlock) {
        auto* io = reinterpret_cast<u32*>(block_address(iosb));
        io[1] = static_cast<u32>(info);
        __atomic_store_n(io, static_cast<u32>(s), __ATOMIC_RELEASE);
        return;
    }
    auto* io = reinterpret_cast<IoStatusBlock*>(iosb);
    io->Information = info;
    __atomic_store_n(&io->Status, static_cast<u32>(s), __ATOMIC_RELEASE);
}
// The full NT path named by an OBJECT_ATTRIBUTES, with RootDirectory resolved.
NTSTATUS object_path(u64 attrs, std::u16string& out);
// The same for an object that is to be made: with an empty name it is unnamed, whatever directory comes with it.
NTSTATUS new_object_path(u64 attrs, std::u16string& out);
// Where an object is that somebody wants to open: behind a directory that does not have it there may be another one.
std::u16string find_behind(const std::u16string& path);
void ensure_namespace();  // the kernel's own directories and objects (nt/system.cpp)
// Looks at objects as NtWaitForMultipleObjects does, without waiting: st::TIMEOUT when not signaled.
NTSTATUS poll_objects(Call& c, const u64* handles, u32 n, bool all, bool alertable);
// Publishes a state for those who subscribed to it (nt/wnf.cpp); with only_after only if that was its last change.
void wnf_init();
u64 temporary_wnf_name();  // of a new state, for as long as the session lives
void forget_wnf(u64 name);  // of such a state, when nobody needs it any more
NTSTATUS publish_wnf(u64 name, const void* data, u32 size, const u32* only_after = nullptr);
// Creates the CSR shared section and API port in the object namespace.
void csr_init();

// For the services that set one of many things: what they do not implement is refused, and logged. "Yes" to something
// that does not happen shows much later and somewhere else (all fibers once had the same stack). Taken without effect
// is only what has a line of its own that says why this does no harm.
inline NTSTATUS refuse_class(const char* service, u32 cls, u32 len) {
    PN_REFUSED("[syscall] %s: class 0x%x with %u bytes is not implemented", service, cls, len);
    return st::INVALID_INFO_CLASS;
}

// Answers of a fixed size, and a UNICODE_STRING with its text behind it. *ret is how long the answer is.
template <typename T>
inline NTSTATUS put_fixed(u64 buf, u32 len, u32* ret, const T& v) {
    if (ret) *ret = sizeof(T);
    if (len < sizeof(T)) return st::INFO_LENGTH_MISMATCH;
    std::memcpy(gp<void>(buf), &v, sizeof(T));
    return st::SUCCESS;
}
inline NTSTATUS put_ustring_info(u64 buf, u32 len, u32* ret, const std::u16string& v) {
    u32 need = sizeof(UnicodeString) + static_cast<u32>(v.size() * 2 + 2);
    if (ret) *ret = need;
    if (len < need) return st::INFO_LENGTH_MISMATCH;
    auto* us = gp<UnicodeString>(buf);
    us->Length = static_cast<u16>(v.size() * 2);
    us->MaximumLength = static_cast<u16>(v.size() * 2 + 2);
    us->Buffer = buf + sizeof(UnicodeString);
    std::memcpy(gp<void>(us->Buffer), v.data(), v.size() * 2);
    *gp<char16_t>(us->Buffer + v.size() * 2) = 0;
    return st::SUCCESS;
}

}  // namespace pn
