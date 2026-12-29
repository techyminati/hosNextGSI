// Protected processes: who may start one, and what others may do with it. The rules are ntoskrnl's (protection.cpp).
//
// A level is NT's PS_PROTECTION: the type in bits 0..2 (1: light, 2: full), the signer in bits 4..7. 0: not protected.
#pragma once
#include <string>

#include "../image.hpp"
#include "../nt.hpp"
#include "../thread.hpp"

namespace pn {

// The level of a process, of this session or one that the kernel stands in for.
u8 protection_of(const Process& p);
// What smss.exe asks for when it starts this program at the start of the system; we start it in smss's place.
u8 smss_protection(const std::u16string& image_dos);

// ---- making one ----

constexpr u32 PROCESS_CREATE_FLAGS_PROTECTED_PROCESS = 0x40;
// The level a new process gets. flag: PROCESS_CREATE_FLAGS_PROTECTED_PROCESS; asked: PsAttributeProtectionLevel, or null.
// It fails if the program is not one of those that may run with it.
NTSTATUS new_protection(bool flag, const u8* asked, const Section& program, u8& level);
// Whether this process may let a child of that level inherit whatever is inheritable.
bool may_inherit_all(u8 child);
// What its maker's handles to the new process (or its thread) may do. access: as asked for, then as granted.
NTSTATUS maker_rights(u8 level, bool thread, u32& access);
// For an image that this process is to map: nothing for one without protection.
NTSTATUS check_image(const Section& image);

// ---- using one ----

constexpr u32 PROCESS_TERMINATE = 1, PROCESS_CREATE_THREAD = 2, PROCESS_VM_OPERATION = 8, PROCESS_VM_READ = 0x10, PROCESS_VM_WRITE = 0x20,
              PROCESS_DUP_HANDLE = 0x40, PROCESS_SET_QUOTA = 0x100, PROCESS_SET_INFORMATION = 0x200, PROCESS_QUERY_INFORMATION = 0x400,
              PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
constexpr u32 THREAD_TERMINATE = 1, THREAD_SUSPEND_RESUME = 2, THREAD_GET_CONTEXT = 8, THREAD_SET_CONTEXT = 0x10,
              THREAD_SET_LIMITED_INFORMATION = 0x400, THREAD_DIRECT_IMPERSONATION = 0x200, THREAD_RESUME = 0x1000;

// This process is to get a handle to the object: opened, duplicated, inherited or sent. Only processes and threads are
// looked at. Refused is the whole request, as in NT, not only the rights that are too many.
NTSTATUS open_rights(const Object& o, u32& access);
// Whether a handle to another process, or to a thread of one, carries the rights for what is about to be done with it.
// Handles that lead to no other process are for the caller to judge. If the process has no protection the answer is yes
// and a missing right only goes to the log: our kernel has never looked at them.
NTSTATUS handle_rights(u64 handle, u32 need);

// lsass's way to the memory of a protected client (ksecvm.cpp): the client's side of it.
namespace ke { struct Message; }
void answer_ksec_vm(const ke::Message& q, ke::Message& a);

}  // namespace pn
