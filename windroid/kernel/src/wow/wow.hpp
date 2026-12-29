// Processes of 32-bit programs (WOW64).
//
// An ARM32 program runs in a process with both worlds, as on Windows: the 64-bit ntdll.dll loads wow64.dll, that turns
// the 32-bit services into 64-bit ones, and wowarmhw.dll goes to and from 32-bit code. Those are the system's files and
// run as they are. What Windows' kernel does for such a process is here: the 32-bit PEB, TEBs and parameters
// (process.cpp), and the processor's part (engine.cpp). wowarmhw.dll enters 32-bit code with `svc #0xffff`, for which
// the ARM64 kernel changes to AArch32; phones' processors have no AArch32 any more, so the code is translated.
//
// Nothing of this exists in the process of an ARM64 program: active() is false there, for good.
#pragma once
#include <utility>
#include <initializer_list>
#include <memory>

#include "../thread.hpp"
#include "../vm.hpp"

namespace pn::wow {

extern bool g_active;
inline bool active() { return __builtin_expect(g_active, false); }

// What a 32-bit program is told that it can use ends here, and everything it has to see lies below.
constexpr u64 kEnd = 0x7FFF0000;
constexpr u64 kZeroBits = 0x7FFFFFFF;  // the same for the placement of memory
inline u64 zero_bits() { return active() ? kZeroBits : 0; }

constexpr u64 kStack64 = 256 * 1024;  // of a 32-bit thread; it asks for the size of its 32-bit one
constexpr u64 kTeb32 = 0x2000;  // from the 64-bit TEB to the 32-bit one (TEB.WowTebOffset)

// When the system starts: the parts of the registry that both kinds of programs share (links.cpp).
void share_registry();

// ---- the process (process.cpp) ----
void begin();  // before the program or anything it sees is mapped
void setup_process(u64 peb, u64 params, u64 image_base, const ImageInfo& exe);
u64 peb32();   // 0 in the process of an ARM64 program
u64 params32();
// The 32-bit TEB and stack of a thread whose 64-bit ones are there.
NTSTATUS setup_thread(Thread& th, u64 stack_reserve);
void thread_id(Thread& th);                          // it has got one
void start_context(Thread& th, u64 start, u64 param);  // where its 32-bit code begins
void image_mapped(const Section& sec, u64 base);
// A view of these parts of the session's memory for 32-bit code, to read: what to subtract from their addresses.
u64 shared_view(std::initializer_list<std::pair<u64, u64>> parts);
// The 32-bit registers of a thread (ThreadWow64Context): a CONTEXT of ARM, whose flags say what is asked for.
NTSTATUS get_context(Thread& th, u64 context, u32 len, u32* ret);
NTSTATUS set_context(Thread& th, u64 context, u32 len);
// Who called, for the log: " kernelbase.dll+1234 ...", the nearest first. Microsoft's 32-bit code keeps {the caller's r11, return
// address} where r11 points. Without r11: of the calling thread, which has left 32-bit code for a service.
std::string callers(u32 r11);
std::string callers();
// Where a thread keeps things for 32-bit code.
namespace teb32 {
constexpr u32 ExceptionList = 0x0, StackBase = 0x4, StackLimit = 0x8, Self = 0x18, ClientId = 0x20, ThreadLocalStoragePointer = 0x2C,
              Peb = 0x30, CurrentLocale = 0xC4, ActivationStack = 0x184, ActivationContextStackPointer = 0x1A8, GdiTebBatch = 0x1D4,
              RealClientId = 0x6B4, StaticUnicodeString = 0xBF8, StaticUnicodeBuffer = 0xC00, DeallocationStack = 0xE0C,
              TlsSlots = 0xE10, GdiBatchCount = 0xF70, GuaranteedStackBytes = 0xF78, TlsExpansionSlots = 0xF94, SameTebFlags = 0xFCA, WowTebOffset = 0xFDC;
}
inline u64 teb_of(const Thread& th) { return th.teb + kTeb32; }

// ---- the processor (engine.cpp) ----
constexpr const char* kEnter = "wow64!enter";  // the service behind svc #0xffff
// A signal for a thread that is in 32-bit code or on the way there. It stops soon, and looks then at what is wanted of
// it. False if it is somewhere else.
bool stopping();
u64 entry();  // the svc that leads to 32-bit code; 0 before the first time
u32 exception_dispatcher();  // of the 32-bit ntdll
bool in_guest_access(u64 pc);  // the kernel touches the program's memory there on the program's behalf
// The 32-bit code of this thread did this. False if there is none.
bool fault(ucontext_t* uc, const ExceptionRecord& rec);
// This memory has gone, or may have other code in it now.
void code_changed(u64 start, u64 size);
// For the log: how many there are, the memory they take, and the blocks of code in them.
void log_engine();

}  // namespace pn::wow
