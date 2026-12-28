#pragma once
#include <ucontext.h>

#include <utility>
#include <vector>

#include "nt.hpp"

namespace pn {

// Windows 11 is made for ARMv8.1 and later: its libraries use the atomic instructions that came with it everywhere, and
// some of ARMv8.3. Phones with Cortex-A53, A57, A72 or A73 (Snapdragon 680, for example) are ARMv8.0, where those
// instructions are illegal. The kernel does their work there. POCKETNT_OLD_CPU=1 makes a newer phone behave as such a one.
bool old_cpu();

// AT_HWCAP, without what the processor is supposed not to have.
unsigned long processor_features();

// Does what the atomic instruction at pc does and goes on behind it. False: it is another instruction. The program's
// memory is used as it is: a fault in it arrives as a signal while this runs.
bool run_atomic(ucontext_t* uc);
bool atomic_only_reads(u32 instruction);
// The same for an address that is not aligned, which processors before ARMv8.4 refuse and x64 programs count on.
bool run_unaligned_atomic(ucontext_t* uc);
// Held for what reaches beyond 16 bytes, which no instruction changes at once. Those that hold it exclude each other; other
// instructions see the two halves change one after the other.
struct SplitLock {
    SplitLock();
    ~SplitLock();
};

// A signal for each of these instructions is slow, and Windows runs millions. So the copies of images that the kernel keeps
// (image.cpp) are changed on such a processor: a jump stands in the place of the instruction, to a piece behind the image
// that does the same with load-exclusive and store-exclusive. Only what is surely code is changed; the rest is left to
// run_atomic. What is after the image is no part of it for the program.
bool no_atomics();  // this processor lacks them, or is supposed to
// The pieces for `image`, which is laid out for its preferred address and not relocated yet. `at` is where they will be, from
// its start. `functions` are start and size of those in tables, `starts` more places where one can begin.
std::vector<u32> replace_atomics(u8* image, u32 size, const std::vector<std::pair<u32, u32>>& functions,
                                 const std::vector<u32>& starts, u32 at);
void pieces_mapped(u64 start, u64 size);
void pieces_unmapped(u64 start);
// A signal can find a thread inside such a piece. This brings it back to where the program believes to be: before the
// instruction, or behind it when its work is done.
void leave_piece(ucontext_t* uc);

}  // namespace pn
