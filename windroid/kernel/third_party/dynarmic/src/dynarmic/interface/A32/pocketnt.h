/* What PocketNT needs of the engine besides its interface. A Jit is never destroyed once it has been made.
 * SPDX-License-Identifier: 0BSD
 */

#pragma once

#include <cstdint>

namespace Dynarmic::A32 {

// Is this address in the code that a Jit has made?
bool IsTranslatedCode(std::uint64_t host_pc);

// Where the host goes on after the program's own fault at host_pc. With leave_on_fastmem_failure that is the way out of
// translated code, and the state is the one before the instruction. Without, it is code that calls the MemoryRead or
// MemoryWrite callback, and leaves in the same way if that halts with MemoryAbort.
std::uint64_t AfterFault(std::uint64_t host_pc);

}  // namespace Dynarmic::A32
