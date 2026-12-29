/* This file is part of the dynarmic project.
 * Copyright (c) 2022 MerryMage
 * SPDX-License-Identifier: 0BSD
 */

#include "dynarmic/backend/arm64/fpsr_manager.h"

#include <oaknut/oaknut.hpp>

#include "dynarmic/backend/arm64/abi.h"

namespace Dynarmic::Backend::Arm64 {

using namespace oaknut::util;

FpsrManager::FpsrManager(oaknut::CodeGenerator& code, size_t state_fpsr_offset)
        : code{code}, state_fpsr_offset{state_fpsr_offset} {}

// PocketNT: the flags only accumulate, so they stay in the host's FPSR as long as translated code runs. It is cleared when
// that begins, and added to the state when it ends (the prelude) or when the program reads FPSCR. Before, every block
// cleared it, and added it to the state in front of each access to memory: some 20 ns a time.
void FpsrManager::Spill() {}

void FpsrManager::Load() {}

void FpsrManager::Collect() {
    code.LDR(Wscratch0, Xstate, state_fpsr_offset);
    code.MRS(Xscratch1, oaknut::SystemReg::FPSR);
    code.ORR(Wscratch0, Wscratch0, Wscratch1);
    code.STR(Wscratch0, Xstate, state_fpsr_offset);
}

void FpsrManager::Overwrite() {
    code.MSR(oaknut::SystemReg::FPSR, XZR);
}

void FpsrManager::GetFpsr(oaknut::WReg dest) {
    code.LDR(dest, Xstate, state_fpsr_offset);
    code.MRS(Xscratch1, oaknut::SystemReg::FPSR);
    code.ORR(dest, dest, Wscratch1);
}

}  // namespace Dynarmic::Backend::Arm64
