/* This file is part of the dynarmic project.
 * Copyright (c) 2022 MerryMage
 * SPDX-License-Identifier: 0BSD
 */

#pragma once

#include <mcl/stdint.hpp>

namespace oaknut {
struct CodeGenerator;
struct WReg;
}  // namespace oaknut

namespace Dynarmic::Backend::Arm64 {

class FpsrManager {
public:
    explicit FpsrManager(oaknut::CodeGenerator& code, size_t state_fpsr_offset);

    void Spill();
    void Load();
    void Collect();    // what the state says is right after it
    void Overwrite();  // the state is written now

    void GetFpsr(oaknut::WReg);

private:
    oaknut::CodeGenerator& code;
    size_t state_fpsr_offset;
};

}  // namespace Dynarmic::Backend::Arm64
