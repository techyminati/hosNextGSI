/* PocketNT's place of the signal handler. The kernel has its own, which finds out first whether the fault is one that
 * the program sees at all, and then asks here where the translated code goes on with a fault of the program's.
 * SPDX-License-Identifier: 0BSD
 */

#include <atomic>

#include <oaknut/code_block.hpp>

#include "dynarmic/backend/exception_handler.h"
#include "dynarmic/interface/A32/pocketnt.h"

namespace Dynarmic::Backend {

namespace {

struct TranslatedCode {
    u64 begin, end;
    std::function<FakeCall(u64)> after_fault;
    TranslatedCode* next;
};
std::atomic<TranslatedCode*> all{nullptr};  // read in signal handlers; what is in it stays until the process ends

const TranslatedCode* Find(u64 host_pc) {
    for (auto* i = all.load(std::memory_order_acquire); i; i = i->next) {
        if (host_pc >= i->begin && host_pc < i->end) {
            return i;
        }
    }
    return nullptr;
}

}  // namespace

struct ExceptionHandler::Impl final {
    u64 begin, end;
};

ExceptionHandler::ExceptionHandler() = default;
ExceptionHandler::~ExceptionHandler() = default;

void ExceptionHandler::Register(oaknut::CodeBlock& mem, std::size_t size) {
    const u64 begin = reinterpret_cast<u64>(mem.ptr());
    impl = std::make_unique<Impl>(Impl{begin, begin + size});
}

bool ExceptionHandler::SupportsFastmem() const noexcept {
    return impl != nullptr;
}

void ExceptionHandler::SetFastmemCallback(std::function<FakeCall(u64)> cb) {
    auto* code = new TranslatedCode{impl->begin, impl->end, std::move(cb), all.load()};
    while (!all.compare_exchange_weak(code->next, code)) {
    }
}

}  // namespace Dynarmic::Backend

namespace Dynarmic::A32 {

bool IsTranslatedCode(std::uint64_t host_pc) {
    return Backend::Find(host_pc) != nullptr;
}

std::uint64_t AfterFault(std::uint64_t host_pc) {
    const auto* code = Backend::Find(host_pc);
    return code ? code->after_fault(host_pc).call_pc : 0;
}

}  // namespace Dynarmic::A32
