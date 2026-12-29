// The security manager of Windows 10 Mobile, \Device\SecMgr.
//
// Its driver watches the start of processes and gives each program the "chamber" (an account and a set of
// capabilities) that the registry has for it under SOFTWARE\Microsoft\SecurityManager. SecRuntime.dll and
// PreAuthz.dll tell it when that has changed, and AccountProvSvc, which makes the phone's accounts and which most
// services wait for, has it set the permissions of the directories where volumes are mounted.
// Every process here runs as one Android user, so nothing is refused, and nothing is remembered.
#include <algorithm>
#include <cstring>
#include "../file.hpp"
#include "../log.hpp"
#include "../registry.hpp"
#include "../syscall.hpp"
#include "security.hpp"

namespace pn {

constexpr u32 kQueryPrivileges = 0x226054;   // the package of an app container, as text -> u64 mask, 0 if there is none for it
constexpr u32 kAddTrusted = 0x22E008;        // a program that may run
constexpr u32 kSetSecurity = 0x22E028;       // {HANDLE directory, u32 what, u32, descriptor*}
constexpr u32 kUpdatePrivileges = 0x22E050;  // path of a program whose privileges changed

// What an app container may turn on, if the registry has chambers for its package: Applications has their names as the value
// (REG_MULTI_SZ) of the package's name, and a chamber's key RequiredPrivileges, {u32 count, {u32 attributes, LUID}...}. The
// driver keeps this for running programs, and ntoskrnl asks for it by way of KSecExt.sys. By this the shell (DWM) can shut the
// phone down, and without it ends itself, and the settings and the first setup can set the clock.
u64 chamber_privileges(const std::u16string& package) {
    const std::u16string all = u"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\SecurityManager\\Applications";
    RegistryLock lk;
    std::shared_ptr<RegNode> key;
    if (!nt_success(reg_open(all, false, key))) return 0;
    const RegValue* v = reg_value(*key, package);
    if (!v || v->type != reg::REG_MULTI_SZ) return 0;
    std::u16string names(v->data.size() / 2, 0);
    std::memcpy(names.data(), v->data.data(), names.size() * 2);
    u64 mask = 0;
    for (size_t at = 0, end; at < names.size() && names[at]; at = end + 1) {
        end = std::min(names.size(), names.find(u'\0', at));
        if (!nt_success(reg_open(all + u"\\" + names.substr(at, end - at), false, key))) continue;
        const RegValue* list = reg_value(*key, u"RequiredPrivileges");
        for (size_t i = 4; list && i + 12 <= list->data.size(); i += 12) {
            u32 luid;
            std::memcpy(&luid, list->data.data() + i + 4, 4);
            if (luid < 64) mask |= 1ull << luid;
        }
    }
    return mask;
}

NTSTATUS secmgr_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    switch (code) {
        case kAddTrusted:
        case kUpdatePrivileges:
            return st::SUCCESS;
        case kQueryPrivileges:
            if (out_len < 8) return st::BUFFER_TOO_SMALL;
            {
                std::u16string package(gp<char16_t>(in), in_len / 2);
                package.resize(std::min(package.size(), package.find(u'\0')));
                *gp<u64>(out) = chamber_privileges(package);
            }
            info = 8;
            return st::SUCCESS;
        case kSetSecurity: {
            if (in_len < 0x18) return st::INVALID_PARAMETER;
            NTSTATUS s;
            auto f = ref_as<File>(*gp<u64>(in), ObjType::File, s);
            if (!f) return s;
            if (closed_to_apps(f->host_path, f->directory, 0xC0000 /*WRITE_DAC, WRITE_OWNER*/)) return st::ACCESS_DENIED;
            if (u64 sd = *gp<u64>(in + 0x10); sd && !f->host_path.empty() && !set_file_security(f->host_path, f->directory, sd, *gp<u32>(in + 8)))
                return 0xC000007F;  // DISK_FULL
            return st::SUCCESS;
        }
    }
    PN_REFUSED("[secmgr] request 0x%x not supported", code);
    return st::INVALID_DEVICE_REQUEST;
}

}  // namespace pn
