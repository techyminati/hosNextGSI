// What a win32k service that is not implemented has to return so that its caller sees a failure.
//
// Most return a BOOL, a handle or a count, and 0 is their failure. For those that return an NTSTATUS 0 is success: a
// NtGdiGetCurrentDpiInfo that did nothing once told the shell that there is no display. Here are the ones of the second
// kind. tools/returns.py finds them by what their callers and they themselves do, and says where this differs from that.
#include <algorithm>
#include <cstring>
#include <iterator>

#include "win32k.hpp"

namespace pn::win32k {

// All of a family
static constexpr const char* kFamilies[] = {
    "NtDComposition",
    "NtDxgk",
    "NtGdiDdDDI",  // the D3DKMT* functions
    "NtRIM",       // raw input for the window manager (rim.cpp)
};

static constexpr const char* kServices[] = {
    "NtDesktopCaptureBits",
    "NtGdiGetCurrentDpiInfo",
    "NtMITCoreMsgKGetConnectionHandle",
    "NtMITCoreMsgKOpenConnectionTo",
    "NtMITCoreMsgKSend",
    "NtMITInjectLegacyISMTouchFrame",
    "NtModerncoreGetNavigationWindowVisual",
    "NtModerncoreRegisterNavigationWindowHandle",
    "NtModerncoreSetNavigationServiceSid",
    "NtModerncoreUnregisterNavigationWindowHandle",
    "NtUserDisplayConfigSetDeviceInfo",
    "NtUserFunctionalizeDisplayConfig",
    "NtUserMinInitialize",
    "NtUserSetDisplayConfig",
    "NtVisualCaptureBits",
    // Output protection; Microsoft documents them under their names in gdi32.dll
    "NtGdiConfigureOPMProtectedOutput",
    "NtGdiCreateOPMProtectedOutput",
    "NtGdiCreateOPMProtectedOutputs",
    "NtGdiDestroyOPMProtectedOutput",
    "NtGdiGetCOPPCompatibleOPMInformation",
    "NtGdiGetCertificate",
    "NtGdiGetCertificateByHandle",
    "NtGdiGetCertificateSize",
    "NtGdiGetCertificateSizeByHandle",
    "NtGdiGetOPMInformation",
    "NtGdiGetOPMRandomNumber",
    "NtGdiGetSuggestedOPMProtectedOutputArraySize",
    "NtGdiSetOPMSigningKeyAndSequenceNumbers",
};
// Taken for the first kind without proof: NtMITActivateInputProcessing, NtMITDeactivateInputProcessing,
// NtMITSetForegroundRoutingInfo, NtMITUninitMinuserThread, NtCompositorUpdateLastInputTime, NtModerncoreIdleTimerThread,
// NtUserBeginLayoutUpdate, NtUserRegisterManipulationThread.

bool returns_status(const char* service) {
    return std::any_of(std::begin(kFamilies), std::end(kFamilies), [&](const char* f) { return !std::strncmp(service, f, std::strlen(f)); }) ||
           std::any_of(std::begin(kServices), std::end(kServices), [&](const char* s) { return !std::strcmp(service, s); });
}

}  // namespace pn::win32k
