// The registry that 32-bit programs share with the others.
//
// wow64.dll sends an ARM32 program that opens HKLM\SOFTWARE\X to HKLM\SOFTWARE\WowAA32Node\X, and knows by itself only
// that parts of Classes are the same for both. For everything else that is shared the node has links to the real key.
// smss.exe makes them whenever the system starts (InitializeWow64OnBoot); the kernel does its work here, so this does.
// The list is its RegistrySymbolicLinks (10.0.15254), all of whose entries but the first lead to the same path without
// the node.
#include "../log.hpp"
#include "../registry.hpp"
#include "wow.hpp"

namespace pn::wow {

static constexpr const char16_t* kShared[] = {  // below SOFTWARE\WowAA32Node
    u"Clients", u"Policies", u"RegisteredApplications", u"Microsoft\\Cellular", u"Microsoft\\COM3",
    u"Microsoft\\Cryptography\\Calais\\Current", u"Microsoft\\Cryptography\\Calais\\Readers", u"Microsoft\\Cryptography\\Services",
    u"Microsoft\\CTF\\SystemShared", u"Microsoft\\CTF\\TIP", u"Microsoft\\DeviceReg", u"Microsoft\\DFS", u"Microsoft\\Driver Signing",
    u"Microsoft\\EnterpriseCertificates", u"Microsoft\\EventSystem", u"Microsoft\\FingerKB", u"Microsoft\\FuzzyDS", u"Microsoft\\Input",
    u"Microsoft\\Messaging", u"Microsoft\\MSMQ", u"Microsoft\\MTF", u"Microsoft\\MTFFuzzyFactors", u"Microsoft\\MTFInputType",
    u"Microsoft\\MTFKeyboardMappings", u"Microsoft\\Non-Driver Signing", u"Microsoft\\Notepad\\DefaultFonts", u"Microsoft\\Ole",
    u"Microsoft\\Phone", u"Microsoft\\Pim", u"Microsoft\\Poom", u"Microsoft\\Ras", u"Microsoft\\Rpc", u"Microsoft\\SecurityManager",
    u"Microsoft\\Semgr", u"Microsoft\\Shell", u"Microsoft\\Software\\Microsoft\\Shared Tools\\Msinfo", u"Microsoft\\SystemCertificates",
    u"Microsoft\\TermServLicensing", u"Microsoft\\Transaction Server", u"Microsoft\\Unified Store", u"Microsoft\\UserData",
    u"Microsoft\\Windows NT\\CurrentVersion\\Console", u"Microsoft\\Windows NT\\CurrentVersion\\FontDPI",
    u"Microsoft\\Windows NT\\CurrentVersion\\FontLink", u"Microsoft\\Windows NT\\CurrentVersion\\FontMapper",
    u"Microsoft\\Windows NT\\CurrentVersion\\Fonts", u"Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes",
    u"Microsoft\\Windows NT\\CurrentVersion\\GRE_Initialize", u"Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
    u"Microsoft\\Windows NT\\CurrentVersion\\LanguagePack", u"Microsoft\\Windows NT\\CurrentVersion\\NetworkCards",
    u"Microsoft\\Windows NT\\CurrentVersion\\Perflib", u"Microsoft\\Windows NT\\CurrentVersion\\Ports",
    u"Microsoft\\Windows NT\\CurrentVersion\\Print", u"Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
    u"Microsoft\\Windows NT\\CurrentVersion\\Time Zones", u"Microsoft\\Windows\\CurrentVersion\\App Paths",
    u"Microsoft\\Windows\\CurrentVersion\\Control Panel\\Cursors\\Schemes", u"Microsoft\\Windows\\CurrentVersion\\Control Panel\\Theme",
    u"Microsoft\\Windows\\CurrentVersion\\Control Panel\\ThemeVolatile", u"Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers",
    u"Microsoft\\Windows\\CurrentVersion\\Explorer\\DriveIcons", u"Microsoft\\Windows\\CurrentVersion\\Explorer\\KindMap",
    u"Microsoft\\Windows\\CurrentVersion\\Group Policy", u"Microsoft\\Windows\\CurrentVersion\\Policies",
    u"Microsoft\\Windows\\CurrentVersion\\PreviewHandlers", u"Microsoft\\Windows\\CurrentVersion\\Setup",
    u"Microsoft\\Windows\\CurrentVersion\\Telephony\\Locations", u"Microsoft\\XAML"};
static constexpr const char16_t* kSharedClasses[] = {u"AppID", u"PROTOCOLS", u"TypeLib"};  // below Classes\WowAA32Node
static_assert(1 + std::size(kSharedClasses) + std::size(kShared) == 73);

// The key and what is above it.
static NTSTATUS make(const std::u16string& path, u32 options, std::shared_ptr<RegNode>& out) {
    bool created;
    NTSTATUS s = reg_create(path, options, {}, out, created, {});
    if (s != st::OBJECT_NAME_NOT_FOUND) return s;
    if (s = make(path.substr(0, path.rfind(u'\\')), 0, out); !nt_success(s)) return s;
    return reg_create(path, options, {}, out, created, {});
}

void share_registry() {
    const std::u16string software = u"\\REGISTRY\\MACHINE\\SOFTWARE\\", node = u"WowAA32Node";
    std::shared_ptr<RegNode> key;
    if (!nt_success(reg_open(software + node, false, key))) return;  // a root without 32-bit programs
    int made = 0, failed = 0;
    auto link = [&](const std::u16string& at, const std::u16string& target) {
        // One that is there stays: a link of an earlier start, or a real key, which smss.exe leaves alone too. Links go into
        // the hive and last; whether those of smss.exe are volatile has not been checked.
        if (nt_success(reg_open(software + at, true, key))) return;
        const std::u16string to = software + target;
        NTSTATUS s = make(software + at, reg::OPTION_CREATE_LINK | reg::OPTION_OPEN_LINK, key);
        if (nt_success(s)) s = reg_set_value(*key, u"SymbolicLinkValue", reg::REG_LINK, reinterpret_cast<const u8*>(to.data()), to.size() * 2);
        if (nt_success(s)) s = make(to, 0, key);
        ++(nt_success(s) ? made : failed);
    };
    link(node + u"\\Classes", u"Classes\\" + node);
    for (const char16_t* name : kSharedClasses) link(u"Classes\\" + node + u"\\" + name, std::u16string(u"Classes\\") + name);
    for (const char16_t* name : kShared) link(node + u"\\" + name, name);
    if (made || failed) PN_INFO("[wow64] %d links to the registry of 64-bit programs made, %d failed", made, failed);
}

}  // namespace pn::wow
