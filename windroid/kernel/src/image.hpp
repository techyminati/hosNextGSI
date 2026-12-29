// PE images and section objects.
#pragma once
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "object.hpp"

namespace pn {

constexpr u16 IMAGE_FILE_MACHINE_ARM64 = 0xAA64;
constexpr u16 IMAGE_FILE_MACHINE_ARMNT = 0x1C4;
constexpr u16 IMAGE_FILE_MACHINE_AMD64 = 0x8664;
constexpr u16 IMAGE_FILE_DLL = 0x2000;

struct ImageInfo {
    u16 machine = 0;
    u16 characteristics = 0;
    u64 image_base = 0;
    u32 size_of_image = 0;
    u32 size_of_headers = 0;
    u32 entry_rva = 0;
    u16 subsystem = 0;
    u16 dll_characteristics = 0;
    u16 subsystem_major = 0, subsystem_minor = 0;
    u16 os_major = 0, os_minor = 0;
    u64 stack_reserve = 0, stack_commit = 0;
    u32 loader_flags = 0;
    u32 checksum = 0;
    u32 file_size = 0;
    bool contains_code = false;
    u32 reloc_rva = 0, reloc_size = 0;
    struct Sec {
        char name[9];
        u32 va, vsize, raw_off, raw_size, chars;
    };
    std::vector<Sec> sections;
    // .NET code for any CPU: a 32-bit header, but no machine code. The loader in ntdll and the runtime do the rest.
    bool il_only = false;
    // Such code that asks for a 32-bit process (32BITREQUIRED, or only a wish with 32BITPREFERRED): as a program it runs
    // among the ARM32 ones, as ntoskrnl has it (0x3a9c44, 0x565700). As a DLL the wish means nothing.
    bool il_32 = false, il_32_wish = false;
    bool arm32 = false;  // ARM32 code: only in a process of its own kind (wow/)
    // A file with two views, x64 as it is on disk and ARM64 with these changes made (ARM64X).
    struct Change {
        u32 rva;
        u8 size;
        bool add;   // to the 32-bit value there; else the bytes themselves
        u64 value;
    };
    std::vector<Change> changes;
    bool runs() const { return machine == IMAGE_FILE_MACHINE_ARM64 || il_only || arm32; }
    bool starts32() const { return arm32 || il_32; }                // as a program
    bool only32() const { return arm32 || (il_32 && !il_32_wish); }  // as a DLL
    bool wide() const { return !il_only && !arm32; }  // its header has 64-bit addresses
};

// SECTION_IMAGE_INFORMATION
struct SectionImageInformation {
    u64 TransferAddress;
    u32 ZeroBits;
    u32 pad;
    u64 MaximumStackSize;
    u64 CommittedStackSize;
    u32 SubSystemType;
    u16 SubSystemMinorVersion;
    u16 SubSystemMajorVersion;
    u16 MinorOperatingSystemVersion;
    u16 MajorOperatingSystemVersion;
    u16 ImageCharacteristics;
    u16 DllCharacteristics;
    u16 Machine;
    u8 ImageContainsCode;
    u8 ImageFlags;
    u32 LoaderFlags;
    u32 ImageFileSize;
    u32 CheckSum;
};
static_assert(sizeof(SectionImageInformation) == 0x40);

// SECTION_MAP_READ and the like: what the generic rights are for sections.
inline constexpr u32 kSectionRights[4] = {0x20005, 0x20002, 0x20008, 0xF001F};

struct Section : Object {
    Section() : Object(ObjType::Section) {}
    ~Section() override;
    bool image = false;
    u64 size = 0;
    u32 prot = 0;    // section page protection
    u32 attrs = 0;   // SEC_* flags
    int fd = -1;     // image: source file; data: memfd or file
    u64 fd_base = 0; // where in it the section starts
    ImageInfo img;
    std::string host_path;
    std::u16string nt_path;  // for images: \??\C:\... of the file
    void use_file(int file);  // takes it for its own; `image` is set already
};
// Where a view of a section is to be, and then is; 0: anywhere, all of it.
struct ViewPlace {
    u64 base = 0, size = 0, offset = 0;
    u32 type = 0, prot = 0;
    u64 zero_bits = 0;
};
NTSTATUS place_view(const std::shared_ptr<Section>& sec, ViewPlace& v);  // in this process (nt/file.cpp)
int reopen_file(int fd, bool to_read = false);  // an open file of its own for fd's file: what it is marked with ends with it

NTSTATUS read_image_info(int fd, ImageInfo& out);
// Processes share the images of installed programs, by copies next to the root. tidy: throw away the outdated ones.
void images_init(const std::string& root, bool tidy);
// Maps an image section. base is in-out (0 = preferred base, then anywhere).
NTSTATUS map_image(const std::shared_ptr<Section>& sec, u64& base);
SectionImageInformation image_information(const ImageInfo& img);

u64 pe_export(u64 base, const char* name);
void pe_exports(u64 base, const std::function<void(const char* name, u64 va)>& fn);
// The raw bytes of a named section of a file on disk, e.g. ".apiset".
std::vector<u8> pe_section_bytes(const std::string& host_path, const char* section);
// The build number in a file's version resource (10.0.BUILD.x), or 0.
u32 pe_build_number(const std::string& host_path);

}  // namespace pn
