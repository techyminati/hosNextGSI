// NT types, status codes and structure layouts used at the user/kernel boundary.
// Layouts follow the public Windows SDK/DDK definitions for 64-bit processes.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace pn {

using NTSTATUS = uint32_t;
using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i16 = int16_t;
using i32 = int32_t;
using i64 = int64_t;

namespace st {
constexpr NTSTATUS SUCCESS = 0x00000000;
constexpr NTSTATUS WAIT_1 = 0x00000001;
constexpr NTSTATUS ABANDONED = 0x00000080;
constexpr NTSTATUS USER_APC = 0x000000C0;
constexpr NTSTATUS ALERTED = 0x00000101;
constexpr NTSTATUS TIMEOUT = 0x00000102;
constexpr NTSTATUS PENDING = 0x00000103;
constexpr NTSTATUS REPARSE = 0x00000104;
constexpr NTSTATUS MORE_ENTRIES = 0x00000105;
constexpr NTSTATUS NOT_ALL_ASSIGNED = 0x00000106;
constexpr NTSTATUS OBJECT_NAME_EXISTS = 0x40000000;
constexpr NTSTATUS IMAGE_NOT_AT_BASE = 0x40000003;
constexpr NTSTATUS NO_YIELD_PERFORMED = 0x40000024;
constexpr NTSTATUS GUARD_PAGE_VIOLATION = 0x80000001;
constexpr NTSTATUS DATATYPE_MISALIGNMENT = 0x80000002;
constexpr NTSTATUS BREAKPOINT = 0x80000003;
constexpr NTSTATUS SINGLE_STEP = 0x80000004;
constexpr NTSTATUS BUFFER_OVERFLOW = 0x80000005;
constexpr NTSTATUS NO_MORE_FILES = 0x80000006;
constexpr NTSTATUS PARTIAL_COPY = 0x8000000D;
constexpr NTSTATUS NO_MORE_ENTRIES = 0x8000001A;
constexpr NTSTATUS UNSUCCESSFUL = 0xC0000001;
constexpr NTSTATUS NOT_IMPLEMENTED = 0xC0000002;
constexpr NTSTATUS INVALID_INFO_CLASS = 0xC0000003;
constexpr NTSTATUS INFO_LENGTH_MISMATCH = 0xC0000004;
constexpr NTSTATUS ACCESS_VIOLATION = 0xC0000005;
constexpr NTSTATUS IN_PAGE_ERROR = 0xC0000006;
constexpr NTSTATUS INVALID_HANDLE = 0xC0000008;
constexpr NTSTATUS HANDLE_NOT_CLOSABLE = 0xC0000235;
constexpr NTSTATUS INVALID_CID = 0xC000000B;
constexpr NTSTATUS INVALID_PARAMETER = 0xC000000D;
constexpr NTSTATUS NO_SUCH_FILE = 0xC000000F;
constexpr NTSTATUS INVALID_DEVICE_REQUEST = 0xC0000010;
constexpr NTSTATUS END_OF_FILE = 0xC0000011;
constexpr NTSTATUS NO_MEMORY = 0xC0000017;
constexpr NTSTATUS CONFLICTING_ADDRESSES = 0xC0000018;
constexpr NTSTATUS NOT_MAPPED_VIEW = 0xC0000019;
constexpr NTSTATUS IO_DEVICE_ERROR = 0xC0000185;
constexpr NTSTATUS UNABLE_TO_FREE_VM = 0xC000001A;
constexpr NTSTATUS INVALID_SYSTEM_SERVICE = 0xC000001C;
constexpr NTSTATUS ILLEGAL_INSTRUCTION = 0xC000001D;
constexpr NTSTATUS INVALID_VIEW_SIZE = 0xC000001F;
constexpr NTSTATUS SECTION_NOT_EXTENDED = 0xC0000087;
constexpr NTSTATUS ALREADY_COMMITTED = 0xC0000021;
constexpr NTSTATUS NOT_COMMITTED = 0xC000002D;
constexpr NTSTATUS FREE_VM_NOT_AT_BASE = 0xC000009F;
constexpr NTSTATUS MAPPED_ALIGNMENT = 0xC0000220;
constexpr NTSTATUS ACCESS_DENIED = 0xC0000022;
constexpr NTSTATUS BUFFER_TOO_SMALL = 0xC0000023;
constexpr NTSTATUS OBJECT_TYPE_MISMATCH = 0xC0000024;
constexpr NTSTATUS OBJECT_NAME_INVALID = 0xC0000033;
constexpr NTSTATUS OBJECT_NAME_NOT_FOUND = 0xC0000034;
constexpr NTSTATUS OBJECT_NAME_COLLISION = 0xC0000035;
constexpr NTSTATUS OBJECT_PATH_NOT_FOUND = 0xC000003A;
constexpr NTSTATUS OBJECT_PATH_SYNTAX_BAD = 0xC000003B;
constexpr NTSTATUS SHARING_VIOLATION = 0xC0000043;
constexpr NTSTATUS INVALID_PAGE_PROTECTION = 0xC0000045;
constexpr NTSTATUS MUTANT_NOT_OWNED = 0xC0000046;
constexpr NTSTATUS SEMAPHORE_LIMIT_EXCEEDED = 0xC0000047;
constexpr NTSTATUS SECTION_NOT_IMAGE = 0xC0000049;
constexpr NTSTATUS THREAD_IS_TERMINATING = 0xC000004B;
constexpr NTSTATUS SUSPEND_COUNT_EXCEEDED = 0xC000004A;
constexpr NTSTATUS DELETE_PENDING = 0xC0000056;
constexpr NTSTATUS NO_SUCH_PRIVILEGE = 0xC0000060;
constexpr NTSTATUS BAD_IMPERSONATION_LEVEL = 0xC00000A5;
constexpr NTSTATUS BAD_TOKEN_TYPE = 0xC00000A8;
constexpr NTSTATUS INVALID_OWNER = 0xC000005A;
constexpr NTSTATUS PRIVILEGE_NOT_HELD = 0xC0000061;
constexpr NTSTATUS INVALID_SID = 0xC0000078;
constexpr NTSTATUS PROCEDURE_NOT_FOUND = 0xC000007A;
constexpr NTSTATUS INVALID_IMAGE_FORMAT = 0xC000007B;
constexpr NTSTATUS NO_TOKEN = 0xC000007C;
constexpr NTSTATUS INTEGER_DIVIDE_BY_ZERO = 0xC0000094;
constexpr NTSTATUS INSUFFICIENT_RESOURCES = 0xC000009A;
constexpr NTSTATUS MEMORY_NOT_ALLOCATED = 0xC00000A0;
constexpr NTSTATUS PIPE_DISCONNECTED = 0xC00000B0;
constexpr NTSTATUS FILE_IS_A_DIRECTORY = 0xC00000BA;
constexpr NTSTATUS NOT_SUPPORTED = 0xC00000BB;
constexpr NTSTATUS INVALID_PARAMETER_1 = 0xC00000EF;
constexpr NTSTATUS STACK_OVERFLOW = 0xC00000FD;
constexpr NTSTATUS DIRECTORY_NOT_EMPTY = 0xC0000101;
constexpr NTSTATUS NOT_A_DIRECTORY = 0xC0000103;
constexpr NTSTATUS PROCESS_IS_TERMINATING = 0xC000010A;
constexpr NTSTATUS CANNOT_DELETE = 0xC0000121;
constexpr NTSTATUS DLL_NOT_FOUND = 0xC0000135;
constexpr NTSTATUS ENTRYPOINT_NOT_FOUND = 0xC0000139;
constexpr NTSTATUS INVALID_ADDRESS = 0xC0000141;
constexpr NTSTATUS PIPE_BROKEN = 0xC000014B;
constexpr NTSTATUS NOT_FOUND = 0xC0000225;
constexpr NTSTATUS PORT_NOT_SET = 0xC0000353;
constexpr NTSTATUS PROCESS_NOT_IN_JOB = 0x00000123;
constexpr NTSTATUS OBJECT_NAME_EXISTS_ = 0x40000000;
constexpr NTSTATUS NOT_A_REPARSE_POINT = 0xC0000275;
constexpr NTSTATUS NO_CALLBACK_ACTIVE = 0xC0000258;
}  // namespace st

inline bool nt_success(NTSTATUS s) { return static_cast<int32_t>(s) >= 0; }
inline NTSTATUS invalid_param(int n) { return st::INVALID_PARAMETER_1 + static_cast<NTSTATUS>(n - 1); }

// Pseudo handles.
constexpr u64 kCurrentProcess = ~0ull;      // (HANDLE)-1
constexpr u64 kCurrentThread = ~0ull - 1;   // (HANDLE)-2
constexpr u64 kCurrentProcessToken = ~0ull - 3;  // (HANDLE)-4
constexpr u64 kCurrentThreadToken = ~0ull - 4;   // (HANDLE)-5
constexpr u64 kCurrentThreadEffectiveToken = ~0ull - 5;  // (HANDLE)-6

struct UnicodeString {
    u16 Length;
    u16 MaximumLength;
    u32 pad;
    u64 Buffer;
};
static_assert(sizeof(UnicodeString) == 16);

struct ObjectAttributes {
    u32 Length;
    u32 pad0;
    u64 RootDirectory;
    u64 ObjectName;  // UnicodeString*
    u32 Attributes;
    u32 pad1;
    u64 SecurityDescriptor;
    u64 SecurityQualityOfService;
};
static_assert(sizeof(ObjectAttributes) == 0x30);
// OBJ_INHERIT and the like, for the handle that is made.
inline u32 handle_attributes(u64 attrs) { return attrs ? reinterpret_cast<const ObjectAttributes*>(attrs)->Attributes : 0; }
constexpr u32 OBJ_PROTECT_CLOSE = 0x1;
constexpr u32 OBJ_INHERIT = 0x2;
constexpr u32 OBJ_CASE_INSENSITIVE = 0x40;
constexpr u32 OBJ_OPENIF = 0x80;

struct IoStatusBlock {
    u64 Status;  // NTSTATUS in the low half
    u64 Information;
};

struct ClientId {
    u64 UniqueProcess;
    u64 UniqueThread;
};

// ARM64 CONTEXT (winnt.h).
constexpr u32 CONTEXT_ARM64 = 0x00400000;
constexpr u32 CONTEXT_CONTROL = CONTEXT_ARM64 | 0x1;
constexpr u32 CONTEXT_INTEGER = CONTEXT_ARM64 | 0x2;
constexpr u32 CONTEXT_FLOATING_POINT = CONTEXT_ARM64 | 0x4;
constexpr u32 CONTEXT_DEBUG_REGISTERS = CONTEXT_ARM64 | 0x8;
constexpr u32 CONTEXT_FULL = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT;

struct alignas(16) Context {
    u32 ContextFlags;
    u32 Cpsr;
    u64 X[31];  // X0..X28, Fp (X29), Lr (X30)
    u64 Sp;
    u64 Pc;
    struct { u64 lo, hi; } V[32];
    u32 Fpcr;
    u32 Fpsr;
    u32 Bcr[8];
    u64 Bvr[8];
    u32 Wcr[2];
    u64 Wvr[2];
};
static_assert(offsetof(Context, X) == 0x8);
static_assert(offsetof(Context, Sp) == 0x100);
static_assert(offsetof(Context, V) == 0x110);
static_assert(offsetof(Context, Fpcr) == 0x310);
static_assert(sizeof(Context) == 0x390);

constexpr u32 EXCEPTION_MAXIMUM_PARAMETERS = 15;
struct ExceptionRecord {
    u32 ExceptionCode;
    u32 ExceptionFlags;
    u64 ExceptionRecord;
    u64 ExceptionAddress;
    u32 NumberParameters;
    u32 pad;
    u64 ExceptionInformation[EXCEPTION_MAXIMUM_PARAMETERS];
};
static_assert(sizeof(ExceptionRecord) == 0x98);
constexpr u32 EXCEPTION_NONCONTINUABLE = 0x1;

// Memory protection and allocation constants.
constexpr u32 PAGE_NOACCESS = 0x01, PAGE_READONLY = 0x02, PAGE_READWRITE = 0x04, PAGE_WRITECOPY = 0x08,
              PAGE_EXECUTE = 0x10, PAGE_EXECUTE_READ = 0x20, PAGE_EXECUTE_READWRITE = 0x40,
              PAGE_EXECUTE_WRITECOPY = 0x80, PAGE_GUARD = 0x100, PAGE_NOCACHE = 0x200,
              PAGE_WRITECOMBINE = 0x400, PAGE_REVERT_TO_FILE_MAP = 0x80000000;
constexpr u32 MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000, MEM_DECOMMIT = 0x4000, MEM_RELEASE = 0x8000,
              MEM_FREE = 0x10000, MEM_PRIVATE = 0x20000, MEM_MAPPED = 0x40000, MEM_RESET = 0x80000,
              MEM_TOP_DOWN = 0x100000, MEM_IMAGE = 0x1000000;
// Placeholders: the first two are kinds of allocation, the others of freeing.
constexpr u32 MEM_RESERVE_PLACEHOLDER = 0x40000, MEM_REPLACE_PLACEHOLDER = 0x4000, MEM_COALESCE_PLACEHOLDERS = 1,
              MEM_PRESERVE_PLACEHOLDER = 2;
constexpr u32 SEC_IMAGE = 0x1000000, SEC_COMMIT = 0x8000000, SEC_RESERVE = 0x4000000;

// Fixed addresses.
constexpr u64 kUserSharedData = 0x7FFE0000;
constexpr u64 kAllocationGranularity = 0x10000;
constexpr u64 kPage = 0x1000;

inline u64 align_up(u64 v, u64 a) { return (v + a - 1) & ~(a - 1); }
inline u64 align_down(u64 v, u64 a) { return v & ~(a - 1); }

// Guest memory is the host's memory: Windows and the kernel share one address space.
template <typename T>
inline T* gp(u64 addr) { return reinterpret_cast<T*>(addr); }

std::u16string read_ustr(u64 unicode_string_ptr);
std::string narrow(const std::u16string& s);
std::u16string widen(const std::string& s);
std::u16string upcase(std::u16string s);

}  // namespace pn
