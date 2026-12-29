// Kernel objects that more than one process uses.
//
// An object is private to its process until it gets a name or is handed to another process.
// Then its state moves to a cell in the session's shared memory, and the object in each
// process that has a handle to it is a proxy of that cell. One lock guards all cells. A
// change of state wakes the processes that hold the cell: each has a bridge thread that
// passes the wake-up on to its own waiting threads.
//
// Each process also answers calls from the others (handles to duplicate, memory to
// allocate) on an abstract socket of its own; descriptors travel with them.
#pragma once
#include <atomic>
#include <string>
#include <vector>

#include "image.hpp"
#include "object.hpp"
#include "spawn.hpp"
#include "win32k/session.hpp"

namespace pn {
struct Process;
}

namespace pn::ke {

using win32k::sstring;

constexpr int kMaxProcesses = 64;

struct Port;  // nt/alpc.cpp
struct Cell;

// A job object (nt/job.cpp). Its processes and who tells its port may outlive the object.
struct Job {
    static constexpr u32 kRing = 128;
    u32 refs = 1;
    Cell* cell = nullptr;   // the object, while there is a handle to it
    Job* parent = nullptr;  // the job its processes were in before
    alignas(8) u8 limits[0x98] = {};  // JOBOBJECT_EXTENDED_LIMIT_INFORMATION, in its longest form
    u32 ui = 0, total = 0, active = 0, terminated = 0;
    u32 port = 0;                // the number of the port it is connected to; 0: none
    u32 ports = 0;               // that it has had
    u32 filter = 0x3FFE;         // which messages go to the port, a bit for each
    std::atomic<u32> posted{0};  // messages ever; the last ones are in the ring
    u32 posted_before = 0;       // the port it has now
    // What is kept for who asks (nt/job.cpp)
    u64 peak_memory = 0;
    alignas(8) u8 notify[0x38] = {};  // JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION_2
    u64 cpu_rate = 0;                 // JOBOBJECT_CPU_RATE_CONTROL_INFORMATION
    u64 wake_filter = 0, energy_tracking = 0;
    bool frozen = false, background = false, rank_bias = false;
    u64 frozen_since = 0;  // now_ms()
    u64 front_until = 0;   // when it was last in front, once it is no more (nt/job.cpp)
    struct {
        u32 message;
        u64 pid;
    } ring[kRing] = {};
    u32 flags() const { return *reinterpret_cast<const u32*>(limits + 16); }
    u32 active_limit() const { return *reinterpret_cast<const u32*>(limits + 40); }
};

struct Cell {
    u32 magic = 0x4C4C4543;
    ObjType type{};
    bool manual = false, state = false, abandoned = false;
    std::atomic<u32> in_flight{0};  // references on their way to a process
    u64 holders = 0;                // process slots with a proxy
    i32 count = 0, max = 0;
    u32 times_set = 0;  // of a manual event
    u64 owner = 0;  // the thread that has the mutant
    u32 recursion = 0;
    Cell *prev = nullptr, *next = nullptr;
    sstring name;
    // sections
    u64 size = 0, mem = 0, block = 0;  // mem: where in the session's memory, for one with no file
    u32 prot = 0, attrs = 0;
    bool image = false;
    sstring nt_path;
    std::basic_string<char, std::char_traits<char>, win32k::ShmAlloc<char>> host_path;
    // what Object::security is without a cell
    std::basic_string<char, std::char_traits<char>, win32k::ShmAlloc<char>> security;
    // processes
    u32 exit_status = st::PENDING;
    bool ended = false;  // the status alone does not say it: a program may end with 0x103, which is PENDING
    u32 end_status = 0;  // when it was asked to end: with this,
    u64 end_by = 0;      // and until when it may take (now_ms)
    u32 starting = 0;    // how many processes it is about to start (budget.cpp)
    u64 pid = 0, parent = 0, peb = 0, params = 0, main_tid = 0;
    u64 peb32 = 0, params32 = 0;  // of a 32-bit program
    i32 host_pid = 0;
    u64 token = 0;  // token_state() of what it runs with
    std::basic_string<char, std::char_traits<char>, win32k::ShmAlloc<char>> token_security;
    SectionImageInformation info{};
    sstring command_line;
    struct {  // what was set for it, and is there for who asks (NtSetInformationProcess)
        u32 error_mode = 1;  // SetErrorMode's, with bit 0 the other way round. Its children start with the same
        i32 base_priority = 8;
        u8 priority_class = 2, io_priority = 2, page_priority = 5;
        bool critical = false, strict_handles = false;  // critical: Windows does not go on without it
        u32 critical_threads = 0;                        // nor without these of its threads
        u64 console_host = 0;
        u32 mitigations[16] = {};
        u8 protection = 0;  // NT's PS_PROTECTION, from its creation on (nt/protection.cpp)
    } kept;
    Cell* wnf_event = nullptr;    // set when a state it subscribed to changed (nt/wnf.cpp),
    Cell* trace_event[2] = {};    // and when a trace session wants something of it (nt/trace.cpp): of its 32-bit side
    // ports
    Port* port = nullptr;
    // jobs, and processes that are in one
    Job* job = nullptr;
    // what dcomp/ has for it: of the type Composition the body, of a process its record there
    u64 dcomp = 0;
    u64 graphics = 0;  // of the type Graphics: the texture or fence (win32k/dxgk.hpp, SharedThing)
};

// The lock. Take wait_mutex() first if both are needed. Recursive.
void lock();
void unlock();
bool locked();  // by this thread
struct Guard {
    explicit Guard(bool on = true) : on(on) { if (on) lock(); }
    ~Guard() { if (on) unlock(); }
    Guard(const Guard&) = delete;
    bool on;
};

// This process joins: it gets a slot, a cell of its own (process()'s), and, with start(), the
// threads that listen for the others.
void attach(u64 parent_pid);
void start();
// It ends: what it held goes. The host does the same for processes that died.
void detach(u32 status);
// A thread of this process that was set to be critical ends, and the process does not.
void critical_thread_ended(u64 tid, u32 status);

// Asks a process to end; returns at once, also with the lock held. Its threads stop where none is in the middle
// of a call. The only way to end another process: SIGKILL may leave the session's state half changed.
// False if it is ending already.
bool end_process(i32 host_pid, u32 status);
// For the session's host (deaths.cpp).
std::vector<i32> overdue();               // asked to end some seconds ago, and still there
bool bury(i32 host_pid, u32& status);     // takes away what a process that has died still had; false: nothing
bool present(i32 host_pid);               // running, or not buried yet
int leaving();                            // how many have been asked to end, or have let go of everything, and are still there. Guard held.
void end_all();                           // ends all of them, and waits for it
void kill_all();  // ends every process of the session at once
std::vector<u32> user_programs();  // the ids of the processes that run as the user

// Moves an object's state into a cell. False if its type cannot be shared this way.
// Call with wait_mutex() held.
bool share(const std::shared_ptr<Object>& o);
// A manual-reset event of the kernel's own, which stays for as long as the session does.
void permanent_event(const std::u16string& path);
// A section with a name: a copy of one just made that all processes can map.
std::shared_ptr<Object> share_section(const Section& s, u64 align = 0x10000);  // views start at allocation granularity
Cell* new_composition_cell(u64 body);  // with one reference (in_flight)
Cell* new_graphics_cell(u64 thing);    // the same
void put(Cell* c);                     // gives back a reference that in_flight counts
// This process's object for a cell.
std::shared_ptr<Object> proxy(Cell* c);
Cell* new_port_cell();  // Guard held; the proxy comes next
// This process's port objects. Guard held.
std::vector<std::shared_ptr<Object>> local_ports();
// A last reference in this process went (~Object).
void release(Cell* c);
// After a change of state: wakes the other processes that hold the cell. Guard held.
void changed(Cell* c);
void wake_holders(u64 slots);
// Waits for messages of ports. Who sends one wakes the reader in the other process itself: no thread
// there has to pass it on. Look for the message after mail_seen() and before wait_mail().
void mail(Cell* c);  // to all that hold the port. Guard held.
void mail_self();
u32 mail_seen();
void wait_mail(u32 seen, const std::chrono::steady_clock::time_point* deadline);  // no lock held
u64 my_slot_bit();
// Mutants a thread that ended still had.
void thread_ended(u64 tid);

// Which keys of the registry a process waits for changes of (nt/keywatch.cpp), for the others to see: two bits for each
// mark, a hash of 32 bits. It may have marks that nobody has put there.
struct KeyFilter {
    static constexpr u32 kBits = 8192;
    u64 bits[kBits / 64] = {};
    void add(u32 mark) {
        for (u32 b : {mark % kBits, (mark >> 16) % kBits}) bits[b / 64] |= 1ull << b % 64;
    }
};
void set_key_filter(const KeyFilter& f, bool any);  // this process's
bool keys_watched();                                // by another process
// Sends those who have one of the marks to the registry's journal; all who wait for any key if there are none.
void tell_key_watchers(const std::vector<u32>& marks);
// Oplocks on files (nt/oplock.cpp): how many this process holds, whether anybody holds any, and that they are to look
// whether somebody waits for them.
void set_oplocks(u32 count);
bool oplocks_held();
void tell_oplock_holders();

// Named objects, for all processes. Guard held.
Cell* find_name(const std::u16string& path);
void set_name(Cell* c, const std::u16string& path);
void add_directory(const std::u16string& path);
std::string directory_security(const std::u16string& path);  // what Object::security is for others
void set_directory_security(const std::u16string& path, const std::string& sd);
void set_shadow(const std::u16string& directory, const std::u16string& behind);  // where to look for what it does not have
std::u16string shadow(const std::u16string& directory);                          // empty: nowhere
void remove_directory(const std::u16string& path);
bool has_directory(const std::u16string& path);
std::vector<std::pair<std::u16string, ObjType>> names_in(const std::u16string& directory);

// Jobs. All with the Guard held.
constexpr u32 JOB_MSG_ACTIVE_PROCESS_ZERO = 4, JOB_MSG_NEW_PROCESS = 6, JOB_MSG_EXIT_PROCESS = 7;
bool in_job(const Cell* process, const Job* job);
void join(Cell* process, Job* job);
void post(Job* job, u32 message, u64 pid);
void end_members(Job* job, u32 status, i32 but);  // all but the process with this host id
bool frozen(const Cell* process);                 // because of one of its jobs
void unref(Job* job);

// Processes. By their Windows process id; null if there is none (any more).
std::shared_ptr<Process> open_process(u64 pid);
// System processes whose work the kernel does. They only have a name and an id.
struct StandIn {
    u64 pid, parent;
    u32 session;
    const char16_t* name;
};
inline constexpr StandIn stand_ins[] = {{4, 0, 0, u"System"},      {0x20, 4, 0, u"smss.exe"},   {0x28, 0x20, 0, u"csrss.exe"},
                                        {0x30, 0x20, 0, u"wininit.exe"}, {0x38, 0x20, 1, u"csrss.exe"}, {0x40, 0x20, 1, u"winlogon.exe"}};
// Makes a child's object the proxy of its process.
void adopt_process(u64 pid, const std::shared_ptr<Process>& p);
std::vector<Cell*> processes();  // Guard held
u64 process_of_thread(u64 tid);

// ---- objects on the way between processes ----

// Describes an object for another process; descriptors are appended to fds (the caller closes
// them). False if it cannot go.
bool encode_object(const std::shared_ptr<Object>& o, SpecHandle& h, std::vector<int>& fds);
// Makes it there. fds are what arrived; the ones used are taken over.
std::shared_ptr<Object> decode_object(const SpecHandle& h, std::vector<int>& fds);

struct Message {
    RpcOp op{};
    u32 status = 0;
    u64 a[6] = {};
    std::vector<SpecHandle> objects;
    std::vector<int> fds;
};
// One call to another process's kernel. False if it is gone.
bool call(i32 host_pid, Message& in, Message& out);

}  // namespace pn::ke
