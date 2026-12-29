#pragma once
// What the D3DKMT handles of this process name: shared by dxgk.cpp and dxgk_work.cpp.
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <vector>

#include "../ke.hpp"
#include "../nt.hpp"
#include "../object.hpp"
#include "session.hpp"

namespace pn::win32k::dxgk {

struct Object;

// A texture, a fence or a keyed mutex that processes share (dxgk_share.cpp, dxgk_mutex.cpp): in the session's memory, while one of them has it.
struct SharedThing {
    enum Kind : u32 { Texture, Fence, Mutex } kind = Texture;
    struct Part {  // an allocation
        u64 memory = 0, block = 0, size = 0;  // block: what shm_alloc gave
        svector<u8> data;                     // its description, for the adapter's driver in another process
    };
    svector<Part> parts;
    svector<u8> runtime, driver;  // the same for the whole, from Direct3D and from the driver
    std::atomic<u64> value{0};    // of a fence
    struct {                      // of a keyed mutex, under the ke lock
        std::atomic<u32> changes{0};  // a futex
        u64 key = 0, fence = 0;       // what the last holder left for the next
        i32 holder = 0;               // the process that has it, by its number at the host; 0: nobody,
        u32 by = 0;                   // and that process's handle
        bool lost = false;            // its holder has destroyed it
    } turn;
    bool monitored = false;
    u32 global = 0;  // the handle that every process may open it by; 0: it is shared by NT handles
    // Made with RestrictSharedAccess: only these may open it, that is the process that made it and those it named later.
    struct Allowed {
        ke::Cell* process;  // with a reference; null: whichever is the window manager
    };
    bool restricted = false;
    svector<Allowed> allowed;
    ke::Cell* maker = nullptr;  // with a reference: who may change the list,
    u32 maker_device = 0;       // and by which device
    ke::Cell *mutex = nullptr, *fence = nullptr;  // of a texture: what is behind the same NT handle, with a reference
};
struct Shared : pn::Object {
    Shared() : pn::Object(pn::ObjType::Graphics) {}
    SharedThing& thing() const { return *gp<SharedThing>(cell->graphics); }
};
std::shared_ptr<Shared> share(SharedThing* t);  // takes it over
SharedThing* new_texture(u64 runtime, u32 runtime_size, u64 driver, u32 driver_size);
u64 add_part(SharedThing& t, u64 size, u64 data, u32 data_size);  // where its memory is; 0: there is none left
u32 name_globally(const Shared& s);                               // gives it a global handle
std::shared_ptr<Shared> by_global(u32 h, SharedThing::Kind kind);  // null: there is none of that kind
void restrict_to_maker(SharedThing& t, u32 device);
u32 open_mutex(const std::shared_ptr<Shared>& of, u64 data, u32 data_size);  // a handle for this process

// What a context has to do, in order.
struct Work {
    enum Kind { Commands, Signal, Tell, Wait, Present } kind;
    std::vector<std::shared_ptr<Object>> fences;
    std::vector<u64> values;
    std::shared_ptr<pn::Event> event;  // Tell: this point is reached. Commands: it is their turn
    std::shared_ptr<pn::Event> done;   // Commands: the program sets it when it has done them; without it they are done at once
    u32 releases = 0;                  // of that event when the commands came: a set and a reset at once count too
    u64 start = 0;                     // Commands of the later driver model: where values[0] is written when it is their turn
    bool started = false;
    std::vector<u8> token;  // Present: what the window manager gets now that the frame is drawn
};

struct Object {
    enum Type { Device, Context, Resource, Allocation, Fence, PagingQueue, Mutex } type;
    // An allocation. d3d10warp.dll describes what it wants to the driver in this form.
    struct {
        u32 kind, width, height, depth, format, pitch, size, mips;
    } what = {};
    u64 memory = 0, size = 0;  // of a fence: where its value is
    bool monitored = false;    // a fence whose value the program reads there
    bool owned = false;
    // Where the program finds it. 32-bit code cannot reach the session's memory, so that it gets a view of its own.
    u64 seen();  // 0: there is no room for one
    u64 view = 0;
    std::deque<Work> work;   // of a context
    i32 priority = 0, priority_inside = 0;  // of a context, among all and among those of its process
    std::vector<u32> parts;  // of a resource: its allocations
    u32 device = 0;          // of a resource or an allocation: goes with it
    std::shared_ptr<Shared> shared;  // where the memory or the value is, if other processes may use it too
    ~Object();
};

extern std::mutex g_mu;
extern std::condition_variable g_work_done;  // or a fence went on
u32 add(std::shared_ptr<Object> o);
std::shared_ptr<Object> find(u32 h, Object::Type type);
bool drop(u32 h);
bool is_adapter(u32 h);  // whether this names one

// Puts work behind what the context already has to do.
void give(const std::shared_ptr<Object>& context, Work w);
// Until the context has nothing to do. What is not drawn to its end is never shown: if the process ends meanwhile, the
// calling thread stays here.
void wait_until_finished(const std::shared_ptr<Object>& context);
void signal(const std::shared_ptr<Object>& fence, u64 value);
// For win32kbase.sys, which has a shared fence by its address: raises it now, or when the context has done its work.
void signal_shared(ke::Cell* fence, u64 value, u32 context);
void look_again();  // another process may have raised a fence that this one waits for

// For the cells of the type Graphics (ke.cpp). The ke lock is held.
std::shared_ptr<pn::Object> make_shared_proxy();
void shared_gone(u64 thing);
bool is_fence(const ke::Cell* c);

}  // namespace pn::win32k::dxgk

namespace pn::win32k {
// A present for the window manager. p: D3DKMT_PRESENT with a token in it, of up to so many bytes in 15254.
constexpr u32 kTokenBytes = 0x438;
NTSTATUS present_token(u64 p, const std::shared_ptr<dxgk::Object>& context);
// D3DKMT_SIGNALSYNCHRONIZATIONOBJECTFROMGPU and the same for a wait
NTSTATUS from_gpu(u64 p, dxgk::Work::Kind kind);
}  // namespace pn::win32k
