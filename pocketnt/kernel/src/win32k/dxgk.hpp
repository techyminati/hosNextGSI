#pragma once
// What the D3DKMT handles of this process name: shared by dxgk.cpp and dxgk_work.cpp.
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <vector>

#include "../nt.hpp"
#include "../object.hpp"

namespace pn::win32k::dxgk {

struct Object;

// What a context of the later driver model has to do, in order.
struct Work {
    enum Kind { Commands, Signal, Tell, Wait } kind;
    std::vector<std::shared_ptr<Object>> fences;
    std::vector<u64> values;
    std::shared_ptr<pn::Event> event;  // Tell: this point is reached
    u64 start = 0;                     // Commands: where values[0] is written when it is their turn
    bool started = false;
};

struct Object {
    enum Type { Device, Context, Resource, Allocation, Fence, PagingQueue, KeyedMutex } type;
    // An allocation. d3d10warp.dll describes what it wants to the driver in this form.
    struct {
        u32 kind, width, height, depth, format, pitch, size, mips;
    } what = {};
    u64 memory = 0, size = 0;  // of a fence: where its value is
    bool owned = false;
    bool monitored = false;    // a fence: calls give an array with its values
    u32 pending = 0;  // of a context: work given to WARP's threads that is not done
    bool queued = false;     // a context of the later driver model, with
    std::deque<Work> work;
    std::vector<u32> parts;  // of a resource: its allocations
    // Of a shared resource: what another device of this program that opens it is given.
    std::vector<std::shared_ptr<Object>> whole;  // the allocations themselves
    std::vector<u8> runtime, driver;             // the private data of Direct3D and of the driver; an allocation has the driver's
    // Of a keyed mutex, with Direct3D's data in runtime.
    u64 key = 0, fence = 0;
    bool held = false;
    ~Object();
};

extern std::mutex g_mu;
extern std::condition_variable g_work_done;  // or a fence went on
u32 add(std::shared_ptr<Object> o);
std::shared_ptr<Object> find(u32 h, Object::Type type);
bool drop(u32 h);
// A number for the whole of the program, as the older kind of sharing has it: it names an object without keeping it.
u32 add_global(const std::shared_ptr<Object>& o);
std::shared_ptr<Object> find_global(u32 h, Object::Type type);
bool shared_known(u32 h);  // an allocation of a shared resource, by the handle it was made with: does anything hold it?
// What a handle that NtGdiDdDDIShareObjects made stands for.
std::vector<std::shared_ptr<Object>> shared_objects(u64 handle, NTSTATUS& s);

// The program has done the commands that a context started last.
void commands_done(const std::shared_ptr<Object>& context);
void signal(const std::shared_ptr<Object>& fence, u64 value);

}  // namespace pn::win32k::dxgk
