// The driver's side of the ring and of the shared memory (common/protocol.hpp).
#pragma once
#include <windows.h>

#include <vector>

#include "../common/protocol.hpp"

using gpu::u32;
using gpu::u64;
using gpu::u8;

void say(const char* f, ...);

// Memory both the program and the GPU see.
struct Slice {
    u32 arena = 0, offset = 0, size = 0;
    u8 kind = 0;
    explicit operator bool() const { return arena; }
    gpu::Place place(u32 more = 0) const { return {arena, offset + more}; }
};

class Client {
public:
    static Client* get();  // connects; null when there is no GPU process

    // Everything below is under this lock.
    SRWLOCK lock = SRWLOCK_INIT;
    const gpu::Header& header() const { return *header_; }

    // Room for a command of `size` bytes, to be filled in before push().
    void* reserve(u32 size);
    void push();
    template <typename T>
    T* command(gpu::Op op, u32 extra = 0) {
        u32 size = (sizeof(T) + extra + 7) & ~7u;
        T* c = static_cast<T*>(reserve(size));
        c->op = op;
        c->size = size;
        return c;
    }

    u32 serial() const { return serial_; }  // of the submission that is being put together
    u32 flush();                            // returns the number of the submission it has ended
    bool done(u32 serial) const { return int(header_->completed - serial) >= 0; }
    bool wait(u32 serial);                  // flushes if it has to
    bool known(u32 allocation) {  // to the kernel: Escape::Known
        u32 b = 0;
        u64 p = 0;
        return escape(gpu::Escape::Known, allocation, b, p) && b;
    }
    bool lost() const { return header_->lost; }

    Slice take(u32 size, gpu::ArenaKind kind);
    void give(const Slice& s);  // once the current submission is done
    u8* at(const Slice& s) const { return bases_[s.arena] + s.offset; }

    u32 new_id(int table);
    void free_id(int table, u32 id) { ids_[table].free.push_back(id); }
    u32 context = 0;  // whose commands these are

private:
    bool connect();
    bool escape(u32 op, u32 a, u32& b, u64& p);
    void wake();
    u32 add_arena(gpu::ArenaKind kind, u64 size);
    void reclaim();

    gpu::Header* header_ = nullptr;
    u8* ring_ = nullptr;
    u32 head_ = 0, pending_ = 0, serial_ = 1;
    std::vector<u8*> bases_{nullptr};

    struct Range { u32 arena, offset, size; };
    struct Pool {
        std::vector<Slice> free[16];  // of 256 bytes, 512, ... up to 4 MB
        Range bump{};
        std::vector<Range> big;       // free parts of the arenas for larger ones
    } pools_[2];
    struct Used { Slice slice; u32 serial; };
    std::vector<Used> used_;          // in the order of their submissions
    size_t used_at_ = 0;
    u64 used_bytes_ = 0;
    struct Ids { u32 next = 1; std::vector<u32> free; } ids_[16];
};

struct Locked {
    Client& c;
    explicit Locked(Client& c) : c(c) { AcquireSRWLockExclusive(&c.lock); }
    ~Locked() { ReleaseSRWLockExclusive(&c.lock); }
};
