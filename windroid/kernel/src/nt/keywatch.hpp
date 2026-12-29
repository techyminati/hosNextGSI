// NtNotifyChangeKey: hearing of changes in the registry.
#pragma once
#include <list>
#include <memory>
#include <mutex>

#include "../registry.hpp"

namespace pn {

struct Call;
struct Thread;
struct KeyRequest;  // one call that waits

// What a key's handle keeps from its first request on. (All handles that were duplicated from one have the same.)
struct KeyWatch {
    KeyWatch(std::shared_ptr<RegNode> node, u32 filter, bool tree, bool second = false);
    ~KeyWatch();
    const std::shared_ptr<RegNode> node;
    const u32 filter;
    const bool tree;
    const bool second;     // the other key of NtNotifyChangeMultipleKeys: there only for that request
    bool pending = false;  // something has changed while nobody waited: the next request has its answer already
    std::list<std::shared_ptr<KeyRequest>> requests;
};

// The call's arguments from the event on, which are at `first`: event, APC, its context, status block, filter, tree,
// buffer, its size, asynchronous. The first looks whether they are right, the second makes a request of them; the third
// gives it to the key's watch, and to another key's if there is one, and returns what the call does.
NTSTATUS check_key_request(Call& c, int first);
std::shared_ptr<KeyRequest> new_key_request(Call& c, int first, NTSTATUS& s);
NTSTATUS watch_keys(Call& c, const std::shared_ptr<KeyRequest>& r, KeyWatch& watch, std::unique_ptr<KeyWatch> other);
// The last handle has been closed: the requests end with STATUS_NOTIFY_CLEANUP.
void key_handles_closed(KeyWatch& w);
// So do those of a thread that has ended, unless they were made to outlive it.
void key_requests_end(const Thread& th);

// ---- for registry.cpp, with its lock held -------------------------------------------------

// Tells who waits in this process. what: reg::CHANGED_...
void key_changed(const RegNode& n, u32 what);
void key_deleted(const RegNode& n);
// ... and those processes that wait for such a thing, once the change is in the journal.
void tell_key_changed(const RegNode& n, u32 what);
void tell_key_deleted(const RegNode& n);
// Keys have another path now, or are there again. `below`: a hive that has gone, whose keys nobody can wait for.
void keys_moved(const RegNode* below = nullptr);
void tell_keys_moved();

// Another process has told this one (ke.cpp). Without the lock.
void look_at_told_keys();

}  // namespace pn
