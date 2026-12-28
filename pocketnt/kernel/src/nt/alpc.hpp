// ALPC ports (nt/alpc.cpp).
#pragma once
#include <memory>
#include <vector>

#include "../ke.hpp"
#include "../syscall.hpp"

namespace pn {

struct PortObject : Object {
    explicit PortObject(ke::Port* p) : Object(ObjType::Port), port(p) {}
    ke::Port* port;  // null: one of the kernel's own, that of the built-in csrss (nt/csr.cpp) or
    bool monitor = false;  // of the security reference monitor
    bool sessions = false;  // of the session manager, smss
    bool pdc = false;  // the power dependency coordinator
    bool dwm = false;       // of the desktop window manager
    std::shared_ptr<Object> completion;  // where arrivals are announced, in the owner's process
    u64 key = 0;
    u32 announced = 0;  // of the port's arrivals
    bool waitable() const override { return port != nullptr; }
    bool signaled(Thread*) const override;
};

std::shared_ptr<Object> alpc_port_object(ke::Cell* c);
void alpc_port_gone(ke::Port* p);  // the last handle was closed; ke's lock held
void alpc_announce();              // posts what arrived to completion ports; wait_mutex() held

// What a pool's thread leaves to be done when it goes to wait: WORKER_FACTORY_DEFERRED_WORK
// {Message, PortHandle, MessageFlags, Flags}, flag 1 a message to send. RPC answers that way.
void alpc_deferred(u64 work);
u64 dwm_send(Call& c);  // the same on the desktop window manager's
u64 csr_send(Call& c);  // NtAlpcSendWaitReceivePort on csrss's port
// The NSI service, which this process is, wants to know of changes; and telling it one: the arguments
// of its notification procedure, as NDR.
void alpc_nsi_service();
bool alpc_nsi_notify(const std::vector<u8>& ndr);
// Starts the event log service if it does not run, and waits for it.
void alpc_event_log();
// This process can read event logs, not only write them.
void alpc_reads_events();
// Queues a packet on an I/O completion port (nt/iocp.cpp). wait_mutex() held.
void iocp_post(Object* port, u64 key, u64 apc, u64 status, u64 information);
// Takes back the packets with that key nobody has fetched yet. wait_mutex() held.
void iocp_forget(Object* port, u64 key);
// The program has closed a handle to an ALPC port. What still says that it has messages is taken back when
// that was the last one: the key is a structure of the program's, which it frees now.
void alpc_closed(const std::shared_ptr<Object>& port);

}  // namespace pn
