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
    bool power = false;    // of the power manager, too
    bool sessions = false;  // of the session manager, smss
    bool wininit = false;   // of wininit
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
// A message to a port that the kernel answers itself, and where the answer goes:
NTSTATUS dwm_send(u64 send, u64 recv);          // the desktop window manager's
NTSTATUS csr_send(u64 h, u64 send, u64 recv);   // csrss's
// The services for ports, also for the older ones that nt/lpc.cpp has. The arguments are those of NtAlpc*.
NTSTATUS alpc_create(u64 out, u64 object_attributes, u32 flags, u64 max_message);
// server_sid: the account the server has to run as; 0: any.
NTSTATUS alpc_connect(Call& c, u64 out, const std::u16string& name, u64 port_attrs, u32 flags, u64 msg, u64 len_ptr,
                      u64 out_attrs, u64 in_attrs, u64 timeout, u64 server_sid = 0);
// lpc: the client gets its answer with alpc_complete(), and the port is its own context if it has none.
NTSTATUS alpc_accept(u64 out, u64 port_attrs, u64 context, u64 msg, u64 attrs, bool accept, bool lpc, bool narrow = false);
NTSTATUS alpc_complete(u64 h);
NTSTATUS alpc_exchange(Call& c, u64 h, u32 flags, u64 send, u64 send_attrs, u64 recv, u64 len_ptr, u64 recv_attrs, u64 timeout);
NTSTATUS alpc_impersonate(Call& c);  // (PortHandle, Message, ...)
u32 alpc_max_message(u64 h);         // the longest message the port's server takes
NTSTATUS lpc_connect(Call& c, const std::u16string& name);  // NtConnectPort, but for csrss's port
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
