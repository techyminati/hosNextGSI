// LPC: the message ports from before ALPC. Windows 10's kernel has them as ALPC ports with other calls, and
// so have we (nt/alpc.cpp). Builds up to 15254 use them between lsass, wininit, csrss and the window manager.
//
// A server listens on its connection port, accepts a client, which gives it a port for that client, and
// then completes the connection; only now does the client go on. Messages with an answer are requests;
// a server's thread sends its answer and gets the next message with one call.
#include <cstring>
#include <vector>

#include "../log.hpp"
#include "alpc.hpp"

namespace pn {

namespace {

// PORT_MESSAGE
constexpr u32 kHeader = 0x28, kTotalLength = 2, kType = 4, kMessageId = 0x18;
constexpr u16 LPC_REQUEST = 1, LPC_CONNECTION_REQUEST = 10, LPC_CONTINUATION_REQUIRED = 0x2000;
constexpr u32 RELEASE_MESSAGE = 0x10000, SYNC_REQUEST = 0x20000, SYNC_CONNECTION = 0x20000;

// Programs compare the types of messages with those that LPC had.
NTSTATUS receive(Call& c, u64 port, u32 flags, u64 send, u64 recv, u64 timeout) {
    NTSTATUS s = alpc_exchange(c, port, flags, send, 0, recv, 0, 0, timeout);
    if (s == st::SUCCESS && recv) *gp<u16>(recv + kType) &= static_cast<u16>(~LPC_CONTINUATION_REQUIRED);
    return s;
}

// A message that begins a conversation has no identity yet, whatever its sender left there.
void begin(u64 msg) { *gp<u32>(msg + kMessageId) = 0; }

}  // namespace

// NtCreatePort(PortHandle, ObjectAttributes, MaxConnectionInfoLength, MaxMessageLength, MaxPoolUsage)
NTSYS(NtCreatePort) { return alpc_create(c.arg(0), c.arg(1), 0, c.arg32(3)); }
NTSYS(NtCreateWaitablePort) { return alpc_create(c.arg(0), c.arg(1), 0, c.arg32(3)); }

// NtConnectPort(PortHandle, PortName, SecurityQos, ClientView, ServerView, MaxMessageLength,
//               ConnectionInformation, ConnectionInformationLength)
NTSTATUS lpc_connect(Call& c, const std::u16string& name) {
    if (c.arg(3) || c.arg(4)) {
        PN_REFUSED("[port] a connection to %s with shared memory is not supported", narrow(name).c_str());
        return st::NOT_SUPPORTED;
    }
    u64 info = c.arg(6);
    u32* length = out_ptr<u32>(c.arg(7));
    u32 size = info && length ? *length : 0;
    std::vector<u8> msg(kHeader + size);
    u64 room = msg.size(), at = reinterpret_cast<u64>(msg.data());
    *gp<u16>(at) = static_cast<u16>(size);
    *gp<u16>(at + kTotalLength) = static_cast<u16>(kHeader + size);
    if (size) std::memcpy(&msg[kHeader], gp<void>(info), size);
    u64 port = 0;
    NTSTATUS s = alpc_connect(c, reinterpret_cast<u64>(&port), name, 0, SYNC_CONNECTION, at, reinterpret_cast<u64>(&room), 0, 0, 0);
    if (!nt_success(s)) return s;
    if (size) {  // what the server says about itself
        *length = std::min<u32>(size, *gp<u16>(at));
        std::memcpy(gp<void>(info), &msg[kHeader], *length);
    }
    if (u64 longest = c.arg(5)) *gp<u32>(longest) = alpc_max_message(port);
    *gp<u64>(c.arg(0)) = port;
    return st::SUCCESS;
}

// NtListenPort(PortHandle, ConnectionRequest)
NTSYS(NtListenPort) {
    for (;;) {
        NTSTATUS s = receive(c, c.arg(0), 0, 0, c.arg(1), 0);
        if (s != st::SUCCESS || *gp<u16>(c.arg(1) + kType) == LPC_CONNECTION_REQUEST) return s;
    }
}

// NtAcceptConnectPort(PortHandle, PortContext, ConnectionRequest, AcceptConnection, ServerView, ClientView)
NTSYS(NtAcceptConnectPort) {
    if (c.arg(4)) return st::NOT_SUPPORTED;                 // shared memory of the server's
    if (u64 view = c.arg(5)) std::memset(gp<void>(view + 8), 0, 0x10);  // REMOTE_PORT_VIEW: the client has none
    return alpc_accept(c.arg(0), 0, c.arg(1), c.arg(2), 0, c.flag(3), true);
}

NTSYS(NtCompleteConnectPort) { return alpc_complete(c.arg(0)); }

// NtReplyWaitReceivePortEx(PortHandle, PortContext, ReplyMessage, ReceiveMessage, Timeout)
static NTSTATUS reply_wait_receive(Call& c, u64 timeout) {
    u64 context[6] = {0x20000000};  // ALPC_MESSAGE_ATTRIBUTES with room for the context
    if (u64 reply = c.arg(2)) {
        NTSTATUS s = alpc_exchange(c, c.arg(0), RELEASE_MESSAGE, reply, 0, 0, 0, 0, 0);
        if (!nt_success(s)) return s;
    }
    NTSTATUS s = alpc_exchange(c, c.arg(0), 0, 0, 0, c.arg(3), 0, reinterpret_cast<u64>(context), timeout);
    if (s != st::SUCCESS) return s;
    *gp<u16>(c.arg(3) + kType) &= static_cast<u16>(~LPC_CONTINUATION_REQUIRED);
    if (u64 out = c.arg(1)) *gp<u64>(out) = context[1];
    return st::SUCCESS;
}
NTSYS(NtReplyWaitReceivePort) { return reply_wait_receive(c, 0); }
NTSYS(NtReplyWaitReceivePortEx) { return reply_wait_receive(c, c.arg(4)); }

// NtReplyPort(PortHandle, ReplyMessage)
NTSYS(NtReplyPort) { return receive(c, c.arg(0), RELEASE_MESSAGE, c.arg(1), 0, 0); }

// NtRequestPort(PortHandle, RequestMessage): no answer comes
NTSYS(NtRequestPort) {
    begin(c.arg(1));
    return receive(c, c.arg(0), RELEASE_MESSAGE, c.arg(1), 0, 0);
}

// NtRequestWaitReplyPort(PortHandle, RequestMessage, ReplyMessage). Within a request, a message of the type
// of one is a question back to who made it.
NTSYS(NtRequestWaitReplyPort) {
    if (*gp<u16>(c.arg(1) + kType) != LPC_REQUEST) begin(c.arg(1));
    return receive(c, c.arg(0), SYNC_REQUEST, c.arg(1), c.arg(2), 0);
}

NTSYS(NtImpersonateClientOfPort) { return alpc_impersonate(c); }

}  // namespace pn
