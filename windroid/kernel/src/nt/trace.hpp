// Event tracing (ETW), nt/trace.cpp.
#pragma once

namespace pn {

void trace_host_init();  // in the session's host: forgets what a process had registered when it has ended

}  // namespace pn
