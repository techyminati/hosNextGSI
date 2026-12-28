// Programs that start with Windows.
#pragma once
#include <windows.h>

namespace startup {

// Once the desktop is there: starts what programs have asked for in the registry's Run keys, on a thread of its own.
void start();

}  // namespace startup
