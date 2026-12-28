#pragma once
#ifndef UNICODE
#define UNICODE
#define _UNICODE
#endif
#include <windows.h>

// .NET programs start several times as fast when their libraries have been compiled ahead of time. Windows does that
// itself after it was installed, with ngen; here the shell sees to it, once, behind everything else.
namespace native {
void start();         // on a thread of its own, some time after the desktop came
int run(bool all);    // now; `all`: also what is already done
}
