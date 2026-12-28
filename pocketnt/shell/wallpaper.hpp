#pragma once
#ifndef UNICODE
#define UNICODE
#define _UNICODE
#endif
#include <windows.h>

namespace wallpaper {
void paint();  // reads the user's setting again; needs COM
}
