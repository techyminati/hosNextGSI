#pragma once
#include "ui.hpp"

// The Start menu: a field to search in, the pinned programs, and all of them.
namespace start {
void init();    // on the taskbar's thread
void toggle();
bool shown();
void power_menu(HWND owner, POINT at);
}
