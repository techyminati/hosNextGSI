#pragma once
#include "ui.hpp"

// The notification area: the icons programs put next to the clock, and what they have to say.
namespace tray {
void init();                                 // on the taskbar's thread
LRESULT message(const COPYDATASTRUCT &data);  // what shell32 sends for a program
bool tidy();                                  // forgets the icons of windows that are gone; true if any was

int count();
HICON icon(int i);
const wchar_t *tip(int i);
void mouse(int i, UINT msg, POINT at);  // passes a click on
int unread();
void toggle_list();  // the notifications there were
}
