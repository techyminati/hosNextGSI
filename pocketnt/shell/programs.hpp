#pragma once
#include "ui.hpp"

#include <string>
#include <vector>

// The programs of the Start menu.
namespace programs {

struct Program {
    std::wstring name, path;
    HICON icon;
    std::wstring place;  // a shortcut to a place of the shell, not to a file: its class id
    std::wstring also;  // what else a search finds it by: the names of its shortcut and its program
    std::wstring target;  // the program itself, where path is a shortcut to it
};

// Everyone's shortcuts, the user's own, and a few programs of Windows that have none. Needs COM, and
// takes a while.
std::vector<Program> *find();
void start(const Program &p);

// Writes them down for the app, which lists them in Android (WindowsApps.java).
int list_for_android();

// What the version information of a program calls it.
std::wstring description(const std::wstring &path);

// The paths of the pinned ones, in order; kept in the registry.
std::vector<std::wstring> pins();
void set_pins(const std::vector<std::wstring> &paths);

}
