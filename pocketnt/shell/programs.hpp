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
    ULONGLONG made = 0;  // when the shortcut was, as a FILETIME
};

// Everyone's shortcuts, the user's own, and a few programs of Windows that have none. Needs COM, and
// takes a while.
std::vector<Program> *find();
void start(const Program &p);
// Without the rights of an administrator, which every program has otherwise. Only a program itself, or a shortcut to one.
bool can_limit(const Program &p);
void start_limited(const Program &p);
bool run_limited(const wchar_t *path, const wchar_t *args, const wchar_t *dir);
// Whether a file is this program: by its path (0), by what the shortcut leads to (1), or by its name (2), as with another
// shortcut to the same program, on the desktop.
bool is(const Program &p, const std::wstring &path, int by);
bool to_desktop(const Program &p);  // a shortcut there
// Those that were installed in the last two weeks, the newest first.
std::vector<int> recent(const std::vector<Program> &all);

// Writes them down for the app, which lists them in Android (WindowsApps.java).
int list_for_android();

// What the version information of a program calls it.
std::wstring description(const std::wstring &path);

// The paths of the pinned ones, in order; kept in the registry.
std::vector<std::wstring> pins();
void set_pins(const std::vector<std::wstring> &paths);
// Adds a file or a folder to them, for Explorer's menu.
int pin(const wchar_t *path);

}
