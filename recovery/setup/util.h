// SPDX-License-Identifier: GPL-3.0-or-later
// What all of hosnext-setup needs: its stdout lines, files and sums.
#pragma once

#include <sys/types.h>

#include <csignal>
#include <cstdint>
#include <string>

namespace hosnext {

extern volatile sig_atomic_t g_stop;  // set by SIGTERM
extern pid_t g_child;                 // the one that unpacks an image
extern std::string g_unfinished;      // removed again if setup fails

void say(const std::string& line);
[[noreturn]] void die(const std::string& why);

bool isLink(const std::string& path);
bool isDir(const std::string& path);   // itself, not what a link leads to
bool isFile(const std::string& path);  // as seen through a link
bool there(const std::string& path);   // a file or a link
std::string parentOf(const std::string& path);
void makeDirs(const std::string& path);
std::string readFile(const std::string& path);  // dies if it cannot
// Written beside and renamed, since a running program may still use the old one.
void putFile(const std::string& path, const std::string& data, bool run);
void makeLink(const std::string& path, const std::string& to);
void moveFile(const std::string& from, const std::string& to);
// Removes a tree, also the folders that not even their owner may enter. Links are not followed.
void wipe(const std::string& path);
// A path below a folder, whose parents are made; what would lead out of it is refused.
std::string below(const std::string& root, const std::string& name);

std::string hex(const unsigned char* p, size_t n);
std::string sha256(const std::string& data);

}  // namespace hosnext
