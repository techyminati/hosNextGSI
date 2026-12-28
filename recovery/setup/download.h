// SPDX-License-Identifier: GPL-3.0-or-later
// HTTP download with resume, and SHA-256.
#pragma once
#include <csignal>
#include <cstdint>
#include <string>

extern volatile sig_atomic_t g_stop;  // set by SIGTERM

// Downloads url into the file part, resuming what is there, retrying network failures until g_stop.
// size 0 means not known. Returns false with a message in error.
bool download(const std::string& url, const std::string& part, uint64_t size, std::string& error);

// SHA-256 of a file as lower case hex; empty if it cannot be read or g_stop is set.
std::string sha256_file(const std::string& path);
