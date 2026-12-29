// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's image.cc, which takes the files out of an image of a file system: its
// command line's main() is called imageMain here. It is included because Soong takes no sources
// from outside a module's folder.
#pragma clang diagnostic ignored "-Weverything"
#define MAIN
#define main imageMain
#include "../../droidmony/native/image.cc"
