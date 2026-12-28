#pragma once
#include "ui.hpp"

#include <string>
#include <vector>

// Which program opens a file. The programs that Windows has for videos, pictures and pages are apps of the Store or not in
// the image, and most of what users install here is unpacked, and registers no types.
namespace files {

int open(const wchar_t *what);       // a file, or an address: the best program that is there, or Android
int open_with(const wchar_t *file);  // asks which one
int unpack(const wchar_t *file);     // extracts an x86/x64 installer with 7-Zip and launches any ARM64 app inside
int mount(const wchar_t *image);      // puts a disc image into its drive, and shows it
void look_at_drives();               // tells Explorer when a disc has come or gone; asked every second
int background(const wchar_t *file);  // the picture of the desktop
int settings(const wchar_t *uri);    // ms-settings: the page of the Control Panel, or the app's menu
bool picture(const wchar_t *file);   // whether the viewer (viewer.hpp) shows this type

}
