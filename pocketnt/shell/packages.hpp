#pragma once

// Packages of the Windows Installer, which "pntshell.exe msi PATH" opens.
namespace packages {
int install(const wchar_t *msi);
}
