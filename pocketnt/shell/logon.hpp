#pragma once
// "pntshell.exe logon", which the kernel runs as the system when lsass.exe is up: gives the user an
// account, on a new machine, and logs it on. Programs then have a user with a name.
int log_user_on();
