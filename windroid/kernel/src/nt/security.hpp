// Who may open an object: the security descriptors of all objects but most keys (security.cpp; rights.cpp for files).
#pragma once
#include "../object.hpp"
#include "token.hpp"

namespace pn {

// What the rights to read, write, execute and everything mean for the objects of a type.
const u32* generic_of(ObjType t);
// Gives a new object its descriptor: the one its maker passes (sd; 0: none), and for what that leaves out what the token
// has for such cases. An object with neither a descriptor nor a name gets none: whoever has a handle may do anything.
// `path`: where it is made; the directory may have something for it.
void secure(Object& o, u64 sd, bool always, const Token& maker = *effective_token(), const std::u16string& path = {});
u32 rights_of_maker(ObjType t, u32 access);  // whoever makes an object gets what they ask for
// Whether the caller may have a handle to an object that is there already. access: as asked for, then as the handle gets it.
NTSTATUS may_open(const Object& o, u32& access);
NTSTATUS may_connect(const ke::Cell& port);
NTSTATUS may_add(const std::u16string& path, bool directory = false);  // something new to the directory that the path names
NTSTATUS may_own(u64 sd, const std::u16string& name = {});  // whether the caller may give what they make this descriptor's owner
// The rights of a handle that comes from one with `had`: no more than those, unless the object's descriptor allows it.
NTSTATUS may_duplicate(const Object& o, u32 had, u32& access);

// Keys, as long as their descriptors are only kept: whether the caller may change this one, or put a hive there or take it
// away. Says no to apps alone, and only where an app could answer for the user. `above`: what happens moves the keys below, too.
NTSTATUS may_change_key(const std::u16string& path, const char* what, bool above = false);
NTSTATUS may_place_hive(const std::u16string& path, const char* what);
// All touches and keys, whomever they are for (win32k/rim.cpp): with them a program would know what is typed in another one.
// In Windows any may, and only the window manager does. Here nobody else may once there is one, and an app never.
NTSTATUS may_read_input();

// The privileges that the phone's registry lists for the app container with this package, 0 if there is no list (secmgr.cpp).
u64 chamber_privileges(const std::u16string& package);

// Files, by their path on the host (rights.cpp).
void files_init(bool say);  // in a first process, before the registry; say: write to the log whether files are checked
std::string file_security(const std::string& host, bool directory);  // empty: nothing is known
// needs: what the call takes beside the rights of the handle. backup: FILE_OPEN_FOR_BACKUP_INTENT, with which two privileges count.
NTSTATUS may_open_file(const std::string& host, bool directory, u32& access, u32 needs = 0, bool backup = false);
NTSTATUS may_make_file(const std::string& host, bool directory, u64 sd = 0);  // sd: what its maker says
NTSTATUS may_own_file(const std::string& host, u64 sd);  // as may_own(), for a file
bool may_use_file(const std::string& host, bool directory, u32 access, u32 needs, const char* what);  // access: the handle's
// Whether an app is at work and may not do this to a file in C:\Windows or C:\Programs, whatever its handle says: another program
// may have given it one with more rights than it has.
bool closed_to_apps(const std::string& host, bool directory, u32 needs);
// These say false if the host has no room for it.
bool secure_file(const std::string& host, bool directory, u64 sd);  // a new one; sd: what its maker says, or 0
bool set_file_security(const std::string& host, bool directory, u64 sd, u32 what);  // the parts that `what` names
bool take_file_security_along(const std::string& host, bool directory);             // before it gets another name

}  // namespace pn
