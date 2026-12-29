// How many Linux processes Windows may have. Android (12 and later) allows 32 that apps have started by themselves, those of
// all apps together. With more than 32 it ends as many as are too many: first those of the app that matters least to it at the
// moment (the oom adjustment), and of one app the one it has known the longest. Without the two spare ones (POCKETNT_CANARY),
// which the app starts before us, that would be the session's host, and all of Windows with it.
// (AOSP, services/core/java/com/android/server/am/PhantomProcessList.java, trimPhantomProcessesIfNecessary; the same in the
// releases 12, 14 and 16. DEFAULT_MAX_PHANTOM_PROCESSES is in ActivityManagerConstants.java; a maker can set another number.)
// So before a process that would be one too many the kernel ends the app that Windows has suspended the longest time ago. Windows
// does that, too, without telling the app, when memory is short; the app starts anew when it is wanted again.
//
// The one that was in front last ends only when nothing else helps: it may have opened the one in front now, to pick a file or
// take a photo, and is suspended while it waits for that. If it ended, so would the other, and the user's tap would be lost.
// Windows' resource manager knows such apps (UiFrozenDNK and the like), but tells no kernel.
//
// A start that finds no place waits for one: refused, a broker or a file picker takes the app in front with it. Only Windows'
// own background tasks (storage, updates, reports of errors) are refused at once, before all others. They come again.
//
// The user can switch Android's limit off. Then it is about memory: Windows keeps every app that was opened, suspended, and
// Android ends all of Windows when memory runs out. So there may be a cap on how many stay.
#pragma once
#include <sys/types.h>

#include <string>

#include "nt.hpp"

namespace pn::budget {

void init();  // by the one that makes the session, before it forks
// fork() for whatever the session starts. The child counts until its parent has let go of it and says so with ended(),
// which a signal handler may call.
pid_t fork();
void ended();

// A place for a process that is about to be started. Taking one may end an app and wait for its end, so no lock may be held.
// There may be none: then the process must not be started.
class Place {
public:
    explicit Place(const std::u16string& image);
    ~Place() { used(); }
    void used();  // the process is there and counted, or it will not come
    Place(const Place&) = delete;
    explicit operator bool() const { return taken_; }

private:
    bool taken_ = false;
};

void watch();  // in the host, once a second

}  // namespace pn::budget
