// SPDX-License-Identifier: GPL-3.0-or-later
//
// The display's end of PocketNT's session socket (pocketnt/kernel/src/win32k/host.cpp has the
// protocol), which PocketNT's app has in Link.java: lines of text both ways, and the screen as
// shared memory that the session draws into.
#pragma once

#include <stdint.h>
#include <sys/types.h>

#include <deque>
#include <string>

namespace wingsi {

struct Box {
    int left = 0, top = 0, right = 0, bottom = 0;
    bool empty() const { return left >= right || top >= bottom; }
    void add(const Box& b);
    // The part of it inside a picture of this size.
    Box within(int width, int height) const;
};

class Session {
public:
    ~Session() { close(); }

    // Connects to the abstract socket `name` as `uid`: the session serves its own user alone, and
    // the name is anyone's to take while it does not run. Any user with -1.
    bool open(const std::string& name, uid_t uid);
    void close();
    int fd() const { return mFd; }

    // Never waits for long: a session that takes nothing for a second is given up.
    void send(const std::string& line);

    // Reads what has come. False once the connection is over.
    bool receive();
    // The next line that was received, but for those of the picture, which are dealt with.
    bool next(std::string* line);

    // The picture, BGRX; null before there is one. `width` and `height` of it, `stride` in pixels.
    const uint32_t* pixels() const { return mPixels; }
    int width() const { return mWidth; }
    int height() const { return mHeight; }
    int stride() const { return mStride; }
    // What has changed of it since the last call.
    Box takeDirty();
    // The memory for sound that came with an "a" line (speaker.h), once; -1 without one.
    int takeSound();

private:
    void picture(const std::string& line);
    void unmap();

    int mFd = -1, mMemory = -1, mSound = -1;
    std::string mIn;
    std::deque<std::string> mLines;
    void* mMap = nullptr;
    size_t mMapped = 0;
    const uint32_t* mPixels = nullptr;
    int mWidth = 0, mHeight = 0, mStride = 0;
    Box mDirty;
};

}  // namespace wingsi
