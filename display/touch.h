// SPDX-License-Identifier: GPL-3.0-or-later
//
// Fingers on the phone's screen as Windows' mouse, as PocketNT's app has them: a tap is a click, a
// long press a right click, a finger that moves scrolls or drags, as the session says of the place
// ('g' lines), and two fingers scroll. No device and no socket here: tested by touch_test.cpp.
#pragma once

#include <stdint.h>
#include <stdlib.h>

#include <algorithm>
#include <functional>
#include <string>

namespace wingsi {

class Touch {
public:
    using Send = std::function<void(const std::string&)>;
    // `slop`: how far a finger moves, in Windows' pixels, before it is no tap. `notch`: how far
    // for one notch of the wheel.
    Touch(int slop, int notch, Send send) : mSlop(slop), mNotch(notch), mSend(std::move(send)) {}

    // What a finger that moves does at x, y: 2 drags, anything else scrolls.
    void kind(int kind) { mDrags = kind == 2; }

    void down(int id, int x, int y, int64_t ms) {
        if (id < 0 || id >= kFingers || mFingers[id].down) return;
        mFingers[id] = {true, x, y};
        mCount++;
        if (mCount == 1) {
            mX = mLastX = x, mY = mLastY = y;
            mSince = ms;
            mState = kPressed;
            mDrags = false;
            mFirst = id;
            point(x, y, 0);  // the session answers what moving does here
        } else if (mCount == 2 && mState != kDone) {
            if (mState == kDragging) point(mLastX, mLastY, 0);
            mState = kTwo;
            center(&mLastX, &mLastY);
        }
    }

    void move(int id, int x, int y) {
        if (id < 0 || id >= kFingers || !mFingers[id].down) return;
        mFingers[id].x = x, mFingers[id].y = y;
        if (mState == kTwo) {
            if (mCount < 2) return;
            int cx, cy;
            center(&cx, &cy);
            scroll(cx, cy);
            return;
        }
        if (id != mFirst) return;
        if (mState == kPressed && std::max(abs(x - mX), abs(y - mY)) > mSlop) {
            if (mDrags) {
                point(mX, mY, 1);  // from where the finger went down
                mState = kDragging;
            } else {
                mState = kScrolling;
            }
        }
        if (mState == kDragging) {
            point(x, y, 1);
            mLastX = x, mLastY = y;
        } else if (mState == kScrolling) {
            scroll(x, y);
        }
    }

    void up(int id, int64_t ms) {
        if (id < 0 || id >= kFingers || !mFingers[id].down) return;
        tick(ms);
        mFingers[id].down = false;
        mCount--;
        if (mState == kPressed) {
            point(mX, mY, 1);
            point(mX, mY, 0);
        } else if (mState == kDragging && id == mFirst) {
            point(mLastX, mLastY, 0);
        }
        if (mState != kTwo) mState = kDone;
        if (mCount == 0) mState = kIdle, mWheelX = mWheelY = 0;
    }

    // A finger that rests long enough clicks with the right button. Returns the milliseconds until
    // this is to be called again, -1 for never.
    int tick(int64_t ms) {
        if (mState != kPressed) return -1;
        const int64_t left = mSince + kLongPressMs - ms;
        if (left > 0) return int(left);
        point(mX, mY, 2);
        point(mX, mY, 0);
        mState = kDone;
        return -1;
    }

    // The fingers are gone, or are not Windows' any more: nothing stays pressed.
    void cancel() {
        if (mState == kDragging) point(mLastX, mLastY, 0);
        for (Finger& f : mFingers) f.down = false;
        mCount = 0;
        mState = kIdle;
        mWheelX = mWheelY = 0;
    }

private:
    static constexpr int kFingers = 10;
    static constexpr int kLongPressMs = 500;
    enum State { kIdle, kPressed, kDragging, kScrolling, kTwo, kDone };
    struct Finger {
        bool down = false;
        int x = 0, y = 0;
    };

    void point(int x, int y, int buttons) {
        mSend("m " + std::to_string(x) + " " + std::to_string(y) + " " + std::to_string(buttons));
    }

    void center(int* x, int* y) const {
        int64_t sx = 0, sy = 0;
        for (const Finger& f : mFingers) {
            if (f.down) sx += f.x, sy += f.y;
        }
        *x = int(sx / std::max(mCount, 1)), *y = int(sy / std::max(mCount, 1));
    }

    // The page goes with the finger: down turns the wheel away from the user.
    void scroll(int x, int y) {
        mWheelX += (mLastX - x) * 120, mWheelY += (y - mLastY) * 120;
        mLastX = x, mLastY = y;
        // In quarters of a notch: programs that count whole ones add them up.
        const int step = mNotch * 30;
        if (const int n = mWheelY / step) mSend("w " + std::to_string(n * 30)), mWheelY -= n * step;
        if (const int n = mWheelX / step) mSend("h " + std::to_string(n * 30)), mWheelX -= n * step;
    }

    const int mSlop, mNotch;
    const Send mSend;
    Finger mFingers[kFingers];
    State mState = kIdle;
    int mCount = 0, mFirst = 0;
    int mX = 0, mY = 0, mLastX = 0, mLastY = 0;
    int mWheelX = 0, mWheelY = 0;
    int64_t mSince = 0;
    bool mDrags = false;
};

}  // namespace wingsi
