// SPDX-License-Identifier: AGPL-3.0-only
// What HarmonyOS' drivers ask hosnext-display for beside the screen. Each connection has a thread
// of its own (host.cpp); these are called on it.
#pragma once

#include <memory>

#include "disp.h"

namespace hosnext {

// D_AUDIO and D_MIC: one stream, which ends when this goes. open() answers the message itself.
class Sound {
public:
    static std::unique_ptr<Sound> open(int s, DMsg m);
    ~Sound();

private:
    Sound() = default;
    struct State;
    std::unique_ptr<State> mState;
};

// These take the connection over and return when it ends; the caller closes `s` and `memory`.
void serveVideo(int s, const DMsg& first, int memory);  // D_VIDEO
void serveVibrator(int s);                              // D_VIBRATOR

void stopVibrator();  // HarmonyOS has ended

}  // namespace hosnext
