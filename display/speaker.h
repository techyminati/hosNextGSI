// SPDX-License-Identifier: GPL-3.0-or-later
//
// Plays what Windows 10 Mobile has mixed. PocketNT plays by itself (pntsound); WinDroid's kernel
// hands its memory for sound to who shows the screen, with the first "a" line of a session
// (windroid/kernel/driver/common/sound.hpp has the layout).
#pragma once

namespace wingsi {

class Speaker {
public:
    ~Speaker() { close(); }
    // Takes the descriptor over in any case. False if it is not the memory it should be.
    bool open(int fd);
    // Returns when nothing uses the memory any more.
    void close();

private:
    struct Player;
    Player* mPlayer = nullptr;
};

}  // namespace wingsi
