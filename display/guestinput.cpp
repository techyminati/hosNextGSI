// SPDX-License-Identifier: AGPL-3.0-only
// From Droidmony's app/src/main/java/moe/n4tsu/ash/Main.java.
#include "guestinput.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace hosnext {
namespace {

// Linux's numbers, spelled out so that the tests build anywhere.
constexpr int kSyn = 0, kKey = 1, kAbs = 3;
constexpr int kAbsX = 0, kAbsY = 1, kSlot = 0x2f, kPositionX = 0x35, kPositionY = 0x36,
              kTrackingId = 0x39, kBtnTouch = 0x14a;

// The directories of `path` below `root` that are missing, each the owner's.
bool makeDirs(const std::string& root, const std::string& path, uid_t owner) {
    for (size_t at = 0; at != std::string::npos;) {
        at = path.find('/', at + 1);
        const std::string dir = root + "/" + path.substr(0, at);
        if (mkdir(dir.c_str(), 0755) == 0) {
            if (lchown(dir.c_str(), owner, owner) != 0) return false;
        } else if (errno != EEXIST) {
            return false;
        }
    }
    return true;
}

bool write(const std::string& path, const std::string& text, uid_t owner) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    const bool ok = ::write(fd, text.data(), text.size()) == ssize_t(text.size()) &&
                    fchown(fd, owner, owner) == 0;
    close(fd);
    return ok;
}

bool link(const std::string& target, const std::string& path, uid_t owner) {
    unlink(path.c_str());
    return symlink(target.c_str(), path.c_str()) == 0 && lchown(path.c_str(), owner, owner) == 0;
}

}  // namespace

std::vector<GuestEvent> packet(const std::vector<Triple>& events, int64_t ns) {
    const int64_t sec = ns / 1000000000, usec = ns % 1000000000 / 1000;
    std::vector<GuestEvent> out;
    out.reserve(events.size() + 1);
    for (const Triple& e : events) {
        out.push_back({sec, usec, uint16_t(e.type), uint16_t(e.code), e.value});
    }
    out.push_back({sec, usec, kSyn, 0, 0});
    return out;
}

void GuestTouch::set(int slot, bool down, int x, int y) {
    if (slot < 0 || slot >= kSlots) return;
    const unsigned bit = 1u << slot;
    if (!down && !(mDown & bit)) return;
    mEvents.push_back({kAbs, kSlot, slot});
    if (!down) {
        mEvents.push_back({kAbs, kTrackingId, -1});
        mDown &= ~bit;
        return;
    }
    if (!(mDown & bit)) {
        mEvents.push_back({kAbs, kTrackingId, ++mTrack & 0xffff});
        mDown |= bit;
    }
    mEvents.push_back({kAbs, kPositionX, x});
    mEvents.push_back({kAbs, kPositionY, y});
    if (!mPlaced) {
        mEvents.push_back({kAbs, kAbsX, x});
        mEvents.push_back({kAbs, kAbsY, y});
        mPlaced = true;
    }
}

void GuestTouch::liftAll() {
    for (int slot = 0; slot < kSlots; slot++) set(slot, false, 0, 0);
}

std::vector<Triple> GuestTouch::take() {
    if ((mWasDown == 0) != (mDown == 0)) mEvents.push_back({kKey, kBtnTouch, mDown ? 1 : 0});
    mWasDown = mDown;
    mPlaced = false;
    std::vector<Triple> out;
    out.swap(mEvents);
    return out;
}

bool makeDevice(const std::string& root, int n, const std::string& name,
                const std::string& description, uid_t owner) {
    const std::string number = std::to_string(n), minor = std::to_string(64 + n);
    const std::string input = "sys/devices/virtual/input/input" + number;
    const std::string event = input + "/event" + number;
    if (!makeDirs(root, event, owner) || !makeDirs(root, "sys/class/input", owner) ||
        !makeDirs(root, "sys/dev/char", owner) || !makeDirs(root, "dev/input", owner)) {
        return false;
    }
    const std::string at = root + "/";
    bool ok = write(at + input + "/name", name + "\n", owner) &&
              write(at + input + "/uevent",
                    "PRODUCT=6/1/1/1\nNAME=\"" + name + "\"\nPHYS=\"msh/input" + number + "\"\n" +
                            description,
                    owner) &&
              write(at + event + "/uevent",
                    "MAJOR=13\nMINOR=" + minor + "\nDEVNAME=input/event" + number + "\n", owner) &&
              write(at + event + "/dev", "13:" + minor + "\n", owner);
    const std::string up = "../../devices/virtual/input/input" + number;
    ok = ok && link("../../../../../class/input", at + input + "/subsystem", owner) &&
         link("../../../../../../class/input", at + event + "/subsystem", owner) &&
         link(up, at + "sys/class/input/input" + number, owner) &&
         link(up + "/event" + number, at + "sys/class/input/event" + number, owner) &&
         link(up + "/event" + number, at + "sys/dev/char/13:" + minor, owner);
    const std::string pipe = at + "dev/input/event" + number;
    unlink(pipe.c_str());
    return ok && mkfifo(pipe.c_str(), 0600) == 0 && chown(pipe.c_str(), owner, owner) == 0 &&
           chmod(pipe.c_str(), 01660 | n) == 0;
}

void removeDevice(const std::string& root, int n) {
    const std::string number = std::to_string(n);
    const std::string input = root + "/sys/devices/virtual/input/input" + number;
    for (const std::string& path :
         {root + "/dev/input/event" + number, root + "/sys/class/input/input" + number,
          root + "/sys/class/input/event" + number,
          root + "/sys/dev/char/13:" + std::to_string(64 + n), input + "/event" + number + "/uevent",
          input + "/event" + number + "/dev", input + "/event" + number + "/subsystem",
          input + "/name", input + "/uevent", input + "/subsystem"}) {
        unlink(path.c_str());
    }
    rmdir((input + "/event" + number).c_str());
    rmdir(input.c_str());
}

}  // namespace hosnext
