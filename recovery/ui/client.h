// SPDX-License-Identifier: GPL-3.0-or-later
// The UI's two helpers: the Wi-Fi daemon and the firmware setup program.
#pragma once

#include <sys/types.h>

#include <string>
#include <vector>

namespace hosnext {

struct Network {
    std::string ssid, security;
    int dbm = 0;
    bool saved = false;
};

struct WifiStatus {
    std::string state = "off", ssid, address;
};

void wifiScan();
std::vector<Network> wifiList();
WifiStatus wifiStatus();
bool wifiConnect(const std::string& ssid, const std::string& security, const std::string& pass);
void wifiForget(const std::string& ssid);

// hosnext-setup, run as uid 2900, and what it has said so far.
class Setup {
public:
    ~Setup() { stop(); }
    // `install KIND`, from `file` if it is not "", instead of downloading.
    void install(const std::string& bin, const std::string& kind, const std::string& file);
    // `reset KIND` or `erase KIND`.
    void command(const std::string& bin, const std::string& command, const std::string& kind);
    void stop();  // what is there is removed: an installation starts over
    void poll();

    bool running() const { return mPid > 0; }
    // The new root is being put in its place: over soon, and not to be stopped.
    bool finishing() const { return running() && step == "finish"; }
    bool done = false;
    bool installing = false;
    std::string error, retry, step;
    long long have = 0, total = 0;
    long long stepDone = 0, stepTotal = 0;
    double speed = 0;  // bytes a second

private:
    void run(const std::string& program, const std::vector<std::string>& args);
    void line(const std::string& l);
    pid_t mPid = -1;
    int mFd = -1;
    std::string mBuffer;
    long long mSampleBytes = 0;
    double mSampleTime = 0;
};

}  // namespace hosnext
