// SPDX-License-Identifier: AGPL-3.0-only
// What changes while HarmonyOS runs. From Droidmony's Main.java and Net.java.
#include <dirent.h>
#include <stdlib.h>

#include "files.h"
#include "guest.h"

namespace hosnext {
namespace {

std::string word(const std::string& path) {
    std::string s = readFile(path);
    while (!s.empty() && (s.back() == '\n' || s.back() == ' ')) s.pop_back();
    return s;
}

// The host's battery, from whichever supply of its kernel says it is one, and any charger.
Battery batteryNow() {
    Battery b;
    const std::string supplies = "/sys/class/power_supply/";
    DIR* dir = opendir(supplies.c_str());
    if (!dir) return b;
    std::string battery;
    while (dirent* e = readdir(dir)) {
        const std::string name = e->d_name;
        if (name[0] == '.') continue;
        const std::string at = supplies + name + "/", type = word(at + "type");
        if (type == "Battery") {
            // A stylus or a gamepad is a battery too: the one of that name wins.
            if (battery.empty() || name == "battery") battery = at;
        } else if (word(at + "online") == "1") {
            b.plugged = true;
            b.charger = type == "Mains" || type == "Wireless" ? type : "USB";
        }
    }
    closedir(dir);
    if (battery.empty()) return b;
    auto number = [&](const char* name, long long otherwise) {
        const std::string s = word(battery + name);
        return s.empty() ? otherwise : atoll(s.c_str());
    };
    auto text = [&](const char* name, const std::string& otherwise) {
        const std::string s = word(battery + name);
        return s.empty() ? otherwise : s;
    };
    b.present = number("present", 1) != 0;
    b.status = text("status", b.status);
    b.health = text("health", b.health);
    b.technology = text("technology", b.technology);
    b.capacity = static_cast<int>(number("capacity", b.capacity));
    b.temp = static_cast<int>(number("temp", b.temp));
    b.voltage = number("voltage_now", b.voltage);
    b.current = number("current_now", 0);
    b.charge = number("charge_counter", 0);
    return b;
}

// What this HarmonyOS has sent and received, by the interface it sees (2 cable, 3 Wi-Fi,
// 4 mobile). All of the host's traffic counts: nothing else runs to speak of.
class Counter {
  public:
    void count(const Container& c, const std::string& iface, Kind kind) {
        Traffic now;
        if (iface.empty() || !deviceTraffic(readFile("/proc/net/dev"), iface, &now)) return;
        const int i = kind == kWifi ? 1 : kind == kMobile ? 2 : 0;
        // Another interface's counters start anew.
        const bool moved = iface != mIface;
        const Traffic was = moved ? now : mWas;
        mIface = iface;
        mWas = now;
        auto more = [](uint64_t a, uint64_t b) { return a > b ? a - b : 0; };
        const Traffic d{more(now.rxPackets, was.rxPackets), more(now.rxBytes, was.rxBytes),
                        more(now.txPackets, was.txPackets), more(now.txBytes, was.txBytes)};
        if (!moved && !(d.rxPackets | d.rxBytes | d.txPackets | d.txBytes)) return;
        Traffic& sum = mSum[i];
        sum.rxPackets += d.rxPackets;
        sum.rxBytes += d.rxBytes;
        sum.txPackets += d.txPackets;
        sum.txBytes += d.txBytes;
        std::string table;
        for (int k = 0; k < 3; k++) {
            const Traffic& t = mSum[k];
            table += std::to_string(k + 2) + " " + std::to_string(t.rxPackets) + " " +
                     std::to_string(t.rxBytes) + " " + std::to_string(t.txPackets) + " " +
                     std::to_string(t.txBytes) + "\n";
        }
        writeFile(c.msh + "/traffic", table);
        static const char* const names[] = {"eth0", "wlan0", "rmnet0"};
        const std::string at = c.root + "/sys/class/net/" + names[i] + "/statistics/";
        writeFile(at + "rx_packets", std::to_string(sum.rxPackets) + "\n");
        writeFile(at + "rx_bytes", std::to_string(sum.rxBytes) + "\n");
        writeFile(at + "tx_packets", std::to_string(sum.txPackets) + "\n");
        writeFile(at + "tx_bytes", std::to_string(sum.txBytes) + "\n");
    }

  private:
    std::string mIface;
    Traffic mWas, mSum[3];
};

}  // namespace

void tellBattery(const Container& c) {
    const Battery b = batteryNow();
    const std::string supplies = c.root + "/sys/class/power_supply";
    makeDirs(supplies + "/battery");
    makeDirs(supplies + "/usb");
    bool changed = false;
    // In place: the battery driver keeps these open.
    auto put = [&](const std::string& path, const std::string& value) {
        if (readFile(path) == value + "\n") return;
        writeFile(path, value + "\n");
        changed = true;
    };
    for (const auto& [name, value] : batteryFiles(b)) put(supplies + "/battery/" + name, value);
    put(supplies + "/usb/type", b.charger);
    put(supplies + "/usb/online", b.plugged ? "1" : "0");
    if (changed || !exists(c.run + "/uevent")) replaceFile(c.run + "/uevent", batteryEvent(b));
}

// drivers/helpers/zone.c tells HarmonyOS; the clock itself is the host's.
void tellZone(const Container& c) {
    makeDirs(c.msh);
    const std::string path = c.msh + "/zone", zone = timeZone() + "\n";
    if (readFile(path) != zone) writeFile(path, zone);
}

void tellBrightness(const Container& c) {
    const int percent = atoi(property("persist.hosnext.brightness", "60").c_str());
    const std::string path = c.msh + "/brightness", value = std::to_string(brightness(percent));
    if (readFile(path) != value) writeFile(path, value);
}

int follow(const Container& c) {
    // The folders are HarmonyOS' own, which may put links there: no root while writing into them.
    if (geteuid() == 0 && (setegid(kUser) != 0 || seteuid(kUser) != 0)) {
        perror("seteuid");
        return 1;
    }
    // Nothing may be made where hosnext-setup is still to put an installation.
    while (!exists(c.base + "/installed") || !exists(c.msh + "/rotation")) sleep(1);
    makeDirs(c.run);
    makeDirs(c.msh);
    Counter counter;
    Wifi wifi;
    std::string iface;
    Connection now;
    for (unsigned second = 0;; second++) {
        if (second % 5 == 0) {
            now = connection(c, &wifi, &iface);
            tellNetwork(c, now, wifi);
            tellBattery(c);
            tellZone(c);
        }
        // Every second: the setting is moved by hand.
        tellBrightness(c);
        counter.count(c, iface, now.kind);
        sleep(1);
    }
}

}  // namespace hosnext
