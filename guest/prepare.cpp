// SPDX-License-Identifier: AGPL-3.0-only
// The container's files before a start. It may run any number of times: files of the firmware it
// rewrites from scratch have their originals beside the root. From Droidmony's Main.java.
#include <sqlite3.h>
#include <stdlib.h>

#include <filesystem>
#include <map>

#include "../recovery/setup/systems.h"
#include "files.h"
#include "guest.h"
#include "identity.h"

namespace hosnext {
namespace {

namespace fs = std::filesystem;

struct Screen {
    int width = 0, height = 0, dpi = 0, ppi = 0;
};

std::string output(const std::string& command) {
    std::string out;
    FILE* f = popen(command.c_str(), "r");
    if (!f) return out;
    char buffer[128];
    while (fgets(buffer, sizeof(buffer), f)) out += buffer;
    return pclose(f) == 0 ? out : "";
}

bool screenNow(Screen* s) {
    const std::string display = "/system_ext/bin/hosnext-display ";
    if (sscanf(output(display + "--print-size").c_str(), "%dx%d", &s->width, &s->height) != 2 ||
        s->width <= 0 || s->height <= 0) {
        return false;
    }
    s->dpi = atoi(output(display + "--print-dpi").c_str());
    if (s->dpi <= 0) s->dpi = phoneDpi(std::min(s->width, s->height));
    s->ppi = atoi(output(display + "--print-ppi").c_str());
    if (s->ppi <= 0) s->ppi = std::clamp(s->dpi, 120, 640);
    return true;
}

void folders(const Container& c) {
    for (const char* d : {"log", "mnt/sandbox", "mnt/data", "updater", "eng_system",
                          "eng_chipset", "module_update", "dev/unix/socket", "dev/memcg",
                          "dev/cpuset", "dev/cpuctl", "dev/__parameters__", "storage", "config",
                          "cust", "data", "tmp", "sys", "dev/msh"}) {
        makeDirs(c.root + "/" + d);
    }
    makeDirs(c.run);
    // Where HarmonyOS leaves a note for the next start (hosnext-boot). It writes only to what is
    // there.
    const std::string misc = c.msh + "/misc";
    std::error_code error;
    if (!exists(misc)) writeFile(misc, "");
    if (fs::file_size(misc, error) < 65536) fs::resize_file(misc, 65536, error);
}

// No suspend to disk, in the settings' database too once there is one.
void hibernate(const Container& c) {
    edit(c.root + "/sys_prod/etc/settings_data/default_settings.json", noHibernate);
    for (const char* name : {"settingsdata.db", "settingsdata_slave.db"}) {
        const std::string path = c.root +
                                 "/data/app/el1/0/database/com.ohos.settingsdata/entry/rdb/" + name;
        if (!exists(path)) continue;
        sqlite3* db = nullptr;
        if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK &&
            sqlite3_exec(db,
                         "update SETTINGSDATA set VALUE='0' where VALUE='1' and KEYWORD in "
                         "('settings.power.enable_hibernate','settings.power.hibernate_flag')",
                         nullptr, nullptr, nullptr) != SQLITE_OK) {
            fprintf(stderr, "%s: %s\n", path.c_str(), sqlite3_errmsg(db));
        }
        sqlite3_close(db);
    }
}

void screen(const Container& c, const Screen& s) {
    const std::string config = c.root + "/sys_prod/etc/window/resources/display_manager_config.xml",
                      original = c.base + "/display_manager_config.xml";
    if (!exists(config)) return;
    if (!exists(original)) replaceFile(original, readFile(config));
    const int shortPx = std::min(s.width, s.height);
    writeFile(config, displayConfig(readFile(original),
                                    c.pc ? pcDpi(shortPx, s.ppi) : phoneDpi(shortPx)));
    char ppi[32];
    snprintf(ppi, sizeof(ppi), "%.4f",
             standardMousePpi(s.width, s.height, c.pc ? s.ppi : s.dpi));
    edit(c.root + "/system/etc/multimodalinput/pointer_motion_acceleration_config.json",
         [&](const std::string& t) { return standardPpi(t, ppi); });
    hibernate(c);
    // The boot picture's sound, and no HDR: with it HarmonyOS draws all else darker. It reads no
    // parameters from vendor, so they go where it does look.
    if (isDirectory(c.root + "/sys_prod/etc/param")) {
        writeFile(c.root + "/sys_prod/etc/param/msh.para",
                  std::string("const.bootanimation.bootsound=15\n"
                              "persist.graphic.bootsound.enabled=1\n") +
                          (c.pc ? ""
                                : "const.sys.radio.vendorlib.path=/vendor/lib64/libmsh_ril.z.so\n") +
                          "const.graphics.rgba_1010108_supported=false\n"
                          "persist.sys.graphic.hdrimage.enabled=0\n"
                          "persist.sys.graphic.hdrvideo.enabled=0\n");
    }
    const std::string sound =
            "/sys_prod/variant/region_comm/china/resource/media/audio/animationsounds/bootSound.ogg";
    if (exists(c.root + sound)) {
        edit(c.root + "/sys_prod/etc/bootanimation/bootanimation_custom_config.json",
             [&](const std::string& t) { return bootSound(t, sound); });
    }
    edit(c.root + "/sys_prod/etc/audio/audio_effect_config.xml", plainMicrophone);
    edit(c.root + "/sys_prod/etc/audio/audio_volume_config.xml",
         [&](const std::string& t) { return musicVolume(t, c.pc); });
}

// The model, the country and the serial number, as a Huawei boot loader tells them.
void identity(const Container& c, const std::string& kind, const std::string& serial) {
    const std::string para = c.root + "/sys_prod/etc/param/hw_defaults.para",
                      original = c.base + "/hw_defaults.para";
    if (exists(para)) {
        const std::string own = readFile(original);
        if (own.empty()) {
            replaceFile(original, readFile(para));
        } else if (own != readFile(para)) {
            writeFile(para, own);
        }
    }
    // HarmonyOS writes an error into its build number for a part that is named and not there.
    if (!exists(c.root + "/preload/etc/param/meta.para")) {
        edit(c.root + "/sys_prod/etc/xml/compose_package_content.xml",
             [](const std::string& t) { return replaceAll(t, ">yes<", ">no<"); });
    }

    const std::string models = c.root + "/sys_prod/variant/hw_oem";
    std::map<std::string, std::string> all;
    std::error_code error;
    for (fs::directory_iterator it(models, error), end; !error && it != end; it.increment(error)) {
        const std::string name = it->path().filename().string();
        const std::string file = models + "/" + name + "/etc/param/hw_defaults.para";
        if (name != "factory" && exists(file)) all[name] = readFile(file);
    }
    const System* system = systemOf(kind.c_str());
    const std::string variant = variantOf(all, system ? system->machine : "");

    std::string firmware =
            variant.empty() ? "" : "const.product.model=" + variant + "\n" + all[variant] + "\n";
    const std::string defaults = readFile(original);
    firmware += defaults.empty() ? readFile(para) : defaults;
    makeDirs(c.root + "/.fake/proc/dsmm");
    writeFile(c.root + "/.fake/proc/dsmm/dsl", firstParameters(firmware));
    edit(c.root + "/.fake/proc/cmdline", [&](const std::string& t) {
        return cmdline(t, serial, timeZone(), variant,
                       isDirectory(c.root + "/cust/hw/cn") ? "hw/cn" : "");
    });
    tellZone(c);
}

// One input device as the kernel would describe it, and the pipe HarmonyOS reads it from.
void device(const Container& c, int n, const std::string& name, const std::string& what) {
    const std::string input = "input" + std::to_string(n), event = "event" + std::to_string(n),
                      number = "13:" + std::to_string(64 + n);
    const std::string sys = c.root + "/sys", dev = sys + "/devices/virtual/input/" + input,
                      ev = dev + "/" + event;
    makeDirs(ev);
    writeFile(dev + "/name", name + "\n");
    writeFile(dev + "/uevent", "PRODUCT=6/1/1/1\nNAME=\"" + name + "\"\nPHYS=\"msh/" + input +
                                       "\"\n" + what);
    writeFile(ev + "/uevent", "MAJOR=13\nMINOR=" + std::to_string(64 + n) + "\nDEVNAME=input/" +
                                      event + "\n");
    writeFile(ev + "/dev", number + "\n");
    auto link = [](const std::string& target, const std::string& path) {
        if (symlink(target.c_str(), path.c_str()) != 0) perror(path.c_str());
    };
    link("../../../../../class/input", dev + "/subsystem");
    link("../../../../../../class/input", ev + "/subsystem");
    link("../../devices/virtual/input/" + input, sys + "/class/input/" + input);
    link("../../devices/virtual/input/" + input + "/" + event, sys + "/class/input/" + event);
    link("../../devices/virtual/input/" + input + "/" + event, sys + "/dev/char/" + number);
    const std::string pipe = c.root + "/dev/input/" + event;
    // The bits above the permissions tell the runtime which device this is.
    if (mkfifo(pipe.c_str(), 0600) != 0 || chmod(pipe.c_str(), 01660 | n) != 0) {
        perror(pipe.c_str());
    }
}

void touchscreen(const Container& c, const Screen& s) {
    const std::string sys = c.root + "/sys";
    std::error_code error;
    for (const std::string& d : {c.root + "/dev/input", sys + "/dev",
                                 sys + "/devices/virtual/input", sys + "/class/input"}) {
        fs::remove_all(d, error);  // does not follow symlinks
    }
    for (const std::string& d : {c.root + "/dev/input", sys + "/dev/char", sys + "/class/input"}) {
        makeDirs(d);
    }
    device(c, 0, "msh touch screen", "PROP=2\nEV=b\nKEY=400 0 0 0 0 0\nABS=260800000000003\n");
    writeFile(sys + "/devices/virtual/input/input0/size",
              std::to_string(s.width) + " " + std::to_string(s.height));
    device(c, 1, "msh keys", "PROP=0\nEV=3\nKEY=40000000 1e000000000000 0\n");
}

// The interfaces HarmonyOS sees (runtime/net.cc) and the connection as it is now.
void cable(const Container& c, const std::string& serial) {
    replaceFile(c.msh + "/modem",
                modemText(serial, property("gsm.version.baseband", "unknown")));
    Wifi wifi;
    std::string iface;
    const Connection now = connection(c, &wifi, &iface);
    tellNetwork(c, now, wifi);

    struct Interface {
        const char *name, *address, *mtu, *operstate, *type, *ifindex, *flags;
    };
    const Interface all[] = {
            {"lo", "00:00:00:00:00:00", "65536", "unknown", "772", "1", "0x9"},
            {"eth0", "02:6d:73:68:00:01", "1500", "up", "1", "2", "0x1003"},
            {"wlan0", "02:6d:73:68:00:02", "1500", "up", "1", "3", "0x1003"},
            {"rmnet0", "02:6d:73:68:00:03", "1500", "up", "1", "4", "0x1003"},
    };
    for (const Interface& i : all) {
        const std::string at = c.root + "/sys/class/net/" + i.name + "/";
        makeDirs(at + "statistics");
        const std::pair<const char*, const char*> files[] = {
                {"address", i.address}, {"mtu", i.mtu},         {"carrier", "1"},
                {"operstate", i.operstate}, {"type", i.type},   {"speed", "1000"},
                {"duplex", "full"},     {"ifindex", i.ifindex}, {"flags", i.flags}};
        for (const auto& [name, value] : files) writeFile(at + name, std::string(value) + "\n");
        for (const char* n : {"rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors",
                              "tx_errors", "rx_dropped", "tx_dropped"}) {
            writeFile(at + "statistics/" + n, "0\n");
        }
    }

    const std::string ethernet =
            c.root + "/system/etc/communication/netmanager_ext/ethernet_interfaces.json";
    if (isDirectory(ethernet.substr(0, ethernet.rfind('/')))) {
        writeFile(ethernet,
                  "{\n \"config_ethernet_interfaces\":[ { \"iface\":\"eth0\", \"caps\":[ 11, 12, "
                  "15 ], \"ip\":\"" + dotted(now.ip) + "\", \"gateway\":\"" + dotted(now.gateway) +
                          "\", \"dns\":\"" + dotted(now.dns) + "\", \"netmask\":\"" +
                          netmask(now.prefix) +
                          "\", \"route\":\"0.0.0.0\", \"routemask\":\"0.0.0.0\" } ]\n}\n");
    }
    // The setup guide without the pages of Huawei's anti-theft lock and recovery keys: they ask
    // Huawei's own trusted apps, which this system does not have.
    const std::string oobe = c.root + "/sys_prod/etc/oobe";
    if (c.pc) makeDirs(oobe);
    if (isDirectory(oobe)) {
        writeFile(oobe + "/oobe_page.json",
                  "[{\"key\":\"activation_lock\",\"action\":\"delete\"},"
                  "{\"key\":\"activation_lock_fail\",\"action\":\"delete\"},"
                  "{\"key\":\"recover_key\",\"action\":\"delete\"},"
                  "{\"key\":\"recovery_key_cloud\",\"action\":\"delete\"}]\n");
    }
}

// HarmonyOS' init may leave the folders of the apps' signing profiles so that not even their owner
// may enter them. Root does not mind; an ordinary user, as here, then cannot install apps.
void profiles(const Container& c) {
    const std::string service = c.root + "/data/service/el1/public";
    if (!isDirectory(service)) return;
    auto open = [](const fs::path& p) {
        std::error_code error;
        const fs::file_status s = fs::symlink_status(p, error);
        if (error || fs::is_symlink(s)) return;
        fs::permissions(p,
                        fs::is_directory(s) ? fs::perms::owner_all
                                            : fs::perms::owner_read | fs::perms::owner_write,
                        fs::perm_options::add, error);
    };
    open(service);
    for (const char* name : {"/profiles", "/profiles/debug", "/profiles/release"}) {
        makeDirs(service + name);
        open(service + name);
    }
    for (const char* name : {"/profiles/debug", "/profiles/release"}) {
        std::error_code error;
        for (fs::directory_iterator i(service + name, error), end; !error && i != end;
             i.increment(error)) {
            open(i->path());
            if (i->is_symlink(error) || !i->is_directory(error)) continue;
            std::error_code inner;
            for (fs::directory_iterator k(i->path(), inner), none; !inner && k != none;
                 k.increment(inner)) {
                open(k->path());
            }
        }
    }
}

}  // namespace

int prepare(const Container& c, const std::string& kind) {
    if (!exists(c.root + "/system/bin/init")) {
        fprintf(stderr, "%s: no HarmonyOS there\n", c.root.c_str());
        return 1;
    }
    Screen s;
    if (!screenNow(&s)) {
        fprintf(stderr, "hosnext-display tells no screen size\n");
        return 1;
    }
    folders(c);
    profiles(c);
    std::string serial = trim(readFile(c.base + "/serial"));
    if (!validSerial(serial)) {
        serial = newSerial();
        replaceFile(c.base + "/serial", serial + "\n");
    }
    screen(c, s);
    identity(c, kind, serial);
    touchscreen(c, s);
    cable(c, serial);
    tellBattery(c);
    tellBrightness(c);
    // The display turns the picture itself.
    writeFile(c.msh + "/rotation", "0");
    return 0;
}

}  // namespace hosnext
