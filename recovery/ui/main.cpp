// SPDX-License-Identifier: GPL-3.0-or-later
// hosnext-recovery: HosNextGSI's first-run setup and its recovery menu, drawn with LVGL on a
// SurfaceFlinger layer of its own, with no Android framework.
//
// It runs at every boot, before HarmonyOS (init.hosnext.rc starts it once this ends). With
// HarmonyOS installed, the phone passing the checks and Volume Down not pressed, it ends after a moment.
//
//   hosnext-recovery [--dir DIR] [--show] [--bin DIR] [--fonts DIR]
//     --dir   instead of /data/hosnext, for testing
//     --bin, --fonts  where hosnext-setup and the fonts are
//     --show  as if Volume Down were held

#define LOG_TAG "hosnext-recovery"

#include <fcntl.h>
#include <linux/input-event-codes.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <memory>
#include <thread>

#include <android-base/file.h>
#include <android-base/properties.h>
#include <android-base/strings.h>
#include <log/log.h>

#include "adb.h"
#include "checks.h"
#include "client.h"
#include "../setup/systems.h"
#include "host.h"
#include "ui.h"

using android::base::GetProperty;
using android::base::SetProperty;
using hosnext::Network;
using hosnext::System;
using hosnext::WifiStatus;

namespace {


hosnext_host::Display gDisplay;
hosnext_host::Input gInput;
hosnext::Setup gSetup;
std::string gDir = "/data/hosnext";
std::string gBin = "/system_ext/bin/hosnext";
std::string gFonts = "/system_ext/etc/hosnext/fonts";
bool gQuit = false;
bool gFirstRun = false;  // the guide, not the menu
std::function<void()> gRefresh;  // what keeps the current screen up to date

// The one that starts, and that the screens are about: persist.hosnext.system. With --dir it is
// only kept here.
const System* gSystem = &hosnext::kSystems[0];
// The one being installed; gSystem changes only once that is done.
const System* gInstalls = &hosnext::kSystems[0];
// The update package to install from, instead of downloading it; or "".
std::string gFile;

std::string container(const System& s) {
    return gDir + "/" + s.kind;
}

bool installed(const System& s) {
    return access((container(s) + "/installed").c_str(), F_OK) == 0;
}

bool installed() {
    return installed(*gSystem);
}

const System& other(const System& s) {
    return hosnext::kSystems[&s == &hosnext::kSystems[0] ? 1 : 0];
}

// From now on this one starts.
void choose(const System& s) {
    gSystem = &s;
    if (gDir == "/data/hosnext") SetProperty("persist.hosnext.system", s.kind);
}

// If the chosen one is not there (any more) and the other is, that one starts.
void settle() {
    if (!installed() && installed(other(*gSystem))) choose(other(*gSystem));
}

std::vector<hosnext::Check> checks(const System& s = *gSystem) {
    return hosnext::phoneChecks(gDir, s);
}

void wifiScreen();
void checkScreen();
void menuScreen();
void welcomeScreen();
void installScreen();
void developerScreen();
void displayScreen();
void logsScreen();
void powerSheet();
void systemScreen();
bool inTheWay();
void run(const std::string& title, const char* command, const System& s);
lv_obj_t* middle(lv_obj_t* paragraph);
const char* systemIcon(const System& s);
std::string gigabytes(long long n);

// Where Developer Options and About lead back to.
std::function<void()> gUp;

void home() {
    if (gFirstRun) welcomeScreen();
    else menuScreen();
}

void show(std::function<void()> refresh) {
    gRefresh = refresh;
    // The argument, not gRefresh: a refresh may show another screen.
    if (refresh) refresh();
}

// ---- Wi-Fi ----

std::string wifiText(const WifiStatus& s) {
    if (s.state == "online") return "Connected to “" + s.ssid + "”";
    if (s.state == "connecting") return "Joining “" + s.ssid + "”...";
    if (s.state == "obtaining") return "Getting an address...";
    if (s.state == "wrong-password") return "The password for “" + s.ssid + "” is incorrect.";
    if (s.state == "failed") return "Could not join “" + s.ssid + "”.";
    if (s.state == "off") return "Turning Wi-Fi on...";
    return "Choose a network.";
}

void passwordScreen(const Network& n) {
    auto p = ui::page("Password", "Wi-Fi", [] { wifiScreen(); });
    ui::paragraph(p.body, "Enter the password for “" + n.ssid + "”.");
    lv_obj_t* c = ui::card(p.body);
    lv_obj_set_style_pad_hor(c, ui::pt(16), 0);
    lv_obj_set_style_border_width(c, ui::pt(2), 0);
    lv_obj_set_style_border_color(c, lv_color_hex(ui::kAccent), 0);
    lv_obj_t* text = lv_textarea_create(c);
    lv_obj_remove_style(text, nullptr, LV_PART_MAIN);
    lv_textarea_set_one_line(text, true);
    lv_textarea_set_password_mode(text, true);
    lv_textarea_set_max_length(text, 64);
    lv_textarea_set_placeholder_text(text, "Password");
    lv_obj_set_width(text, LV_PCT(100));
    lv_obj_set_style_text_color(text, lv_color_hex(ui::kText), 0);
    lv_obj_set_style_text_font(text, ui::fonts().body, 0);
    lv_obj_set_style_pad_ver(text, ui::pt(13), 0);
    lv_obj_add_state(text, LV_STATE_FOCUSED);

    lv_obj_t* toggle = ui::label(p.body, "Show Password", ui::fonts().body, ui::kAccent);
    lv_obj_set_ext_click_area(toggle, ui::pt(10));
    ui::onClick(toggle, [text, toggle] {
        const bool hide = !lv_textarea_get_password_mode(text);
        lv_textarea_set_password_mode(text, hide);
        lv_label_set_text(toggle, hide ? "Show Password" : "Hide Password");
    });
    lv_obj_t* hint = ui::paragraph(p.body, "", ui::fonts().footnote, ui::kRed);

    static std::function<void()> join;
    join = [n, text, hint] {
        const std::string pass = lv_textarea_get_text(text);
        if (n.security == "psk" && pass.size() < 8) {
            lv_label_set_text(hint, "A password has at least 8 characters.");
            return;
        }
        if (hosnext::wifiConnect(n.ssid, n.security, pass)) wifiScreen();
        else lv_label_set_text(hint, "Could not join this network.");
    };
    ui::button(p.body, "Join", [] { auto f = join; f(); });

    // The keyboard takes the place of the footer, at the screen's very bottom.
    lv_obj_t* k = lv_keyboard_create(p.screen);
    lv_obj_add_flag(k, LV_OBJ_FLAG_IGNORE_LAYOUT);
    lv_obj_set_size(k, lv_display_get_horizontal_resolution(nullptr), ui::pt(290));
    lv_obj_align(k, LV_ALIGN_BOTTOM_LEFT, -ui::pt(ui::kMargin), 0);
    lv_keyboard_set_textarea(k, text);
    lv_keyboard_set_popovers(k, true);
    lv_obj_set_style_bg_color(k, lv_color_hex(ui::kKeyboard), 0);
    lv_obj_set_style_border_width(k, 0, 0);
    lv_obj_set_style_radius(k, 0, 0);
    lv_obj_set_style_pad_all(k, ui::pt(4), 0);
    lv_obj_set_style_pad_bottom(k, ui::pt(24), 0);
    lv_obj_set_style_pad_gap(k, ui::pt(5), 0);
    // lv_font_montserrat_48 first, for the symbols; it has the letters too.
    lv_obj_set_style_text_font(k, ui::fonts().key, LV_PART_ITEMS);
    lv_obj_set_style_radius(k, ui::pt(8), LV_PART_ITEMS);
    lv_obj_set_style_bg_color(k, lv_color_hex(ui::kKey), LV_PART_ITEMS);
    lv_obj_set_style_text_color(k, lv_color_hex(ui::kText), LV_PART_ITEMS);
    lv_obj_set_style_shadow_width(k, 0, LV_PART_ITEMS);
    lv_obj_set_style_border_width(k, 0, LV_PART_ITEMS);
    // The keys that are no letters.
    const auto special = LV_PART_ITEMS | static_cast<int>(LV_STATE_CHECKED);
    lv_obj_set_style_bg_color(k, lv_color_hex(ui::kTrack), special);
    lv_obj_set_style_text_color(k, lv_color_hex(ui::kText), special);
    lv_obj_add_event_cb(k, [](lv_event_t*) { auto f = join; f(); }, LV_EVENT_READY, nullptr);
    lv_obj_add_event_cb(k, [](lv_event_t*) { lv_async_call([](void*) { wifiScreen(); }, nullptr); },
                        LV_EVENT_CANCEL, nullptr);
    show(nullptr);
}

void tapNetwork(const Network& n) {
    const WifiStatus s = hosnext::wifiStatus();
    if (s.ssid == n.ssid && s.state == "online") {
        ui::confirm(n.ssid, "Forget this network?", "Forget",
                    [ssid = n.ssid] { hosnext::wifiForget(ssid); });
    } else if (n.security == "eap") {
        ui::confirm(n.ssid, "Networks with a user name (802.1X) are not supported.", "OK", [] {});
    } else if (n.security == "open" || n.security == "owe") {
        hosnext::wifiConnect(n.ssid, n.security, "");
    } else if (n.saved && !(s.ssid == n.ssid && s.state == "wrong-password")) {
        hosnext::wifiConnect(n.ssid, n.security, "");  // the password it was saved with
    } else {
        passwordScreen(n);
    }
}

void wifiScreen() {
    auto p = ui::page("Wi-Fi", gFirstRun ? "Back" : "Recovery", [] {
        if (gFirstRun) welcomeScreen();
        else menuScreen();
    });
    lv_obj_t* state = ui::item(ui::card(p.body), {ui::kIconWifi, ui::kBlue, "Wi-Fi", "", " "});
    lv_obj_t* status = lv_obj_get_child(state, -1);
    ui::caption(p.body, "Available networks");
    lv_obj_t* holder = ui::card(p.body);
    lv_obj_t* next = nullptr;
    if (gFirstRun) next = ui::button(p.footer, "Continue", [] {
        // Without a network it goes on too: a package may have been copied here already.
        systemScreen();
    });

    auto shown = std::make_shared<std::string>("?");
    auto ticks = std::make_shared<int>(0);
    show([status, holder, next, shown, ticks] {
        if ((*ticks)++ % 20 == 0) hosnext::wifiScan();  // every 10 s
        const WifiStatus s = hosnext::wifiStatus();
        lv_label_set_text(status, wifiText(s).c_str());
        lv_obj_set_style_text_color(
                status,
                lv_color_hex(s.state == "wrong-password" || s.state == "failed" ? ui::kRed
                                                                               : ui::kSecondary),
                0);
        if (next) {
            lv_label_set_text(lv_obj_get_child(next, 0),
                              s.state == "online" ? "Continue" : "Continue Without Wi-Fi");
        }
        const auto list = hosnext::wifiList();
        std::string key = s.state + s.ssid;
        for (const auto& n : list) key += n.ssid + std::to_string(n.dbm / 15) + n.security + "\n";
        if (key == *shown) return;
        *shown = key;
        lv_obj_clean(holder);
        for (const auto& n : list) {
            const bool current = n.ssid == s.ssid;
            std::string right = n.security == "open" || n.security == "owe"
                                        ? "" : std::string(ui::kIconLock) + "  ";
            right += LV_SYMBOL_WIFI;
            std::string detail;
            if (current && s.state == "online") detail = "Connected";
            else if (current && (s.state == "connecting" || s.state == "obtaining"))
                detail = "Joining...";
            else if (n.saved) detail = "Saved";
            lv_obj_t* r = ui::row(holder, n.ssid, right, [n] { tapNetwork(n); },
                                  current && s.state == "online" ? ui::kAccent : ui::kText, detail);
            // The weaker, the dimmer.
            lv_obj_set_style_text_opa(lv_obj_get_child(r, 0),
                                      n.dbm > -60 ? LV_OPA_COVER : n.dbm > -72 ? LV_OPA_70 : LV_OPA_40,
                                      0);
        }
        if (list.empty()) ui::row(holder, "Searching for networks...");
    });
}

// ---- HarmonyOS ----

std::string rounded(long long n) {
    char s[32];
    snprintf(s, sizeof(s), n % 1000000000 ? "%.1f GB" : "%.0f GB", n / 1e9);
    return s;
}

void startSetup() {
    gSetup.install(gBin, gInstalls->kind, gFile);
}

// The update packages the user has put into the download folder.
std::vector<std::string> packages() {
    std::vector<std::string> found;
    std::error_code e;
    for (std::filesystem::directory_iterator i(gDir + "/download", e), end; !e && i != end;
         i.increment(e)) {
        if (i->path().extension() == ".zip") found.push_back(i->path().string());
    }
    std::sort(found.begin(), found.end());
    return found;
}

void install(const std::string& file) {
    if (inTheWay()) return;
    const System& s = *gInstalls;
    const long long have = hosnext::availableFor(gDir);
    // What an unfinished install left is freed before it starts over: hosnext-setup decides.
    if (!installed(s) && have < static_cast<long long>(s.room) &&
        access((container(s) + "/root").c_str(), F_OK) != 0) {
        ui::confirm("Not Enough Storage",
                    std::string(s.name) + " needs " + rounded(s.room) + " while it is installed, "
                    "and " + rounded(have / 100000000 * 100000000) + " is free.",
                    "OK", [] {});
        return;
    }
    gFile = file;
    startSetup();
    installScreen();
}

const char* systemIcon(const System& s) {
    return strcmp(s.kind, "pc") ? ui::kIconPhone : ui::kIconComputer;
}

void termsScreen() {
    const System& s = *gInstalls;
    auto p = ui::page("Before You Install", "Back", [] { systemScreen(); });
    ui::paragraph(p.body,
                  "The firmware is HUAWEI's software. You download it yourself, from HUAWEI's "
                  "server, and it is installed on this device.",
                  ui::fonts().body, ui::kText);
    ui::paragraph(p.body,
                  "HosNextGSI contains no HUAWEI software and is not affiliated with, endorsed or "
                  "supported by HUAWEI. Whether you may use this firmware here is yours to check.");
    lv_obj_t* c = ui::card(p.body);
    ui::item(c, {systemIcon(s), ui::kBlue, s.name, "",
                 std::string(s.version) + ", " + s.machine + " firmware"});
    ui::row(c, "Download", rounded(s.size / 100000000 * 100000000));
    ui::row(c, "Free storage needed", rounded(s.room));
    const auto files = packages();
    if (!files.empty()) {
        ui::caption(p.body, "Or use a package from the download folder");
        lv_obj_t* f = ui::card(p.body);
        for (const auto& path : files) {
            ui::item(f, {ui::kIconPackage, ui::kYellow,
                         std::filesystem::path(path).filename().string(), "", ""},
                     [path] { install(path); });
        }
    }
    ui::paragraph(p.body, "Keep the device connected to power.", ui::fonts().footnote);
    ui::button(p.footer, "Accept and Download", [] { install(""); });
    show(nullptr);
}

void tapSystem(const System& s) {
    const auto begin = [&s] {
        gInstalls = &s;
        termsScreen();
    };
    if (!installed(s)) {
        begin();
        return;
    }
    std::vector<ui::Choice> choices;
    if (&s != gSystem) {
        choices.push_back({"Use This One", [&s] {
            if (inTheWay()) return;
            choose(s);
            menuScreen();
        }});
    }
    choices.push_back({"Reinstall or Update", begin});
    choices.push_back({"Remove", [&s] {
        if (inTheWay()) return;
        ui::confirm(std::string("Remove ") + s.name + "?",
                    "The system and everything in it (apps, files, accounts, settings) is "
                    "removed. This cannot be undone.",
                    "Remove", [&s] { run("Removing", "erase", s); }, true);
    }});
    ui::sheet(s.name, choices);
}

void systemScreen() {
    auto p = ui::page(gFirstRun ? "Choose a System" : "HarmonyOS", gFirstRun ? "Back" : "Recovery",
                      [] {
                          if (gFirstRun) wifiScreen();
                          else menuScreen();
                      });
    ui::paragraph(p.body, gFirstRun ? "Which HarmonyOS do you want? The other can be added later."
                                    : "Both can be installed. The chosen one starts with the device.");
    for (const System& s : hosnext::kSystems) {
        const bool there = installed(s), chosen = there && &s == gSystem;
        lv_obj_t* c = ui::card(p.body);
        ui::item(c, {systemIcon(s), strcmp(s.kind, "pc") ? ui::kBlue : ui::kViolet, s.name, "",
                     chosen  ? "Installed, starts with the device"
                     : there ? "Installed"
                             : std::string("From the ") + s.machine + " firmware"},
                 [&s] { tapSystem(s); });
        ui::row(c, "Version", s.version);
        ui::row(c, "Download", rounded(s.size / 100000000 * 100000000));
        ui::row(c, "Free storage needed", rounded(s.room));
    }
    show(nullptr);
}

std::string gigabytes(long long n) {
    char s[32];
    snprintf(s, sizeof(s), "%.2f GB", n / 1e9);
    return s;
}

lv_obj_t* middle(lv_obj_t* paragraph) {
    lv_obj_set_style_text_align(paragraph, LV_TEXT_ALIGN_CENTER, 0);
    return paragraph;
}

// The ring of light in the middle of a page's upper half.
lv_obj_t* ringOnTop(lv_obj_t* body, int value) {
    lv_obj_t* holder = lv_obj_create(body);
    lv_obj_remove_style_all(holder);
    lv_obj_remove_flag(holder, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(holder, LV_PCT(100), ui::pt(280));
    lv_obj_t* r = ui::ring(holder, 232, value);
    lv_obj_center(r);
    return r;
}

void doneScreen() {
    auto p = ui::page("");
    lv_obj_t* r = ringOnTop(p.body, 1000);
    lv_obj_center(ui::label(r, LV_SYMBOL_OK, ui::fonts().huge, ui::kAccent));
    middle(ui::paragraph(p.body, "All Set", ui::fonts().largeTitle, ui::kText));
    middle(ui::paragraph(p.body,
                         std::string(gSystem->name) +
                                 " is installed. Its first start takes a few minutes.",
                         ui::fonts().body, ui::kText));
    middle(ui::paragraph(p.body,
                         "To come back to HosNextGSI Recovery, press Volume Down while the device "
                         "is starting."));
    ui::button(p.footer, "Start HarmonyOS", [] { gQuit = true; });
    show(nullptr);
}

void installScreen() {
    auto p = ui::page("Installing");
    lv_obj_t* ring = ringOnTop(p.body, 0);
    lv_obj_t* percent = ui::label(ring, "0%", ui::fonts().huge, ui::kText);
    lv_obj_center(percent);
    lv_obj_t* what = middle(ui::paragraph(p.body, "Starting...", ui::fonts().title, ui::kText));
    lv_obj_t* detail = middle(ui::paragraph(p.body, ""));
    lv_obj_t* problem = middle(ui::paragraph(p.body, "", ui::fonts().footnote, ui::kRed));
    middle(ui::paragraph(p.footer,
                         "Keep the device connected to power. A lost connection is waited for, but "
                         "an installation that is stopped starts over.",
                         ui::fonts().footnote));
    // Asked first: gigabytes may be lost.
    auto stopThen = [](std::function<void()> then) {
        if (gSetup.finishing()) return;
        if (!gSetup.running()) {
            then();
            return;
        }
        ui::confirm("Stop the Installation?", "It will start over from the beginning.", "Stop",
                    [then] {
                        if (gSetup.finishing() || gSetup.done) return;
                        gSetup.stop();
                        then();
                    });
    };
    lv_obj_t* action = ui::button(p.footer, "Stop", [stopThen] {
        if (gSetup.running()) stopThen([] {});
        else startSetup();
    }, false);
    lv_obj_t* wifi = ui::button(p.footer, "Wi-Fi", [stopThen] {
        stopThen([] { wifiScreen(); });
    }, false);

    show([ring, percent, what, detail, problem, action, wifi] {
        gSetup.poll();
        if (gSetup.done) {
            choose(*gInstalls);
            gFirstRun = false;
            doneScreen();
            return;
        }
        std::string title, info;
        static int value;
        if (gSetup.have == 0 && gSetup.step.empty()) value = 0;
        if (!gSetup.installing) {
            title = gSetup.step == "verify" ? "Verifying..." : "Downloading...";
            if (gSetup.total > 0) {
                value = static_cast<int>(gSetup.have * 1000 / gSetup.total);
                info = gigabytes(gSetup.have) + " of " + gigabytes(gSetup.total);
                if (gSetup.speed > 1e4 && gSetup.step != "verify") {
                    char s[96];
                    const int left = static_cast<int>((gSetup.total - gSetup.have) / gSetup.speed);
                    snprintf(s, sizeof(s), "\n%.1f MB/s, about %d min left", gSetup.speed / 1e6,
                             left / 60 + 1);
                    info += s;
                }
            }
        } else {
            title = std::string("Installing ") + gInstalls->name + "...";
            value = gSetup.stepTotal > 0
                            ? static_cast<int>(std::min(1.0, double(gSetup.stepDone) /
                                                                     gSetup.stepTotal) * 1000)
                            : gSetup.step == "unpack" && !gFile.empty() ? 0
                                                                        : 1000;
            info = gSetup.step == "unpack" ? "Unpacking the system"
                   : gSetup.step == "adapt" ? "Fitting it to this device"
                                            : "Finishing";
        }
        std::string trouble;
        if (!gSetup.running()) {
            title = gSetup.error.empty() ? "Stopped" : "Installation Failed";
            trouble = gSetup.error;
        } else if (!gSetup.retry.empty()) {
            title = "Waiting for the Network...";
            trouble = gSetup.retry;
        }
        for (lv_obj_t* b : {action, wifi}) {
            lv_obj_set_style_opa(b, gSetup.finishing() ? LV_OPA_30 : LV_OPA_COVER, 0);
        }
        lv_label_set_text(what, title.c_str());
        value = std::clamp(value, 0, 1000);
        ui::setRing(ring, value);
        lv_label_set_text(percent, (std::to_string(value / 10) + "%").c_str());
        lv_label_set_text(detail, info.c_str());
        lv_label_set_text(problem, trouble.c_str());
        lv_label_set_text(lv_obj_get_child(action, 0),
                          gSetup.running() ? "Stop" : gSetup.error.empty() ? "Start Again"
                                                                           : "Try Again");
    });
}

// ---- the guide's start, and the menu ----

// Who made it, and under which terms: the GPL asks for no less.
void aboutScreen() {
    auto p = ui::page("About", "Back", [] { gUp(); });
    lv_obj_t* top = lv_obj_create(p.body);
    lv_obj_remove_style_all(top);
    lv_obj_set_size(top, LV_PCT(100), ui::pt(92));
    lv_obj_center(ui::ring(top, 84));
    middle(ui::paragraph(p.body, "HosNextGSI", ui::fonts().title, ui::kText));
    ui::paragraph(p.body,
                  "Free and open source software by Aryan Sinha (techyminati), under the GNU "
                  "General Public License, version 3 or later; the parts from Droidmony under the "
                  "GNU Affero General Public License, version 3.",
                  ui::fonts().body, ui::kText);
    ui::paragraph(p.body, "It comes with ABSOLUTELY NO WARRANTY, to the extent the law permits.");
    lv_obj_t* b = ui::card(p.body);
    ui::row(b, "Droidmony by NarYuki", "", nullptr, ui::kText,
            "github.com/NarYuki/Droidmony, AGPL-3.0");
    ui::row(b, "iGSI by Erfan Abdi", "", nullptr, ui::kText,
            "github.com/erfanoabdi/iGSI, GPL-3.0-or-later");
    ui::row(b, "iDroid by tiann", "", nullptr, ui::kText, "github.com/tiann/idroid, GPL-3.0");
    ui::row(b, "LineageOS", "", nullptr, ui::kText, "lineageos.org, mostly Apache-2.0");
    ui::row(b, "LVGL", "", nullptr, ui::kText, "lvgl.io, MIT");
    ui::row(b, "Inter", "", nullptr, ui::kText, "rsms.me/inter, OFL-1.1");
    ui::row(b, "Material Symbols by Google", "", nullptr, ui::kText,
            "fonts.google.com/icons, Apache-2.0");
    ui::paragraph(p.body,
                  "HosNextGSI is not made, endorsed or supported by HUAWEI, Google or the projects "
                  "it builds on. HarmonyOS is a trademark of HUAWEI, and is not part of HosNextGSI.",
                  ui::fonts().footnote);
    show(nullptr);
}

// What is there before anything is installed, too.
void deviceRows(lv_obj_t* parent, std::function<void()> up) {
    lv_obj_t* c = ui::card(parent);
    ui::item(c, {ui::kIconDisplay, ui::kGreen, "Display", "", ""}, [up] {
        gUp = up;
        displayScreen();
    });
    ui::item(c, {ui::kIconCode, ui::kSteel, "Developer Options", "", ""}, [up] {
        gUp = up;
        developerScreen();
    });
    ui::item(c, {ui::kIconPower, ui::kDanger, "Restart or Power Off", "", ""},
             [] { powerSheet(); });
    ui::item(c, {ui::kIconInfo, ui::kBlue, "About HosNextGSI", "", ""}, [up] {
        gUp = up;
        aboutScreen();
    });
}

void welcomeScreen() {
    auto p = ui::page("");
    lv_obj_t* r = ringOnTop(p.body, 1000);
    lv_obj_center(ui::label(r, "Hello", ui::fonts().largeTitle, ui::kText));
    middle(ui::paragraph(p.body, "Welcome to HosNextGSI", ui::fonts().title, ui::kText));
    middle(ui::paragraph(p.body,
                         "HarmonyOS on this device. Join a network, choose the phone's or the "
                         "computer's HarmonyOS, and it is downloaded from HUAWEI and installed."));
    middle(ui::paragraph(p.body, "Free and open source, by techyminati.", ui::fonts().footnote));
    ui::button(p.footer, "Get Started", [] { checkScreen(); });
    ui::button(p.footer, "More Options", [] {
        static const auto up = [] { welcomeScreen(); };
        ui::sheet("More Options", {{"Display", [] { gUp = up; displayScreen(); }},
                                   {"Developer Options", [] { gUp = up; developerScreen(); }},
                                   {"Restart or Power Off", [] { powerSheet(); }},
                                   {"About HosNextGSI", [] { gUp = up; aboutScreen(); }}});
    }, false);
    show(nullptr);
}

void power(const char* what) {
    SetProperty("sys.powerctl", what);
}

// ---- the phone's checks ----

bool blocked(const std::vector<hosnext::Check>& checks) {
    for (const auto& c : checks) {
        if (c.level == hosnext::Level::kFail) return true;
    }
    return false;
}

void checkScreen() {
    auto p = ui::page("This Device", gFirstRun ? "Back" : "Recovery", [] { home(); });
    lv_obj_t* holder = ui::card(p.body);
    lv_obj_t* verdict = ui::caption(p.body, "");
    lv_obj_t* missing = ui::caption(p.body, "");
    lv_obj_add_flag(missing, LV_OBJ_FLAG_HIDDEN);
    deviceRows(p.body, [] { checkScreen(); });
    const auto found = checks();
    bool warned = false;
    std::string details;
    for (const auto& c : found) {
        const bool fail = c.level == hosnext::Level::kFail;
        warned |= c.level == hosnext::Level::kWarn;
        if (!c.details.empty()) details += (details.empty() ? "" : "\n") + c.details;
        const bool warn = c.level == hosnext::Level::kWarn;
        ui::item(holder, {fail ? ui::kIconBad : warn ? ui::kIconWarning : ui::kIconGood,
                          fail ? ui::kRed : warn ? ui::kYellow : ui::kGreen, c.name, "", c.result});
    }
    const bool stop = blocked(found);
    lv_label_set_text(missing, details.c_str());
    if (!details.empty()) lv_obj_remove_flag(missing, LV_OBJ_FLAG_HIDDEN);
    lv_label_set_text(verdict, stop     ? "This device cannot run HarmonyOS."
                               : warned ? "It can run here, with the limits above."
                                        : "This device can run HarmonyOS.");
    if (gFirstRun) {
        lv_obj_t* next = ui::button(p.footer, "Continue", [] {
            if (!blocked(checks())) wifiScreen();
        });
        if (stop) lv_obj_set_style_opa(next, LV_OPA_30, 0);
    }
    show(nullptr);
}

// ---- upkeep ----

// Under HarmonyOS' feet nothing is removed. Recovery runs before it; this is for --show by hand.
bool inTheWay() {
    if (gDir != "/data/hosnext" || GetProperty("init.svc.hosnext-kernel", "") != "running") {
        return false;
    }
    ui::confirm("HarmonyOS Is Running", "Restart and hold Volume Down, then try again.", "OK",
                [] {});
    return true;
}

long long bytesUnder(const std::string& path) {
    namespace fs = std::filesystem;
    long long total = 0;
    std::error_code e;
    for (auto i = fs::recursive_directory_iterator(
                 path, fs::directory_options::skip_permission_denied, e);
         !e && i != fs::recursive_directory_iterator(); i.increment(e)) {
        struct stat st;
        if (lstat(i->path().c_str(), &st) == 0) total += st.st_blocks * 512LL;
    }
    return total;
}

// Empties gDir/name; the directory stays, with its owner. Links are removed, not followed, and
// none is gone through: /data/hosnext is uid 2900's to write, and we are root.
void empty(const std::string& name) {
    const std::string dir = gDir + "/" + name;
    struct stat st;
    if (lstat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return;
    std::vector<std::filesystem::path> entries;
    std::error_code e;
    for (std::filesystem::directory_iterator i(dir, e), end; !e && i != end; i.increment(e)) {
        entries.push_back(i->path());
    }
    for (const auto& path : entries) {
        std::filesystem::remove_all(path, e);
        if (e) ALOGW("%s: %s", path.c_str(), e.message().c_str());
    }
}

// `hosnext-setup reset|erase KIND`, with the screen saying so: many gigabytes take a while.
void run(const std::string& title, const char* command, const System& s) {
    gSetup.command(gBin, command, s.kind);
    auto p = ui::page(title);
    ui::paragraph(p.body, "This can take a few minutes. Keep the device on.");
    lv_obj_t* problem = ui::paragraph(p.body, "", ui::fonts().body, ui::kRed);
    lv_obj_t* back = ui::button(p.footer, "Back", [] { home(); });
    lv_obj_add_flag(back, LV_OBJ_FLAG_HIDDEN);
    show([problem, back] {
        gSetup.poll();
        if (gSetup.done) {
            settle();
            gFirstRun = !installed();
            home();
        } else if (!gSetup.running()) {
            lv_label_set_text(problem, gSetup.error.c_str());
            lv_obj_remove_flag(back, LV_OBJ_FLAG_HIDDEN);
        }
    });
}

void storageScreen() {
    auto p = ui::page("Storage", "Recovery", [] { menuScreen(); });
    // Adding up a system's files takes a while: in a thread, filled in as it comes.
    struct Sizes {
        std::atomic<long long> downloads{-1}, logs{-1}, system[2] = {-1, -1};
    };
    auto sizes = std::make_shared<Sizes>();
    std::thread([sizes, data = gDir] {
        sizes->downloads = bytesUnder(data + "/download");
        sizes->logs = bytesUnder(data + "/tmp");
        for (int i = 0; i < 2; i++) {
            sizes->system[i] = bytesUnder(data + "/" + hosnext::kSystems[i].kind);
        }
    }).detach();

    lv_obj_t* first = ui::card(p.body);
    lv_obj_t* downloads = ui::item(
            first, {ui::kIconDownload, ui::kCyan, "Delete Downloads", "...", ""}, [] {
        ui::confirm("Delete Downloads?",
                    "Downloaded and copied update packages are removed.", "Delete",
                    [] {
                        empty("download");
                        storageScreen();
                    },
                    true);
    });
    lv_obj_t* logs = ui::item(
            first, {ui::kIconLogs, ui::kSteel, "Clear Logs", "...", ""}, [] {
        if (inTheWay()) return;
        ui::confirm("Clear Logs?", "Logs and temporary files are removed.", "Clear", [] {
            empty("tmp");
            storageScreen();
        });
    });
    ui::caption(p.body, "Erase a system and everything in it");
    lv_obj_t* second = ui::card(p.body);
    lv_obj_t* erase[2];
    for (int i = 0; i < 2; i++) {
        const System& s = hosnext::kSystems[i];
        erase[i] = ui::item(second, {systemIcon(s), ui::kDanger, s.name, "...", ""}, [&s] {
            if (inTheWay()) return;
            ui::confirm(std::string("Erase ") + s.name + "?",
                        "The system and everything in it (apps, files, accounts, settings) is "
                        "removed. This cannot be undone.",
                        "Erase", [&s] { run("Erasing", "erase", s); }, true);
        });
    }
    show([sizes, downloads, logs, first = erase[0], second = erase[1]] {
        auto fill = [](lv_obj_t* row, long long n) {
            if (n >= 0) lv_label_set_text(lv_obj_get_child(row, 0), gigabytes(n).c_str());
        };
        fill(downloads, sizes->downloads);
        fill(logs, sizes->logs);
        fill(first, sizes->system[0]);
        fill(second, sizes->system[1]);
    });
}

void factoryReset() {
    if (inTheWay()) return;
    const System& s = *gSystem;
    ui::confirm(std::string("Factory Reset ") + s.name + "?",
                "Your apps, files, accounts and settings in it are erased. The system itself "
                "stays. This cannot be undone.",
                "Factory Reset", [&s] { run("Resetting", "reset", s); }, true);
}

void powerSheet() {
    ui::sheet("Power", {{"Restart", [] { power("reboot"); }},
                        {"Restart to Bootloader", [] { power("reboot,bootloader"); }},
                        {"Restart to Fastbootd", [] { power("reboot,fastboot"); }},
                        {"Restart to Android Recovery", [] { power("reboot,recovery"); }},
                        {"Power Off", [] { power("shutdown"); }}});
}

// ---- display ----

// Drawn in the other theme, or with the new value, once the tap that made it is over.
void redrawDisplay() {
    lv_async_call([](void*) { displayScreen(); }, nullptr);
}

struct Value {
    const char* label;
    const char* value;
};

void setting(lv_obj_t* card, const char* title, const char* property, const char* fallback,
             const std::vector<Value>& values) {
    const std::string now = GetProperty(property, fallback);
    std::string shown = now;
    std::vector<ui::Choice> choices;
    for (const Value& v : values) {
        if (now == v.value) shown = v.label;
        choices.push_back({v.label, [property, value = v.value] {
            SetProperty(property, value);
            redrawDisplay();
        }, now == v.value});
    }
    ui::row(card, title, shown + "  " LV_SYMBOL_RIGHT, [title, choices] { ui::sheet(title, choices); });
}

void displayScreen() {
    auto p = ui::page("Display", "Back", [] { gUp(); });
    lv_obj_t* c = ui::card(p.body);
    const bool dark = GetProperty("persist.hosnext.theme", "") == "dark";
    ui::toggle(c, "Dark Mode", dark, [dark] {
        SetProperty("persist.hosnext.theme", dark ? "light" : "dark");
        ui::setDark(!dark);
        redrawDisplay();
    });
    ui::caption(p.body, "HarmonyOS' screen");
    lv_obj_t* d = ui::card(p.body);
    setting(d, "Rotation", "persist.hosnext.rotation",
            !strcmp(gSystem->kind, "pc") ? "90" : "0",  // as hosnext-display has it
            {{"0°", "0"}, {"90°", "90"}, {"180°", "180"}, {"270°", "270"}});
    setting(d, "Brightness", "persist.hosnext.brightness", "60",
            {{"20%", "20"}, {"40%", "40"}, {"60%", "60"}, {"80%", "80"}, {"100%", "100"}});
    show(nullptr);
}

// ---- logs ----

std::vector<std::string> logFiles() {
    std::vector<std::string> found;
    for (const std::string& dir : {gDir + "/tmp", container(*gSystem) + "/run"}) {
        std::error_code e;
        for (std::filesystem::directory_iterator i(dir, e), end; !e && i != end; i.increment(e)) {
            struct stat st;
            const std::string path = i->path().string();
            // Regular files only: HarmonyOS writes there, and a link would be read as root.
            if (lstat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
            if (i->path().extension() == ".log") found.push_back(path);
        }
    }
    std::sort(found.begin(), found.end());
    return found;
}

// The end of a log: what went wrong is there.
void logScreen(const std::string& path) {
    auto p = ui::page(std::filesystem::path(path).filename().string(), "Logs",
                      [] { logsScreen(); });
    std::string text;
    const int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        if (lseek(fd, -4000, SEEK_END) < 0) lseek(fd, 0, SEEK_SET);
        char buffer[4000];
        const ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n > 0) text.assign(buffer, n);
        close(fd);
    }
    lv_obj_t* c = ui::card(p.body);
    lv_obj_set_style_pad_all(c, ui::pt(16), 0);
    ui::paragraph(c, text.empty() ? "Empty." : text, ui::fonts().footnote, ui::kText);
    lv_obj_update_layout(p.body);
    lv_obj_scroll_to_y(p.body, LV_COORD_MAX, LV_ANIM_OFF);
    show(nullptr);
}

void logsScreen() {
    auto p = ui::page("Logs", "Recovery", [] { menuScreen(); });
    const auto files = logFiles();
    if (files.empty()) {
        ui::paragraph(p.body, "There are no logs yet.");
    } else {
        lv_obj_t* c = ui::card(p.body);
        for (const auto& path : files) {
            ui::row(c, std::filesystem::path(path).filename().string(), LV_SYMBOL_RIGHT,
                    [path] { logScreen(path); });
        }
    }
    show(nullptr);
}

// ---- ADB ----

// A computer that asks is answered here: nothing else on this image can.
void trustScreen() {
    auto p = ui::page("Trust a Computer", "Developer", [] { developerScreen(); });
    ui::paragraph(p.body, "Connect the computer and run “adb devices” on it. If nothing shows "
                          "up here, unplug the cable and plug it in again.");
    lv_obj_t* who = ui::paragraph(p.body, "Waiting for a computer...", ui::fonts().body, ui::kText);
    auto approver = std::make_shared<hosnext::adb::Approver>();
    auto reply = [approver, who](bool allow) {
        if (approver->poll().empty()) return;
        approver->answer(allow);
        lv_label_set_text(who, allow ? "Trusted." : "Not trusted.");
    };
    lv_obj_t* yes = ui::button(p.footer, "Trust", [reply] { reply(true); });
    lv_obj_t* no = ui::button(p.footer, "Don't Trust", [reply] { reply(false); }, false);
    auto shown = std::make_shared<std::string>();
    show([approver, who, yes, no, shown] {
        const std::string asking = approver->poll();
        for (lv_obj_t* b : {yes, no}) {
            lv_obj_set_style_opa(b, asking.empty() ? LV_OPA_30 : LV_OPA_COVER, 0);
        }
        if (asking == *shown) return;
        *shown = asking;
        if (!asking.empty()) lv_label_set_text(who, asking.c_str());
    });
}

void developerScreen() {
    namespace adb = hosnext::adb;
    auto p = ui::page("Developer", "Back", [] { gUp(); });
    const bool on = adb::enabled();
    // Drawn anew after a change, once the tap that made it is over.
    static const auto redraw = [] { lv_async_call([](void*) { developerScreen(); }, nullptr); };

    lv_obj_t* first = ui::card(p.body);
    ui::toggle(first, "USB Debugging", on, [on] {
        if (on) {
            ui::confirm("Turn Off USB Debugging?",
                        "A connected computer is disconnected. It can be turned on again here.",
                        "Turn Off", [] { adb::setEnabled(false); redraw(); });
        } else {
            ui::confirm("Turn On USB Debugging?",
                        "A computer connected to this device can then control it and read "
                        "everything on it. Turn it on only if you know why you need it.",
                        "Turn On", [] { adb::setEnabled(true); redraw(); });
        }
    });
    lv_obj_t* wifi = nullptr;
    if (on) {
        const bool overWifi = adb::wifi();
        wifi = ui::toggle(first, "Debugging over Wi-Fi", overWifi, [overWifi] {
            if (overWifi) {
                adb::setWifi(false);
                redraw();
                return;
            }
            ui::confirm("Turn On over Wi-Fi?",
                        adb::authRequired()
                                ? "Trusted computers on the same network can then control this "
                                  "device. The connection is not encrypted."
                                : "ANYONE on the same network can then control this device: this "
                                  "build asks no computer for its key.",
                        "Turn On", [] { adb::setWifi(true); redraw(); });
        }, " ");
    }

    if (adb::authRequired()) {
        lv_obj_t* second = ui::card(p.body);
        if (on) ui::row(second, "Trust a Computer", LV_SYMBOL_RIGHT, [] { trustScreen(); });
        ui::row(second, "Forget Trusted Computers", "", [] {
            ui::confirm("Forget Trusted Computers?", "Each has to be trusted again.", "Forget",
                        [] { adb::forgetComputers(); });
        }, ui::kRed);
    } else {
        ui::paragraph(p.body, "While ADB is on, any computer you plug in has full (root) access.",
                      ui::fonts().footnote, ui::kRed);
    }

    if (!wifi) {
        show(nullptr);
        return;
    }
    show([wifi] {
        const WifiStatus s = hosnext::wifiStatus();
        const std::string text = s.state != "online" ? "Wi-Fi is not connected"
                                 : hosnext::adb::wifi() ? "adb connect " + s.address + ":5555"
                                                       : "";
        lv_label_set_text(lv_obj_get_child(wifi, -1), text.c_str());
    });
}

void menuScreen() {
    auto p = ui::page("Recovery");
    static const auto up = [] { menuScreen(); };
    if (installed() && !blocked(checks())) {
        ui::hero(p.body, systemIcon(*gSystem), gSystem->name,
                 std::string("Version ") + gSystem->version, "Start", [] { gQuit = true; });
    }
    lv_obj_t* first = ui::card(p.body);
    lv_obj_t* wifi = ui::item(first, {ui::kIconWifi, ui::kBlue, "Wi-Fi", "Not connected", ""},
                              [] { wifiScreen(); });
    ui::item(first, {ui::kIconSystem, ui::kViolet, "HarmonyOS", "Switch, install", ""},
             [] { systemScreen(); });

    lv_obj_t* second = ui::card(p.body);
    ui::item(second, {ui::kIconDisplay, ui::kGreen, "Display", "", ""},
             [] { gUp = up; displayScreen(); });
    ui::item(second, {ui::kIconStorage, ui::kCyan, "Storage", "", ""}, [] { storageScreen(); });
    ui::item(second, {ui::kIconReset, ui::kOrange, "Factory Reset", "", ""}, [] {
        if (installed()) factoryReset();
        else ui::confirm("Nothing to Reset", "HarmonyOS is not installed.", "OK", [] {});
    });

    lv_obj_t* third = ui::card(p.body);
    ui::item(third, {ui::kIconCode, ui::kSteel, "Developer Options",
                     hosnext::adb::enabled() ? "ADB is on" : "ADB is off", ""},
             [] { gUp = up; developerScreen(); });
    ui::item(third, {ui::kIconLogs, ui::kYellow, "Logs", "", ""}, [] { logsScreen(); });
    ui::item(third, {ui::kIconDevice, ui::kGreen, "This Device", "", ""}, [] { checkScreen(); });

    lv_obj_t* last = ui::card(p.body);
    ui::item(last, {ui::kIconPower, ui::kDanger, "Restart or Power Off", "", ""},
             [] { powerSheet(); });
    ui::item(last, {ui::kIconInfo, ui::kBlue, "About", "", ""},
             [] { gUp = up; aboutScreen(); });
    show([wifi] {
        const WifiStatus s = hosnext::wifiStatus();
        lv_label_set_text(lv_obj_get_child(wifi, 0),
                          s.state == "online" ? s.ssid.c_str() : "Not connected");
    });
}

// ---- the splash ----

// The ring of light with the name under it: the splash, and what hosnext-logo keeps up.
void drawName() {
    lv_obj_t* s = lv_screen_active();
    ui::background(s);
    lv_obj_t* ring = ui::ring(s, 148);
    lv_obj_align(ring, LV_ALIGN_CENTER, 0, -ui::pt(56));
    lv_obj_t* name = ui::label(s, "HosNextGSI", ui::fonts().largeTitle, ui::kText);
    lv_obj_align_to(name, ring, LV_ALIGN_OUT_BOTTOM_MID, 0, ui::pt(24));
}

// What every boot shows: how to get to the menu, and a moment for it.
bool recoveryAsked() {
    drawName();
    lv_obj_t* s = lv_screen_active();
    lv_obj_align(ui::label(s, "Press Volume Down for Recovery", ui::fonts().footnote,
                           ui::kSecondary),
                 LV_ALIGN_BOTTOM_MID, 0, -ui::pt(48));
    lv_refr_now(nullptr);
    const uint32_t start = lv_tick_get();
    while (lv_tick_elaps(start) < 4000) {
        gInput.poll(50);
        if (gInput.held(KEY_VOLUMEDOWN) || gInput.everPressed(KEY_VOLUMEDOWN)) return true;
    }
    return false;
}

// ---- LVGL on the host ----

uint32_t millis() {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000u + t.tv_nsec / 1000000;
}

void flush(lv_display_t* d, const lv_area_t*, uint8_t* pixels) {
    if (lv_display_flush_is_last(d)) {
        gDisplay.present(reinterpret_cast<const uint32_t*>(pixels), gDisplay.width());
    }
    lv_display_flush_ready(d);
}

void readTouch(lv_indev_t*, lv_indev_data_t* data) {
    static bool owed = false;  // a tap shorter than a read: pressed now, released next
    bool down = gInput.touching();
    if (gInput.takeTap() && !down && !owed) {
        down = owed = true;
    } else {
        owed = false;
    }
    data->point.x = gInput.touchX();
    data->point.y = gInput.touchY();
    data->state = down ? LV_INDEV_STATE_PRESSED : LV_INDEV_STATE_RELEASED;
}

}  // namespace

int main(int argc, char** argv) {
    bool forced = false, logo = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--dir") && i + 1 < argc) gDir = argv[++i];
        else if (!strcmp(argv[i], "--bin") && i + 1 < argc) gBin = argv[++i];
        else if (!strcmp(argv[i], "--fonts") && i + 1 < argc) gFonts = argv[++i];
        else if (!strcmp(argv[i], "--show")) forced = true;
        else if (!strcmp(argv[i], "--logo")) logo = true;
    }
    signal(SIGPIPE, SIG_IGN);
    // For testing from adb: setprop hosnext.recovery.show 1.
    forced |= GetProperty("hosnext.recovery.show", "") == "1";
    if (const System* s = hosnext::systemOf(GetProperty("persist.hosnext.system", "phone").c_str())) {
        gSystem = gInstalls = s;
    }
    ui::setDark(GetProperty("persist.hosnext.theme", "") == "dark");
    if (!logo) settle();
    gFirstRun = !installed();
    // Opened first, so that a press while the screen is coming up counts.
    if (!logo) gInput.open(1, 1);
    // The logo lies under the recovery screen: it is what shows once that has ended.
    if (!gDisplay.open(logo ? "HosNextGSILogo" : "HosNextGSIRecovery", logo ? 0x3fffffff : 0x40000001))
        return 1;

    lv_init();
    lv_tick_set_cb(millis);
    lv_display_t* d = lv_display_create(gDisplay.width(), gDisplay.height());
    const size_t size = static_cast<size_t>(gDisplay.width()) * gDisplay.height() * 4;
    void* pixels = aligned_alloc(64, (size + 63) & ~63);
    lv_display_set_buffers(d, pixels, nullptr, size, LV_DISPLAY_RENDER_MODE_DIRECT);
    lv_display_set_flush_cb(d, flush);
    lv_indev_t* touch = lv_indev_create();
    lv_indev_set_type(touch, LV_INDEV_TYPE_POINTER);
    lv_indev_set_read_cb(touch, readTouch);
    if (!ui::init(gDisplay.width(), gDisplay.height(), gFonts.c_str())) return 1;
    if (logo) {
        // Until HarmonyOS has drawn (hosnext-display) or the menu is up; never for good.
        drawName();
        lv_refr_now(nullptr);
        const uint32_t start = millis();
        while (GetProperty("hosnext.boot.ok", "").empty() && millis() - start < 180000)
            usleep(50000);
        gDisplay.close();
        return 0;
    }
    // HarmonyOS is not started on a device that would not run it.
    const bool unfit = !gFirstRun && blocked(checks());
    if (!gFirstRun && !forced && !unfit && !recoveryAsked()) {
        gDisplay.close();
        return 0;
    }
    // The setup or the menu it is: the boot animation under it is only work now.
    SetProperty("service.bootanim.exit", "1");
    // Something the user can work with is up: init may count the boot (hosnext-watch).
    if (!unfit) SetProperty("hosnext.boot.ok", "recovery");
    lv_obj_clean(lv_screen_active());
    gInput.open(gDisplay.width(), gDisplay.height());
    // A finger wobbles more on a dense screen than LVGL's few pixels.
    lv_indev_set_scroll_limit(touch, ui::pt(8));
    if (unfit) checkScreen();
    else home();
    // What started the phone does not count.
    gInput.takePress(KEY_POWER);

    uint32_t refreshed = millis();
    while (!gQuit) {
        const uint32_t wait = lv_timer_handler();
        gInput.poll(wait > 15 ? 15 : static_cast<int>(wait));
        gSetup.poll();
        // Nothing else answers the power key here.
        if (gInput.takePress(KEY_POWER)) powerSheet();
        if (millis() - refreshed >= 500) {
            refreshed = millis();
            // A copy: it may show another screen, and so another refresh.
            auto f = gRefresh;
            if (f) f();
        }
    }
    gSetup.stop();
    gDisplay.close();
    return 0;
}
