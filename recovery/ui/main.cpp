// SPDX-License-Identifier: GPL-3.0-or-later
// hosnext-recovery: HosNextGSI's first-run setup and its recovery menu, drawn with LVGL on a
// SurfaceFlinger layer of its own, with no Android framework.
//
// It runs at every boot, before Windows (init.hosnext.rc starts Windows once it ends). With
// Windows installed, the phone passing the checks and Volume Down not pressed, it ends after a moment.
//
//   hosnext-recovery [--dir DIR] [--show] [--bin DIR] [--fonts DIR]
//     --dir   instead of /data/hosnext, for testing
//     --bin, --fonts  where hosnext-setup and the fonts are
//     --show  as if Volume Down were held

#define LOG_TAG "hosnext-recovery"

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
#include "host.h"
#include "ui.h"
#include "windows.h"

using android::base::GetProperty;
using android::base::SetProperty;
using hosnext::Network;
using hosnext::Language;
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

// The language the screens are about: the installed one (persist.hosnext.language), or the one
// being installed. With --dir it is only kept here.
const Language* gLanguage = &hosnext::kLanguages[0];

// The one that starts, and that the screens are about: persist.hosnext.system, as gLanguage.
System gSystem = System::kDesktop;

bool installed(System s) {
    const char* what = s == System::kMobile ? "/mobile/.w10m-image"
                                            : "/rootfs/Windows/System32/ntdll.dll";
    return access((gDir + what).c_str(), F_OK) == 0;
}

bool installed() {
    return installed(gSystem);
}

std::string windowsText(System s) {
    if (s == System::kMobile) return hosnext::kMobileName;
    return std::string(hosnext::kWindowsName) + ", " + gLanguage->name;
}

std::string windowsText() {
    return windowsText(gSystem);
}

// From now on this one starts.
void choose(System s) {
    gSystem = s;
    if (gDir == "/data/hosnext") {
        SetProperty("persist.hosnext.system", s == System::kMobile ? "mobile" : "windows11");
    }
}

// If the chosen one is not there (any more) and the other is, that one starts.
void settle() {
    const System other = gSystem == System::kMobile ? System::kDesktop : System::kMobile;
    if (!installed() && installed(other)) choose(other);
}

std::vector<hosnext::Check> checks() {
    return hosnext::phoneChecks(gDir);
}

void wifiScreen();
void checkScreen();
void menuScreen();
void welcomeScreen();
void licenseScreen();
void installScreen();
void developerScreen();
void graphicsScreen();
void powerSheet();
void languageScreen();
void systemScreen();
void mobileScreen();
bool windowsInTheWay();
std::string gigabytes(long long n);

// Where Developer Options and Graphics Driver lead back to.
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

// What is being installed: gSystem changes only once that is done.
System gInstalls = System::kDesktop;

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
    auto p = ui::page("password", "wi-fi", [] { wifiScreen(); });
    ui::paragraph(p.body, "Enter the password for “" + n.ssid + "”.");
    lv_obj_t* c = ui::card(p.body);
    lv_obj_set_style_pad_right(c, ui::pt(14), 0);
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

    lv_obj_t* toggle = ui::label(p.body, "Show Password", ui::fonts().body, ui::kLink);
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
    lv_obj_align(k, LV_ALIGN_BOTTOM_LEFT, -ui::pt(20), 0);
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
    lv_obj_set_style_radius(k, 0, LV_PART_ITEMS);
    lv_obj_set_style_bg_color(k, lv_color_hex(ui::kKey), LV_PART_ITEMS);
    lv_obj_set_style_text_color(k, lv_color_white(), LV_PART_ITEMS);
    lv_obj_set_style_shadow_width(k, 0, LV_PART_ITEMS);
    lv_obj_set_style_border_width(k, 0, LV_PART_ITEMS);
    lv_obj_set_style_bg_color(k, lv_color_hex(ui::kAccent), LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_set_style_text_color(k, lv_color_white(), LV_PART_ITEMS | LV_STATE_CHECKED);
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
    auto p = ui::page("wi-fi", gFirstRun ? "back" : "recovery", [] {
        if (gFirstRun) systemScreen();
        else menuScreen();
    });
    lv_obj_t* status = ui::paragraph(p.body, "");
    lv_obj_t* holder = ui::card(p.body);
    lv_obj_t* next = nullptr;
    if (gFirstRun) next = ui::button(p.footer, "Continue", [] {
        // Windows 10 Mobile can do without, but has no way of its own to join a network here.
        if (gInstalls == System::kMobile) mobileScreen();
        else if (hosnext::wifiStatus().state == "online") languageScreen();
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
            const bool ready = s.state == "online" || gInstalls == System::kMobile;
            lv_obj_set_style_opa(next, ready ? LV_OPA_COVER : LV_OPA_30, 0);
        }
        const auto list = hosnext::wifiList();
        std::string key = s.state + s.ssid;
        for (const auto& n : list) key += n.ssid + std::to_string(n.dbm / 15) + n.security + "\n";
        if (key == *shown) return;
        *shown = key;
        lv_obj_clean(holder);
        for (const auto& n : list) {
            const bool current = n.ssid == s.ssid;
            std::string right = n.security == "open" ? "Open  " : "";
            right += LV_SYMBOL_WIFI;
            std::string detail;
            if (current && s.state == "online") detail = "Connected";
            else if (current && (s.state == "connecting" || s.state == "obtaining"))
                detail = "Joining...";
            else if (n.saved) detail = "Saved";
            lv_obj_t* r = ui::row(holder, n.ssid, right, [n] { tapNetwork(n); },
                                  current && s.state == "online" ? ui::kLink : ui::kText, detail);
            // The weaker, the dimmer.
            lv_obj_set_style_text_opa(lv_obj_get_child(r, 0),
                                      n.dbm > -60 ? LV_OPA_COVER : n.dbm > -72 ? LV_OPA_70 : LV_OPA_40,
                                      0);
        }
        if (list.empty()) ui::row(holder, "Searching for networks...");
    });
}

// ---- Windows ----

std::string rounded(long long n) {
    char s[32];
    snprintf(s, sizeof(s), n % 1000000000 ? "%.1f GB" : "%.0f GB", n / 1e9);
    return s;
}

void startSetup() {
    gSetup.start(gDir, gBin, gInstalls == System::kMobile ? "mobile" : gLanguage->key);
}

void licenseScreen() {
    auto p = ui::page("license terms", "back", [] { languageScreen(); });
    ui::paragraph(p.body,
                  "Windows is downloaded from Microsoft's server and installed on this device. "
                  "It is Microsoft's software, under the Microsoft Software License Terms "
                  "(microsoft.com/useterms). You need your own Windows 11 license.",
                  ui::fonts().body, ui::kText);
    ui::paragraph(p.body,
                  windowsText() + " (build " + hosnext::kWindowsBuild +
                  ").\n\nHosNextGSI contains no Microsoft software and is not affiliated with "
                  "Microsoft or Google.");
    ui::paragraph(p.body,
                  "About " + rounded(gLanguage->download) + " is downloaded, and " +
                  rounded(hosnext::kNeeded) +
                  " of free storage is needed. Keep the device connected to power.",
                  ui::fonts().footnote);
    ui::button(p.footer, "Accept and Install", [] {
        if (windowsInTheWay()) return;
        gInstalls = System::kDesktop;
        startSetup();
        installScreen();
    });
    show(nullptr);
}

// ---- Windows 10 Mobile ----

// It is not downloaded: Microsoft has no server for it. The user copies the file, over ADB, and
// this waits for it.
void mobileScreen() {
    auto p = ui::page("windows 10 mobile", "back", [] {
        if (gFirstRun) wifiScreen();
        else systemScreen();
    });
    ui::paragraph(p.body,
                  "Microsoft's last Windows for phones, with Start and its apps. It has had no security updates for years: do not use "
                  "it for accounts or passwords that matter.",
                  ui::fonts().body, ui::kText);
    ui::paragraph(p.body,
                  std::string("HosNextGSI does not contain or download it. You need its image, ") +
                  hosnext::kMobileFile + ", and the right to use it: it is Microsoft's software. "
                  "The WinDroid project describes how an image is made. Copy it from a computer:");
    lv_obj_t* c = ui::card(p.body);
    ui::row(c, std::string("adb push ") + hosnext::kMobileFile, "", nullptr, ui::kText,
            gDir + "/download/");
    ui::row(c, "Version", "", nullptr, ui::kText, hosnext::kMobileBuild);
    ui::row(c, "Developer Options", LV_SYMBOL_RIGHT, [] {
        gUp = [] { mobileScreen(); };
        developerScreen();
    }, ui::kText, "USB debugging has to be on");
    lv_obj_t* state = ui::paragraph(p.body, "", ui::fonts().body, ui::kText);
    auto ready = std::make_shared<bool>(false);
    lv_obj_t* next = ui::button(p.footer, installed(System::kMobile) ? "Update" : "Install", [ready] {
        if (!*ready || windowsInTheWay()) return;
        gInstalls = System::kMobile;
        startSetup();
        installScreen();
    });
    auto last = std::make_shared<long long>(-1);
    show([state, next, ready, last] {
        // As long as it grows, it is still being copied.
        struct stat st;
        const bool kept = access((gDir + "/" + hosnext::kMobileKept).c_str(), F_OK) == 0;
        const bool there = stat((gDir + "/download/" + hosnext::kMobileFile).c_str(), &st) == 0;
        const long long size = there ? static_cast<long long>(st.st_size) : -1;
        const bool grows = there && size != *last;
        *last = size;
        *ready = there ? !grows && size > 0 : kept;
        std::string text = "Waiting for the file...";
        if (there) text = (grows ? "Copying... " : "The file is there, ") + gigabytes(size);
        else if (kept) text = "The file is there.";
        lv_label_set_text(state, text.c_str());
        lv_obj_set_style_opa(next, *ready ? LV_OPA_COVER : LV_OPA_30, 0);
    });
}

// ---- which Windows ----

void tapSystem(System s) {
    const auto install = [s] {
        gInstalls = s;
        if (gFirstRun) wifiScreen();
        else if (s == System::kMobile) mobileScreen();
        else languageScreen();
    };
    if (!installed(s)) {
        install();
        return;
    }
    std::vector<ui::Choice> choices;
    if (s != gSystem) {
        choices.push_back({"Use This One", [s] {
            if (windowsInTheWay()) return;
            choose(s);
            menuScreen();
        }});
    }
    choices.push_back({s == System::kMobile ? "Update or Repair" : "Reinstall", install});
    ui::sheet(s == System::kMobile ? hosnext::kMobileName : hosnext::kWindowsName, choices);
}

void systemScreen() {
    auto p = ui::page("windows", gFirstRun ? "back" : "recovery", [] { home(); });
    ui::paragraph(p.body, gFirstRun ? "Which one do you want? The other can be added later."
                                    : "Both can be installed. The chosen one starts with the phone.");
    lv_obj_t* c = ui::card(p.body);
    for (const System s : {System::kDesktop, System::kMobile}) {
        const bool there = installed(s), chosen = there && s == gSystem;
        const std::string what = s == System::kMobile
                ? "From a file you bring, " + rounded(hosnext::kMobileNeeded)
                : "Downloaded from Microsoft, " + rounded(hosnext::kNeeded);
        ui::row(c, s == System::kMobile ? hosnext::kMobileName : hosnext::kWindowsName,
                chosen ? LV_SYMBOL_OK : LV_SYMBOL_RIGHT, [s] { tapSystem(s); },
                chosen ? ui::kLink : ui::kText,
                chosen ? "Installed, starts with the phone" : there ? "Installed" : what);
    }
    ui::paragraph(p.body,
                  "Windows 11 Pro is the desktop, for Windows' programs. Windows 10 Mobile is made "
                  "for a phone's screen and for fingers. Each keeps its own files.",
                  ui::fonts().footnote);
    show(nullptr);
}

// ---- the languages ----

void chooseLanguage(const Language& l) {
    const long long have = hosnext::availableFor(gDir);
    // An unfinished install's files, and a replaced root's, are freed before it starts over:
    // hosnext-setup decides.
    if (!installed(System::kDesktop) && have < hosnext::kNeeded &&
        access((gDir + "/rootfs.new").c_str(), F_OK) != 0 &&
        access((gDir + "/rootfs.old").c_str(), F_OK) != 0) {
        ui::confirm("Not Enough Storage",
                    "Windows needs " + rounded(hosnext::kNeeded) + ", and " +
                    rounded(have / 100000000 * 100000000) + " is free.",
                    "OK", [] {});
        return;
    }
    if (installed(System::kDesktop)) {
        if (windowsInTheWay()) return;
        ui::confirm(std::string("Install Windows in ") + l.name + "?",
                    "This replaces the installed Windows. Its programs and settings are erased. What "
                    "is in Desktop, Documents, Downloads, Pictures, Music and Videos is kept.",
                    "Erase and Install", [&l] {
                        gLanguage = &l;
                        licenseScreen();
                    }, true);
        return;
    }
    gLanguage = &l;
    licenseScreen();
}

void languageScreen() {
    auto p = ui::page("language", gFirstRun ? "back" : "recovery", [] {
        if (gFirstRun) wifiScreen();
        else systemScreen();
    });
    ui::paragraph(p.body,
                  "Windows has the language of what is downloaded. To change it later, install "
                  "Windows again.",
                  ui::fonts().footnote);
    lv_obj_t* c = ui::card(p.body);
    for (const auto& l : hosnext::kLanguages) {
        ui::row(c, l.name, LV_SYMBOL_RIGHT, [&l] { chooseLanguage(l); }, ui::kText,
                rounded(l.download / 10000000 * 10000000));
    }
    show(nullptr);
}

std::string gigabytes(long long n) {
    char s[32];
    snprintf(s, sizeof(s), "%.2f GB", n / 1e9);
    return s;
}

void doneScreen() {
    auto p = ui::page("all set");
    ui::paragraph(p.body, "Windows is installed. Its first start takes a few minutes.",
                  ui::fonts().body, ui::kText);
    ui::paragraph(p.body,
                  "To come back to HosNextGSI Recovery, press Volume Down while the device is "
                  "starting.");
    ui::button(p.footer, "Start Windows", [] { gQuit = true; });
    show(nullptr);
}

void installScreen() {
    auto p = ui::page("installing");
    const bool phone = gInstalls == System::kMobile;
    lv_obj_t* percent = ui::label(p.body, "0%", ui::fonts().huge, ui::kText);
    lv_obj_t* what = ui::paragraph(p.body, phone ? "Checking..." : "Connecting...", ui::fonts().title, ui::kText);
    lv_obj_t* bar = lv_bar_create(p.body);
    lv_obj_set_size(bar, LV_PCT(100), ui::pt(6));
    lv_bar_set_range(bar, 0, 1000);
    lv_obj_set_style_bg_color(bar, lv_color_hex(ui::kSeparator), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_radius(bar, 0, LV_PART_MAIN);
    lv_obj_set_style_radius(bar, 0, LV_PART_INDICATOR);
    lv_obj_set_style_bg_color(bar, lv_color_hex(ui::kAccent), LV_PART_INDICATOR);
    lv_obj_t* detail = ui::paragraph(p.body, "");
    lv_obj_t* problem = ui::paragraph(p.body, "", ui::fonts().footnote, ui::kRed);
    ui::paragraph(p.body,
                  std::string("Keep the device connected to power. ") +
                  (phone ? "What was interrupted goes on from where it stopped."
                         : "An interrupted download goes on from where it stopped."),
                  ui::fonts().footnote);
    lv_obj_t* action = ui::button(p.footer, "Pause", [] {
        if (gSetup.finishing()) return;
        if (gSetup.running()) {
            gSetup.stop();
        } else {
            startSetup();
        }
    });
    lv_obj_t* wifi = ui::button(p.footer, "Wi-Fi", [] {
        if (gSetup.finishing()) return;
        gSetup.stop();
        wifiScreen();
    }, false);
    if (phone) lv_obj_add_flag(wifi, LV_OBJ_FLAG_HIDDEN);

    show([percent, what, bar, detail, problem, action, wifi, phone] {
        gSetup.poll();
        if (gSetup.done) {
            if (gDir == "/data/hosnext") {
                if (!phone) SetProperty("persist.hosnext.language", gLanguage->key);
            }
            choose(gInstalls);
            doneScreen();
            return;
        }
        std::string title, info;
        int value = lv_bar_get_value(bar);
        if (!gSetup.installing && phone) {
            title = "Checking...";
        } else if (!gSetup.installing) {
            title = gSetup.step == "verify" ? "Verifying..."
                                            : "Downloading Windows...";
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
            title = "Installing Windows...";
            // Each step's share of the whole, roughly by how long it takes.
            const struct { const char* name; int from, to; } kSteps[] = {
                    {"unpack", 0, phone ? 1000 : 850}, {"programs", 850, 990}, {"finish", 1000, 1000}};
            for (const auto& s : kSteps) {
                if (gSetup.step != s.name) continue;
                const double part =
                        gSetup.stepTotal > 0
                                ? std::min(1.0, double(gSetup.stepDone) / gSetup.stepTotal)
                                : 0;
                value = s.from + static_cast<int>(part * (s.to - s.from));
                info = std::string("Step: ") + s.name;
            }
        }
        std::string trouble;
        if (!gSetup.running()) {
            title = gSetup.error.empty() ? "Paused" : "Setup Stopped";
            trouble = gSetup.error;
        } else if (!gSetup.retry.empty()) {
            title = "Waiting for the Network...";
            trouble = gSetup.retry;
        }
        for (lv_obj_t* b : {action, wifi}) {
            lv_obj_set_style_opa(b, gSetup.finishing() ? LV_OPA_30 : LV_OPA_COVER, 0);
        }
        lv_label_set_text(what, title.c_str());
        lv_bar_set_value(bar, value, LV_ANIM_OFF);
        lv_label_set_text(percent, (std::to_string(value / 10) + "%").c_str());
        lv_label_set_text(detail, info.c_str());
        lv_label_set_text(problem, trouble.c_str());
        lv_label_set_text(lv_obj_get_child(action, 0),
                          gSetup.running() ? "Pause" : gSetup.error.empty() ? "Resume"
                                                                            : "Try Again");
    });
}

// ---- the guide's start, and the menu ----

// What has to be in reach before anything is set up, or passes the checks.
// Who made it, and under which terms: the GPL asks for no less.
void aboutScreen() {
    auto p = ui::page("about", "back", [] { gUp(); });
    ui::paragraph(p.body, "HosNextGSI", ui::fonts().title, ui::kText);
    ui::paragraph(p.body,
                  "Free and open source software by Aryan Sinha (techyminati), under the GNU "
                  "General Public License, version 3 or later. You may use, study, share and change it; what you "
                  "share stays under the same license, with its source.",
                  ui::fonts().body, ui::kText);
    ui::paragraph(p.body, "It comes with ABSOLUTELY NO WARRANTY, to the extent the law permits.");
    lv_obj_t* c = ui::card(p.body);
    ui::row(c, "Aryan Sinha", "", nullptr, ui::kText, "techyminati, author of HosNextGSI");
    ui::row(c, "github.com/techyminati/winGSI", "", nullptr, ui::kText, "Source code");
    ui::row(c, "GPL-3.0-or-later", "", nullptr, ui::kText, "License");
    ui::paragraph(p.body, "built on", ui::fonts().title, ui::kText);
    lv_obj_t* b = ui::card(p.body);
    ui::row(b, "PocketNT", "", nullptr, ui::kText, "github.com/everettjf/PocketNT, GPL-3.0");
    ui::row(b, "WinDroid by WindySha", "", nullptr, ui::kText, "github.com/WindySha/WinDroid, GPL-3.0");
    ui::row(b, "iGSI by Erfan Abdi", "", nullptr, ui::kText, "github.com/erfanoabdi/iGSI, GPL-3.0-or-later");
    ui::row(b, "iDroid", "", nullptr, ui::kText, "github.com/tiann/idroid, GPL-3.0");
    ui::row(b, "LineageOS and Android", "", nullptr, ui::kText, "lineageos.org, mostly Apache-2.0");
    ui::row(b, "LVGL", "", nullptr, ui::kText, "lvgl.io, MIT");
    ui::row(b, "Selawik", "", nullptr, ui::kText, "Microsoft's open font, OFL-1.1");
    ui::paragraph(p.body,
                  "HosNextGSI is not made, endorsed or supported by Microsoft, Google or the projects "
                  "it builds on. Windows is a trademark of Microsoft, and is not part of HosNextGSI.",
                  ui::fonts().footnote);
    show(nullptr);
}

void deviceRows(lv_obj_t* parent, std::function<void()> up) {
    lv_obj_t* c = ui::card(parent);
    ui::row(c, "Graphics Driver", LV_SYMBOL_RIGHT, [up] {
        gUp = up;
        graphicsScreen();
    });
    ui::row(c, "Developer Options", LV_SYMBOL_RIGHT, [up] {
        gUp = up;
        developerScreen();
    });
    ui::row(c, "Restart or Power Off", LV_SYMBOL_RIGHT, [] { powerSheet(); });
    ui::row(c, "About HosNextGSI", LV_SYMBOL_RIGHT, [up] {
        gUp = up;
        aboutScreen();
    });
}

void welcomeScreen() {
    auto p = ui::page("welcome");
    ui::paragraph(p.body, "Windows 11 or Windows 10 Mobile on this device, on Android's kernel.", ui::fonts().body, ui::kText);
    ui::paragraph(p.body,
                  "Choose one, and it is installed: Windows 11 is downloaded from Microsoft, "
                  "Windows 10 Mobile comes from a file you bring.");
    deviceRows(p.body, [] { welcomeScreen(); });
    ui::paragraph(p.body, "Free and open source, by techyminati. GPL-3.0-or-later.",
                  ui::fonts().footnote);
    ui::button(p.footer, "Get Started", [] { checkScreen(); });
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
    auto p = ui::page("this phone", gFirstRun ? "back" : "recovery", [] { home(); });
    lv_obj_t* holder = ui::card(p.body);
    lv_obj_t* verdict = ui::paragraph(p.body, "", ui::fonts().footnote);
    lv_obj_t* missing = ui::paragraph(p.body, "", ui::fonts().footnote);
    deviceRows(p.body, [] { checkScreen(); });
    const auto found = checks();
    bool warned = false;
    std::string details;
    for (const auto& c : found) {
        const bool fail = c.level == hosnext::Level::kFail;
        warned |= c.level == hosnext::Level::kWarn;
        if (!c.details.empty()) details += (details.empty() ? "" : "\n") + c.details;
        ui::row(holder, c.name, fail ? LV_SYMBOL_CLOSE
                                    : c.level == hosnext::Level::kWarn ? LV_SYMBOL_WARNING
                                                                      : LV_SYMBOL_OK,
                nullptr, fail ? ui::kRed : ui::kText, c.result);
    }
    const bool stop = blocked(found);
    lv_label_set_text(missing, details.c_str());
    lv_label_set_text(verdict, stop     ? "This phone cannot run Windows."
                               : warned ? "It can run here, with the limits above."
                                        : "This phone can run Windows.");
    if (gFirstRun) {
        lv_obj_t* next = ui::button(p.footer, "Continue", [] {
            if (!blocked(checks())) systemScreen();
        });
        if (stop) lv_obj_set_style_opa(next, LV_OPA_30, 0);
    }
    show(nullptr);
}

// ---- upkeep ----

// Under Windows's feet nothing is removed. Recovery runs before Windows; this is for --show by hand.
bool windowsInTheWay() {
    if (gDir != "/data/hosnext" || GetProperty("init.svc.hosnext-kernel", "") != "running") {
        return false;
    }
    ui::confirm("Windows Is Running", "Restart and hold Volume Down, then try again.", "OK",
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

// Whether a part of gDir/name is a link: /data/hosnext is uid 2900's to write, and we
// are root, so a link there must not lead a removal elsewhere.
bool throughLink(const std::string& name) {
    for (size_t at = 0; at != std::string::npos;) {
        at = name.find('/', at + 1);
        const std::string part = gDir + "/" + name.substr(0, at);
        struct stat st;
        if (lstat(part.c_str(), &st) == 0 && S_ISLNK(st.st_mode)) {
            ALOGW("%s is a link: left alone", part.c_str());
            return true;
        }
    }
    return false;
}

// Empties gDir/name; the directory stays, with its owner. Links are removed, not followed.
// Windows 10 Mobile's go themselves: its unpacker makes new ones, and refuses to install over half
// of one. So it is renamed first, which a power cut cannot do by halves; the setup removes the rest.
void empty(const std::string& name) {
    if (throughLink(name)) return;
    std::error_code e;
    if (name.rfind("mobile", 0) == 0) {
        std::string path = gDir + "/" + name;
        if (name == "mobile") {
            const std::string erased = path + ".erased";
            std::filesystem::remove_all(erased, e);
            if (rename(path.c_str(), erased.c_str()) == 0) path = erased;
        }
        std::filesystem::remove_all(path, e);
        if (e) ALOGW("%s: %s", name.c_str(), e.message().c_str());
        return;
    }
    std::vector<std::filesystem::path> entries;
    for (std::filesystem::directory_iterator i(gDir + "/" + name, e), end; !e && i != end;
         i.increment(e)) {
        entries.push_back(i->path());
    }
    for (const auto& path : entries) {
        std::filesystem::remove_all(path, e);
        if (e) ALOGW("%s: %s", path.c_str(), e.message().c_str());
    }
}

// Removal of many gigabytes takes a while: in a thread, with the screen saying so.
void working(const std::string& title, std::vector<std::string> names) {
    static std::atomic<bool> done;
    done = false;
    auto p = ui::page(title);
    ui::paragraph(p.body, "This can take a few minutes. Keep the device on.");
    std::thread([names] {
        // First, what says Windows is installed: one cut short must not look like a working one.
        for (const auto& name : names) {
            if (name == "rootfs" && !throughLink(name + "/Windows/System32")) {
                unlink((gDir + "/rootfs/Windows/System32/ntdll.dll").c_str());
            }
        }
        for (const auto& name : names) empty(name);
        sync();
        done = true;
    }).detach();
    show([] {
        if (!done) return;
        settle();
        gFirstRun = !installed();
        home();
    });
}

void storageScreen() {
    auto p = ui::page("storage", "recovery", [] { menuScreen(); });
    // Adding up Windows's files takes a while: in a thread, filled in as it comes.
    struct Sizes {
        std::atomic<long long> downloads{-1}, caches{-1}, windows{-1}, mobile{-1};
    };
    auto sizes = std::make_shared<Sizes>();
    std::thread([sizes, data = gDir] {
        sizes->downloads = bytesUnder(data + "/download") + bytesUnder(data + "/rootfs.new") +
                           bytesUnder(data + "/rootfs.old") +
                           (installed(System::kMobile) ? 0 : bytesUnder(data + "/mobile.part"));
        sizes->caches = bytesUnder(data + "/tmp");
        sizes->windows = bytesUnder(data + "/rootfs");
        struct stat kept;
        const bool pack = lstat((data + "/" + hosnext::kMobileKept).c_str(), &kept) == 0;
        sizes->mobile = bytesUnder(data + "/mobile") + (pack ? kept.st_blocks * 512LL : 0);
    }).detach();

    lv_obj_t* first = ui::card(p.body);
    lv_obj_t* downloads = ui::row(first, "Delete Downloads", "...", [] {
        ui::confirm("Delete Downloads?",
                    "What is downloaded so far, and an unfinished install, are removed.",
                    "Delete",
                    [] {
                        std::vector<std::string> names = {"download", "rootfs.new", "rootfs.old"};
                        // Of an installed one it is an update that may be half in its place.
                        if (!installed(System::kMobile)) names.push_back("mobile.part");
                        working("deleting...", names);
                    },
                    true);
    });
    lv_obj_t* caches = ui::row(first, "Clear Logs", "...", [] {
        if (windowsInTheWay()) return;
        ui::confirm("Clear Logs?", "Logs and temporary files are removed.", "Clear",
                    [] { working("clearing...", {"tmp"}); });
    });
    lv_obj_t* second = ui::card(p.body);
    lv_obj_t* windows = ui::row(second, "Erase Windows 11", "...", [] {
        if (windowsInTheWay()) return;
        ui::confirm("Erase Windows 11?",
                    "Windows 11 and everything in it (programs, files, accounts, settings) is "
                    "removed. This cannot be undone.",
                    "Erase", [] {
                        ui::confirm("Are You Sure?", "All of Windows 11's data will be lost.",
                                    "Erase Windows 11", [] {
                                        working("erasing...",
                                                {"rootfs", "rootfs.new", "rootfs.old", "tmp"});
                                    }, true);
                    }, true);
    }, ui::kRed);
    lv_obj_t* mobile = ui::row(second, "Erase Windows 10 Mobile", "...", [] {
        if (windowsInTheWay()) return;
        ui::confirm("Erase Windows 10 Mobile?",
                    "Windows 10 Mobile and everything in it (apps, files, accounts, settings) is "
                    "removed. This cannot be undone.",
                    "Erase", [] {
                        ui::confirm("Are You Sure?",
                                    "All of Windows 10 Mobile's data will be lost.",
                                    "Erase Windows 10 Mobile", [] {
                                        working("erasing...", {"mobile", "mobile.part",
                                                             hosnext::kMobileKept, "tmp"});
                                    }, true);
                    }, true);
    }, ui::kRed);
    show([sizes, downloads, caches, windows, mobile] {
        auto fill = [](lv_obj_t* row, long long n) {
            if (n >= 0) lv_label_set_text(lv_obj_get_child(row, 0), gigabytes(n).c_str());
        };
        fill(downloads, sizes->downloads);
        fill(caches, sizes->caches);
        fill(windows, sizes->windows);
        fill(mobile, sizes->mobile);
    });
}

void powerSheet() {
    ui::sheet("Power", {{"Restart", [] { power("reboot"); }},
                        {"Restart to Bootloader", [] { power("reboot,bootloader"); }},
                        {"Restart to Fastbootd", [] { power("reboot,fastboot"); }},
                        {"Restart to Android Recovery", [] { power("reboot,recovery"); }},
                        {"Power Off", [] { power("shutdown"); }}});
}

// How Direct3D draws (persist.hosnext.gpu): it takes effect at the next start of Windows.
void graphicsScreen() {
    auto p = ui::page("graphics", "back", [] { gUp(); });
    const bool off = GetProperty("persist.hosnext.gpu", "") == "0";
    lv_obj_t* c = ui::card(p.body);
    auto choose = [](const char* value) {
        SetProperty("persist.hosnext.gpu", value);
        lv_async_call([](void*) { graphicsScreen(); }, nullptr);
    };
    ui::row(c, "Automatic", off ? "" : LV_SYMBOL_OK, [choose] { choose(""); }, ui::kText,
            "The phone's GPU, where it can");
    ui::row(c, "Off (software rendering)", off ? LV_SYMBOL_OK : "", [choose] { choose("0"); },
            ui::kText, "Direct3D uses the processor");
    ui::paragraph(p.body,
                  "It takes effect at the next start of Windows 11. Windows 10 Mobile is always "
                  "drawn by the processor.",
                  ui::fonts().footnote);
    show(nullptr);
}

// ---- ADB ----

// A computer that asks is answered here: nothing else on this image can.
void trustScreen() {
    auto p = ui::page("trust a computer", "developer", [] { developerScreen(); });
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
    auto p = ui::page("developer", "back", [] { gUp(); });
    const bool on = adb::enabled();
    // Drawn anew after a change, once the tap that made it is over.
    static const auto redraw = [] { lv_async_call([](void*) { developerScreen(); }, nullptr); };

    lv_obj_t* first = ui::card(p.body);
    ui::row(first, "USB Debugging", on ? "On" : "Off", [on] {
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
        wifi = ui::row(first, "Debugging over Wi-Fi", overWifi ? "On" : "Off", [overWifi] {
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
        }, ui::kText, " ");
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
    auto p = ui::page("recovery");
    lv_obj_t* t = ui::tiles(p.body);
    static const auto up = [] { menuScreen(); };
    if (installed() && !blocked(checks())) {
        ui::tile(t, {"Start Windows", windowsText(), LV_SYMBOL_PLAY, ui::kAccent, true},
                 [] { gQuit = true; });
    }
    lv_obj_t* wifi = ui::tile(t, {"Wi-Fi", "Not connected", LV_SYMBOL_WIFI, ui::kTeal},
                              [] { wifiScreen(); });
    ui::tile(t, {installed() ? "Windows" : "Install Windows",
                 installed() ? "Choose, reinstall" : "11 Pro or 10 Mobile",
                 LV_SYMBOL_DOWNLOAD, installed() ? ui::kViolet : ui::kAccent},
             [] { systemScreen(); });
    ui::tile(t, {"Storage", "Downloads, logs, erase", LV_SYMBOL_DRIVE, ui::kOrange},
             [] { storageScreen(); });
    ui::tile(t, {"This Phone", "What Windows needs", LV_SYMBOL_OK, ui::kGreen},
             [] { checkScreen(); });
    ui::tile(t, {"Graphics", GetProperty("persist.hosnext.gpu", "") == "0" ? "Software" : "Automatic",
                 LV_SYMBOL_IMAGE, ui::kMagenta},
             [] { gUp = up; graphicsScreen(); });
    ui::tile(t, {"Developer", hosnext::adb::enabled() ? "ADB is on" : "ADB is off",
                 LV_SYMBOL_USB, ui::kSteel},
             [] { gUp = up; developerScreen(); });
    ui::tile(t, {"Power", "Restart, turn off", LV_SYMBOL_POWER, ui::kDanger},
             [] { powerSheet(); });
    ui::tile(t, {"About", "By techyminati, GPL", LV_SYMBOL_LIST, ui::kSteel},
             [] { gUp = up; aboutScreen(); });
    show([wifi] {
        const WifiStatus s = hosnext::wifiStatus();
        lv_label_set_text(lv_obj_get_child(wifi, -1),
                          s.state == "online" ? s.ssid.c_str() : "Not connected");
    });
}

// ---- the splash ----

// The name in the middle of a black screen: the splash, and what hosnext-logo keeps up.
void drawName() {
    lv_obj_t* s = lv_screen_active();
    lv_obj_set_style_bg_color(s, lv_color_black(), 0);
    lv_obj_t* name = ui::label(s, "HosNextGSI", ui::fonts().huge, ui::kText);
    lv_obj_center(name);
    lv_obj_t* line = lv_obj_create(s);
    lv_obj_remove_style_all(line);
    lv_obj_set_size(line, ui::pt(72), ui::pt(4));
    lv_obj_set_style_bg_color(line, lv_color_hex(ui::kAccent), 0);
    lv_obj_set_style_bg_opa(line, LV_OPA_COVER, 0);
    lv_obj_align_to(line, name, LV_ALIGN_OUT_BOTTOM_LEFT, ui::pt(4), ui::pt(6));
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
    gLanguage = &hosnext::languageFor(GetProperty("persist.hosnext.language", ""));
    if (GetProperty("persist.hosnext.system", "") == "mobile") gSystem = System::kMobile;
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
        // Until Windows has drawn (hosnext-display) or the menu is up; never for good.
        drawName();
        lv_refr_now(nullptr);
        const uint32_t start = millis();
        while (GetProperty("hosnext.boot.ok", "").empty() && millis() - start < 180000)
            usleep(50000);
        gDisplay.close();
        return 0;
    }
    // Windows is not started on a phone that would not run it.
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
