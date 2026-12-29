// SPDX-License-Identifier: GPL-3.0-or-later
// The look of the recovery's screens on LVGL, near HarmonyOS': a background that begins in blue,
// rounded cards with coloured icons, pill buttons and switches, a ring of light; light or dark.
// Sizes are in points, of a screen 390 points wide.
#pragma once

#include <functional>
#include <string>
#include <vector>

#include "lvgl.h"

namespace ui {

// The colours that follow the theme: setDark() changes them, for what is drawn from then on.
inline uint32_t kSky = 0xD3E4FF, kBackground = 0xF1F3F5, kCard = 0xFFFFFF, kText = 0x191919,
                kSecondary = 0x666A70, kSeparator = 0xE7E8EA, kPressed = 0xE5E8EC,
                kTrack = 0xD9DDE3, kKeyboard = 0xE4E6EA, kKey = 0xFFFFFF, kAccent = 0x0A59F7;
constexpr uint32_t kRed = 0xE84026, kDanger = 0xE84026;
// The icons' other colours.
constexpr uint32_t kBlue = 0x0A59F7, kCyan = 0x46B1E3, kViolet = 0x8A5CF6, kGreen = 0x64BB5C,
                   kOrange = 0xED6F21, kYellow = 0xF9A01E, kSteel = 0x7A8594;
constexpr float kMargin = 16;  // of a page, left and right

// The icons (third_party/symbols/make.py), beside LVGL's LV_SYMBOL_*.
constexpr const char *kIconPlay = "\uF700", *kIconDownload = "\uF701", *kIconStorage = "\uF702",
                     *kIconReset = "\uF703", *kIconDisplay = "\uF704", *kIconCode = "\uF705",
                     *kIconLogs = "\uF706", *kIconDevice = "\uF707", *kIconPower = "\uF708",
                     *kIconInfo = "\uF709", *kIconPhone = "\uF70A", *kIconComputer = "\uF70B",
                     *kIconLock = "\uF70C", *kIconWifi = "\uF70D", *kIconSystem = "\uF716",
                     *kIconMemory = "\uF70F", *kIconBoard = "\uF710", *kIconPackage = "\uF711",
                     *kIconGood = "\uF712", *kIconBad = "\uF713", *kIconWarning = "\uF714",
                     *kIconGraphics = "\uF715";

void setDark(bool dark);

struct Fonts {
    lv_font_t *huge, *largeTitle, *title, *body, *bold, *footnote, *key, *icon;
};

bool init(int width, int height, const char* fontDir);
const Fonts& fonts();
int pt(float points);

// A new screen, made current: a large title, or the way back with the title beside it, and a
// scrolling body. It slides in. `back` is only whether there is a way back.
struct Page {
    lv_obj_t* screen;
    lv_obj_t* body;    // a column; scrolls
    lv_obj_t* footer;  // a column at the bottom, for the buttons
};
Page page(const std::string& title, const std::string& back = "",
          std::function<void()> onBack = nullptr);

// The background alone, for a screen without a page.
void background(lv_obj_t* screen);

lv_obj_t* label(lv_obj_t* parent, const std::string& text, const lv_font_t* font,
                uint32_t color = kText);
lv_obj_t* paragraph(lv_obj_t* parent, const std::string& text, const lv_font_t* font = nullptr,
                    uint32_t color = kSecondary);  // wrapped, full width
lv_obj_t* card(lv_obj_t* parent);
// A row of a card: `left` text, `right` text or symbol; tappable with onTap.
lv_obj_t* row(lv_obj_t* card, const std::string& left, const std::string& right = "",
              std::function<void()> onTap = nullptr, uint32_t color = kText,
              const std::string& detail = "");
lv_obj_t* button(lv_obj_t* parent, const std::string& text, std::function<void()> onTap,
                 bool filled = true);
void onClick(lv_obj_t* obj, std::function<void()> f);
// A small heading over a card.
lv_obj_t* caption(lv_obj_t* parent, const std::string& text);
// A row with a coloured icon, and a chevron if it can be tapped. The first child is the value's
// label, the last one the detail's if there is one.
struct Item {
    const char* icon;
    uint32_t color;
    std::string title, value, detail;
};
lv_obj_t* item(lv_obj_t* card, const Item& i, std::function<void()> onTap = nullptr);
// A row with a switch. The last child is the detail's label if there is one.
lv_obj_t* toggle(lv_obj_t* card, const std::string& left, bool on, std::function<void()> onTap,
                 const std::string& detail = "");
// The blue card with what the screen is for, and its button.
lv_obj_t* hero(lv_obj_t* parent, const char* icon, const std::string& title,
               const std::string& detail, const std::string& action, std::function<void()> onTap);
// The ring of light, filled up to `value` of 1000. What is put into it is in its middle.
lv_obj_t* ring(lv_obj_t* parent, float points, int value = 1000);
void setRing(lv_obj_t* ring, int value);
// A question over the current screen, with Cancel unless the answer is "OK". `danger`: the answer
// destroys something.
void confirm(const std::string& title, const std::string& message, const std::string& action,
             std::function<void()> onYes, bool danger = false);
// Choices over whatever screen is up, with Cancel; they stay when the screen under them
// changes. Called while one is up, it only takes it away.
struct Choice {
    std::string label;
    std::function<void()> chosen;
    bool current = false;  // the one that holds now
};
void sheet(const std::string& title, const std::vector<Choice>& choices);

}  // namespace ui
