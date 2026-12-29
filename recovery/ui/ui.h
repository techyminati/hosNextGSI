// SPDX-License-Identifier: GPL-3.0-or-later
// The look of the recovery's screens on LVGL, near HarmonyOS': a soft background, rounded cards,
// pill buttons, one blue accent and a large title; light or dark. Sizes are in points, of a
// screen 390 points wide.
#pragma once

#include <functional>
#include <string>
#include <vector>

#include "lvgl.h"

namespace ui {

// The colours that follow the theme: setDark() changes them, for what is drawn from then on.
inline uint32_t kBackground = 0xF1F3F5, kCard = 0xFFFFFF, kText = 0x191919, kSecondary = 0x6E7177,
                kSeparator = 0xE5E6E9, kPressed = 0xE3E5E9, kKeyboard = 0xE4E6EA,
                kKey = 0xFFFFFF;
constexpr uint32_t kAccent = 0x0A59F7, kRed = 0xE84026, kDanger = 0xE84026;
// The tiles' other colours.
constexpr uint32_t kTeal = 0x00A0B0, kViolet = 0x7B5CF5, kGreen = 0x27A35A, kOrange = 0xF08A18,
                   kSteel = 0x6B7480;

void setDark(bool dark);

struct Fonts {
    lv_font_t *huge, *largeTitle, *title, *body, *bold, *footnote, *key;
};

bool init(int width, int height, const char* fontDir);
const Fonts& fonts();
int pt(float points);

// A new screen, made current: the way back, a large title and a scrolling body. It slides in.
struct Page {
    lv_obj_t* screen;
    lv_obj_t* body;    // a column; scrolls
    lv_obj_t* footer;  // a column at the bottom, for the buttons
};
Page page(const std::string& title, const std::string& back = "",
          std::function<void()> onBack = nullptr);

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
// Tiles stand in rows of two, or one that is as wide as both.
lv_obj_t* tiles(lv_obj_t* parent);
struct Tile {
    std::string title, detail;
    const char* symbol;
    uint32_t color = kAccent;
    bool wide = false;
};
// The tile's last child is its detail.
lv_obj_t* tile(lv_obj_t* tiles, const Tile& t, std::function<void()> onTap);
// A question in a band across the current screen, with Cancel. `danger`: the answer destroys
// something.
void confirm(const std::string& title, const std::string& message, const std::string& action,
             std::function<void()> onYes, bool danger = false);
// Choices over whatever screen is up, with Cancel; they stay when the screen under them
// changes. Called while one is up, it only takes it away.
struct Choice {
    std::string label;
    std::function<void()> chosen;
};
void sheet(const std::string& title, const std::vector<Choice>& choices);

}  // namespace ui
