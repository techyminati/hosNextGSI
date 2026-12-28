// SPDX-License-Identifier: GPL-3.0-or-later
// A Metro look on LVGL: the few pieces the recovery's screens are made of. Black, one accent
// colour, large light type at the left edge, flat squares, no shadows and no round corners.
// Sizes are in points, of a screen 390 points wide.
#pragma once

#include <functional>
#include <string>
#include <vector>

#include "lvgl.h"

namespace ui {

constexpr uint32_t kBackground = 0x000000, kCard = 0x1F1F1F, kText = 0xFFFFFF,
                   kSecondary = 0xA6A6A6, kAccent = 0x0078D7, kLink = 0x4CA9F0, kRed = 0xFF5B4D,
                   kDanger = 0xC50F1F, kSeparator = 0x3D3D3D, kKeyboard = 0x141414,
                   kKey = 0x333333;
// The tiles' other colours.
constexpr uint32_t kTeal = 0x00797A, kViolet = 0x744DA9, kGreen = 0x107C10, kOrange = 0xB84A00,
                   kSteel = 0x4A5459, kMagenta = 0xB4009E;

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
