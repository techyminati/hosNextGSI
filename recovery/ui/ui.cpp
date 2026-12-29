// SPDX-License-Identifier: GPL-3.0-or-later
#include "ui.h"

#include <android-base/file.h>
#include <log/log.h>

namespace ui {
namespace {

float gScale = 1;
Fonts gFonts;
std::string gRegular, gSemiBold, gBold;  // the font files, which tiny_ttf reads in place

lv_font_t* font(const std::string& data, float points) {
    lv_font_t* f = lv_tiny_ttf_create_data(data.data(), data.size(), pt(points));
    if (f) f->fallback = &lv_font_montserrat_48;
    return f;
}

void plain(lv_obj_t* o) {
    lv_obj_remove_style_all(o);
    lv_obj_remove_flag(o, LV_OBJ_FLAG_SCROLLABLE);
}

lv_obj_t* column(lv_obj_t* parent, float gap) {
    lv_obj_t* o = lv_obj_create(parent);
    plain(o);
    lv_obj_set_size(o, LV_PCT(100), LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(o, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_flex_align(o, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START);
    lv_obj_set_style_pad_row(o, pt(gap), 0);
    return o;
}

// The motion: what is new comes in from the right and slows down.
void slideIn(lv_obj_t* o, int delay) {
    lv_anim_t a;
    lv_anim_init(&a);
    lv_anim_set_var(&a, o);
    lv_anim_set_values(&a, pt(56), 0);
    lv_anim_set_duration(&a, 260);
    lv_anim_set_delay(&a, delay);
    lv_anim_set_early_apply(&a, true);
    lv_anim_set_path_cb(&a, lv_anim_path_ease_out);
    lv_anim_set_exec_cb(&a, [](void* var, int32_t x) {
        lv_obj_set_style_translate_x(static_cast<lv_obj_t*>(var), x, 0);
    });
    lv_anim_start(&a);
}

// A pressed tile or button gives way a little.
void press(lv_obj_t* o) {
    lv_obj_set_style_transform_width(o, -pt(3), LV_STATE_PRESSED);
    lv_obj_set_style_transform_height(o, -pt(3), LV_STATE_PRESSED);
}

void fill(lv_obj_t* o, uint32_t color, lv_style_selector_t selector = 0) {
    lv_obj_set_style_bg_color(o, lv_color_hex(color), selector);
    lv_obj_set_style_bg_opa(o, LV_OPA_COVER, selector);
}

// The panel of a question or of choices, at the screen's bottom over a dimmed one.
lv_obj_t* panel(lv_obj_t* parent, lv_obj_t** dim) {
    lv_obj_t* d = lv_obj_create(parent);
    plain(d);
    lv_obj_add_flag(d, LV_OBJ_FLAG_IGNORE_LAYOUT);
    lv_obj_add_flag(d, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_size(d, lv_display_get_horizontal_resolution(nullptr),
                    lv_display_get_vertical_resolution(nullptr));
    lv_obj_set_style_bg_color(d, lv_color_black(), 0);
    lv_obj_set_style_bg_opa(d, LV_OPA_50, 0);
    lv_obj_t* box = column(d, 12);
    lv_obj_set_width(box, lv_display_get_horizontal_resolution(nullptr) - pt(24));
    lv_obj_align(box, LV_ALIGN_BOTTOM_MID, 0, -pt(12));
    fill(box, kBackground);
    lv_obj_set_style_radius(box, pt(28), 0);
    lv_obj_set_style_pad_all(box, pt(20), 0);
    *dim = d;
    return box;
}

}  // namespace

int pt(float points) {
    return static_cast<int>(points * gScale + 0.5f);
}

const Fonts& fonts() {
    return gFonts;
}

bool init(int width, int height, const char* fontDir) {
    gScale = width / 390.0f;
    // A screen that is not tall, a tablet's, goes by its height.
    if (height / gScale < 720) gScale = height / 720.0f;
    const std::string dir = fontDir;
    if (!android::base::ReadFileToString(dir + "/Inter-Regular.ttf", &gRegular) ||
        !android::base::ReadFileToString(dir + "/Inter-SemiBold.ttf", &gSemiBold) ||
        !android::base::ReadFileToString(dir + "/Inter-Bold.ttf", &gBold)) {
        ALOGE("no fonts in %s", fontDir);
        return false;
    }
    lv_display_set_dpi(lv_display_get_default(), static_cast<int>(160 * gScale));
    gFonts = {font(gBold, 72),       font(gBold, 32),    font(gSemiBold, 20), font(gRegular, 16),
              font(gSemiBold, 16),   font(gRegular, 13), font(gRegular, 22)};
    return gFonts.largeTitle && gFonts.key;
}

void setDark(bool dark) {
    kBackground = dark ? 0x000000 : 0xF1F3F5;
    kCard = dark ? 0x1C1C1E : 0xFFFFFF;
    kText = dark ? 0xEDEDEF : 0x191919;
    kSecondary = dark ? 0x9A9CA1 : 0x6E7177;
    kSeparator = dark ? 0x333336 : 0xE5E6E9;
    kPressed = dark ? 0x333337 : 0xE3E5E9;
    kKeyboard = dark ? 0x121214 : 0xE4E6EA;
    kKey = dark ? 0x333336 : 0xFFFFFF;
}

void onClick(lv_obj_t* obj, std::function<void()> f) {
    auto* held = new std::function<void()>(std::move(f));
    lv_obj_add_flag(obj, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(
            obj,
            [](lv_event_t* e) {
                // A copy: the function may delete the object, and itself with it.
                auto f = *static_cast<std::function<void()>*>(lv_event_get_user_data(e));
                f();
            },
            LV_EVENT_CLICKED, held);
    lv_obj_add_event_cb(
            obj,
            [](lv_event_t* e) {
                delete static_cast<std::function<void()>*>(lv_event_get_user_data(e));
            },
            LV_EVENT_DELETE, held);
}

lv_obj_t* label(lv_obj_t* parent, const std::string& text, const lv_font_t* f, uint32_t color) {
    lv_obj_t* l = lv_label_create(parent);
    lv_label_set_text(l, text.c_str());
    lv_obj_set_style_text_font(l, f, 0);
    lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
    return l;
}

lv_obj_t* paragraph(lv_obj_t* parent, const std::string& text, const lv_font_t* f,
                    uint32_t color) {
    lv_obj_t* l = label(parent, text, f ? f : gFonts.body, color);
    lv_label_set_long_mode(l, LV_LABEL_LONG_MODE_WRAP);
    lv_obj_set_width(l, LV_PCT(100));
    lv_obj_set_style_text_line_space(l, pt(3), 0);
    return l;
}

Page page(const std::string& title, const std::string& back, std::function<void()> onBack) {
    lv_obj_t* old = lv_screen_active();
    lv_obj_t* s = lv_obj_create(nullptr);
    plain(s);
    lv_obj_set_style_bg_color(s, lv_color_hex(kBackground), 0);
    lv_obj_set_style_bg_opa(s, LV_OPA_COVER, 0);
    lv_obj_set_flex_flow(s, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_hor(s, pt(20), 0);

    lv_obj_t* bar = lv_obj_create(s);
    plain(bar);
    lv_obj_set_size(bar, LV_PCT(100), pt(100));
    if (back.empty()) {
        lv_obj_align(label(bar, "HosNextGSI", gFonts.bold, kSecondary), LV_ALIGN_BOTTOM_LEFT, 0,
                     -pt(10));
    } else {
        lv_obj_t* b = lv_obj_create(bar);
        plain(b);
        lv_obj_set_size(b, pt(40), pt(40));
        lv_obj_align(b, LV_ALIGN_BOTTOM_LEFT, 0, -pt(6));
        lv_obj_set_style_radius(b, LV_RADIUS_CIRCLE, 0);
        fill(b, kCard);
        fill(b, kPressed, LV_STATE_PRESSED);
        lv_obj_set_ext_click_area(b, pt(14));
        lv_obj_center(label(b, LV_SYMBOL_LEFT, gFonts.body, kText));
        lv_obj_t* to = label(bar, back, gFonts.body, kSecondary);
        lv_obj_align_to(to, b, LV_ALIGN_OUT_RIGHT_MID, pt(12), 0);
        onClick(b, std::move(onBack));
    }

    lv_obj_t* t = label(s, title, gFonts.largeTitle, kText);
    lv_label_set_long_mode(t, LV_LABEL_LONG_MODE_WRAP);
    lv_obj_set_width(t, LV_PCT(100));
    lv_obj_set_style_pad_bottom(t, pt(18), 0);

    lv_obj_t* body = column(s, 16);
    lv_obj_set_flex_grow(body, 1);
    lv_obj_add_flag(body, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_scroll_dir(body, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(body, LV_SCROLLBAR_MODE_OFF);

    lv_obj_t* footer = column(s, 10);
    lv_obj_set_style_pad_top(footer, pt(12), 0);
    lv_obj_set_style_pad_bottom(footer, pt(32), 0);

    // Not for a screen that is only drawn anew, as after a setting has changed.
    static std::string last;
    if (title != last) {
        slideIn(t, 0);
        slideIn(body, 40);
    }
    last = title;

    lv_screen_load(s);
    // Not at once: an event of the old screen's may be running.
    if (old) lv_obj_delete_async(old);
    return {s, body, footer};
}

lv_obj_t* card(lv_obj_t* parent) {
    lv_obj_t* c = column(parent, 0);
    lv_obj_set_style_bg_color(c, lv_color_hex(kCard), 0);
    lv_obj_set_style_bg_opa(c, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(c, pt(24), 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    return c;
}

lv_obj_t* row(lv_obj_t* c, const std::string& left, const std::string& right,
              std::function<void()> onTap, uint32_t color, const std::string& detail) {
    lv_obj_t* r = lv_obj_create(c);
    plain(r);
    lv_obj_set_size(r, LV_PCT(100), pt(detail.empty() ? 54 : 66));
    lv_obj_set_style_pad_hor(r, pt(16), 0);
    if (lv_obj_get_index(r) > 0) {
        lv_obj_set_style_border_side(r, LV_BORDER_SIDE_TOP, 0);
        lv_obj_set_style_border_width(r, pt(0.5f) ? pt(0.5f) : 1, 0);
        lv_obj_set_style_border_color(r, lv_color_hex(kSeparator), 0);
    }
    lv_obj_t* rl = right.empty() ? nullptr : label(r, right, gFonts.body, kSecondary);
    if (rl) lv_obj_align(rl, LV_ALIGN_RIGHT_MID, 0, 0);
    // The left text takes what the right one leaves, and ends in dots.
    lv_obj_update_layout(r);
    lv_obj_t* l = label(r, left, gFonts.body, color);
    lv_label_set_long_mode(l, LV_LABEL_LONG_MODE_DOTS);
    lv_obj_set_size(l, lv_obj_get_content_width(r) - (rl ? lv_obj_get_width(rl) + pt(12) : 0),
                    lv_font_get_line_height(gFonts.body));
    lv_obj_align(l, LV_ALIGN_LEFT_MID, 0, detail.empty() ? 0 : -pt(9));
    if (!detail.empty()) {
        lv_obj_align(label(r, detail, gFonts.footnote, kSecondary), LV_ALIGN_LEFT_MID, 0, pt(13));
    }
    if (onTap) {
        fill(r, kPressed, LV_STATE_PRESSED);
        onClick(r, std::move(onTap));
    }
    return r;
}

lv_obj_t* button(lv_obj_t* parent, const std::string& text, std::function<void()> onTap,
                 bool filled) {
    lv_obj_t* b = lv_obj_create(parent);
    plain(b);
    lv_obj_set_size(b, LV_PCT(100), pt(50));
    lv_obj_set_style_radius(b, LV_RADIUS_CIRCLE, 0);
    fill(b, filled ? kAccent : kPressed);
    press(b);
    lv_obj_center(label(b, text, gFonts.bold, filled ? 0xFFFFFF : kAccent));
    onClick(b, std::move(onTap));
    return b;
}

lv_obj_t* tiles(lv_obj_t* parent) {
    lv_obj_t* t = lv_obj_create(parent);
    plain(t);
    lv_obj_set_size(t, LV_PCT(100), LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(t, LV_FLEX_FLOW_ROW_WRAP);
    lv_obj_set_style_pad_gap(t, pt(8), 0);
    return t;
}

lv_obj_t* tile(lv_obj_t* parent, const Tile& t, std::function<void()> onTap) {
    lv_obj_update_layout(parent);
    const int all = lv_obj_get_content_width(parent), half = (all - pt(8)) / 2;
    lv_obj_t* o = lv_obj_create(parent);
    plain(o);
    lv_obj_set_size(o, t.wide ? all : half, pt(t.wide ? 112 : 128));
    // The wide one is what the menu is for: filled with its colour.
    const uint32_t ink = t.wide ? 0xFFFFFF : kText;
    fill(o, t.wide ? t.color : kCard);
    lv_obj_set_style_radius(o, pt(24), 0);
    lv_obj_set_style_pad_all(o, pt(16), 0);
    press(o);
    lv_obj_t* badge = lv_obj_create(o);
    plain(badge);
    lv_obj_set_size(badge, pt(36), pt(36));
    lv_obj_set_style_radius(badge, LV_RADIUS_CIRCLE, 0);
    fill(badge, t.wide ? 0xFFFFFF : t.color);
    // The symbols are of the font that carries them.
    lv_obj_center(label(badge, t.symbol, gFonts.body, t.wide ? t.color : 0xFFFFFF));
    const int width = (t.wide ? all : half) - pt(32);
    auto line = [&](const std::string& text, const lv_font_t* f, uint32_t color, int up) {
        lv_obj_t* l = label(o, text, f, color);
        lv_label_set_long_mode(l, LV_LABEL_LONG_MODE_DOTS);
        lv_obj_set_size(l, width, lv_font_get_line_height(f));
        lv_obj_align(l, LV_ALIGN_BOTTOM_LEFT, 0, -up);
        return l;
    };
    const int below = lv_font_get_line_height(gFonts.footnote);
    line(t.title, gFonts.bold, ink, t.detail.empty() ? 0 : below);
    lv_obj_t* detail =
            line(t.detail, gFonts.footnote, t.wide ? 0xDDE6FF : kSecondary, 0);
    if (t.detail.empty()) lv_obj_add_flag(detail, LV_OBJ_FLAG_HIDDEN);
    onClick(o, std::move(onTap));
    return o;
}

void confirm(const std::string& title, const std::string& message, const std::string& action,
             std::function<void()> onYes, bool danger) {
    lv_obj_t* dim;
    lv_obj_t* box = panel(lv_screen_active(), &dim);
    lv_obj_set_pos(dim, -pt(20), 0);  // over the page's margin
    paragraph(box, title, gFonts.title, kText);
    paragraph(box, message, gFonts.body, kText);
    lv_obj_t* yes = button(box, action, [dim, onYes] {
        lv_obj_delete_async(dim);
        onYes();
    });
    if (danger) lv_obj_set_style_bg_color(yes, lv_color_hex(kDanger), 0);
    button(box, "Cancel", [dim] { lv_obj_delete_async(dim); }, false);
}

void sheet(const std::string& title, const std::vector<Choice>& choices) {
    static lv_obj_t* open = nullptr;
    if (open) {
        lv_obj_delete_async(open);
        open = nullptr;
        return;
    }
    lv_obj_t* box = panel(lv_layer_top(), &open);
    paragraph(box, title, gFonts.title, kText);
    lv_obj_t* list = card(box);
    for (const auto& c : choices) {
        row(list, c.label, "", [chosen = c.chosen] {
            sheet("", {});
            chosen();
        });
    }
    button(box, "Cancel", [] { sheet("", {}); }, false);
}

}  // namespace ui
