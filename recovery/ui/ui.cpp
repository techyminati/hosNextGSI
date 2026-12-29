// SPDX-License-Identifier: GPL-3.0-or-later
#include "ui.h"

#include <stdint.h>

#include <algorithm>

#include <android-base/file.h>
#include <log/log.h>

namespace ui {
namespace {

float gScale = 1;
Fonts gFonts;
std::string gRegular, gSemiBold, gBold, gSymbols;  // the font files, which tiny_ttf reads in place

lv_font_t* font(const std::string& data, float points) {
    lv_font_t* f = lv_tiny_ttf_create_data(data.data(), data.size(), pt(points));
    lv_font_t* symbols = lv_tiny_ttf_create_data(gSymbols.data(), gSymbols.size(), pt(points));
    if (symbols) symbols->fallback = &lv_font_montserrat_48;
    if (f) f->fallback = symbols ? symbols : &lv_font_montserrat_48;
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

// The screen's own background.
void sky(lv_obj_t* o) {
    fill(o, kSky);
    lv_obj_set_style_bg_grad_color(o, lv_color_hex(kBackground), 0);
    lv_obj_set_style_bg_grad_dir(o, LV_GRAD_DIR_VER, 0);
    lv_obj_set_style_bg_grad_stop(o, 118, 0);  // of 255
}

// The line between a card's rows begins where their text does.
void divide(lv_obj_t* card, int inset) {
    if (lv_obj_get_child_count(card) == 0) return;
    lv_obj_t* line = lv_obj_create(card);
    plain(line);
    lv_obj_set_size(line, LV_PCT(100), pt(0.5f) ? pt(0.5f) : 1);
    lv_obj_set_style_pad_left(line, inset, 0);
    lv_obj_set_style_pad_right(line, pt(16), 0);
    lv_obj_t* ink = lv_obj_create(line);
    plain(ink);
    lv_obj_set_size(ink, LV_PCT(100), LV_PCT(100));
    fill(ink, kSeparator);
}

// A label of one line that ends in dots, `width` wide.
lv_obj_t* line(lv_obj_t* parent, const std::string& text, const lv_font_t* f, uint32_t color,
               int width) {
    lv_obj_t* l = label(parent, text, f, color);
    lv_label_set_long_mode(l, LV_LABEL_LONG_MODE_DOTS);
    lv_obj_set_size(l, width, lv_font_get_line_height(f));
    return l;
}

lv_obj_t* centred(lv_obj_t* paragraph) {
    lv_obj_set_style_text_align(paragraph, LV_TEXT_ALIGN_CENTER, 0);
    return paragraph;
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
    lv_obj_set_style_bg_opa(d, LV_OPA_40, 0);
    lv_obj_t* box = column(d, 10);
    lv_obj_set_width(box, lv_display_get_horizontal_resolution(nullptr) - pt(32));
    lv_obj_align(box, LV_ALIGN_BOTTOM_MID, 0, -pt(24));
    fill(box, kCard);
    lv_obj_set_style_radius(box, pt(32), 0);
    lv_obj_set_style_pad_hor(box, pt(20), 0);
    lv_obj_set_style_pad_top(box, pt(22), 0);
    lv_obj_set_style_pad_bottom(box, pt(12), 0);
    *dim = d;
    return box;
}

// The answers of a panel: words side by side, with a line between them.
lv_obj_t* answers(lv_obj_t* box) {
    lv_obj_t* r = lv_obj_create(box);
    plain(r);
    lv_obj_set_size(r, LV_PCT(100), pt(44));
    lv_obj_set_flex_flow(r, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(r, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    return r;
}

void answer(lv_obj_t* row, const std::string& text, uint32_t color, std::function<void()> onTap) {
    if (lv_obj_get_child_count(row) > 0) {
        lv_obj_t* line = lv_obj_create(row);
        plain(line);
        lv_obj_set_size(line, pt(0.5f) ? pt(0.5f) : 1, pt(22));
        fill(line, kTrack);
    }
    lv_obj_t* b = lv_obj_create(row);
    plain(b);
    lv_obj_set_flex_grow(b, 1);
    lv_obj_set_height(b, LV_PCT(100));
    lv_obj_set_style_radius(b, LV_RADIUS_CIRCLE, 0);
    fill(b, kPressed, LV_STATE_PRESSED);
    lv_obj_center(label(b, text, gFonts.bold, color));
    onClick(b, std::move(onTap));
}

// The ring's colour at `at` of 360 degrees, the same at both ends.
lv_color_t light(int at) {
    static constexpr uint32_t kStops[] = {0x0A59F7, 0x2FB5F2, 0x6BE0E6, 0x7C6CF8, 0x0A59F7};
    const int part = std::min(at / 90, 3);
    return lv_color_mix(lv_color_hex(kStops[part + 1]), lv_color_hex(kStops[part]),
                        static_cast<uint8_t>((at - part * 90) * 255 / 90));
}

void drawRing(lv_event_t* e) {
    lv_obj_t* o = lv_event_get_target_obj(e);
    const int value = static_cast<int>(reinterpret_cast<intptr_t>(lv_obj_get_user_data(o)));
    lv_area_t a;
    lv_obj_get_coords(o, &a);
    const int size = lv_area_get_width(&a), halo = size / 14;
    lv_draw_arc_dsc_t d;
    lv_draw_arc_dsc_init(&d);
    d.center = {(a.x1 + a.x2) / 2, (a.y1 + a.y2) / 2};
    auto draw = [&](int from, int to, lv_color_t color) {
        d.start_angle = (from + 270) % 360;
        d.end_angle = d.start_angle + (to - from);
        d.color = color;
        lv_draw_arc(lv_event_get_layer(e), &d);
    };
    // A shimmer on both sides, then the ring's bed, then the light.
    d.radius = static_cast<uint16_t>(size / 2);
    d.width = halo * 3;
    d.opa = LV_OPA_10;
    draw(0, 360, lv_color_hex(kAccent));
    d.radius = static_cast<uint16_t>(size / 2 - halo);
    d.width = halo;
    d.opa = LV_OPA_COVER;
    draw(0, 360, lv_color_hex(kTrack));
    const int end = value * 360 / 1000;
    if (end <= 0) return;
    constexpr int kStep = 3;
    for (int at = 0; at < end; at += kStep) {
        // Rounded where it begins and ends; the parts lie over each other, or seams would show.
        const int to = std::min(at + kStep, end);
        d.rounded = end < 360 && (at == 0 || to == end);
        draw(at, end == 360 || to < end ? to + 1 : to, light(at));
    }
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
        !android::base::ReadFileToString(dir + "/Inter-Bold.ttf", &gBold) ||
        !android::base::ReadFileToString(dir + "/Symbols.ttf", &gSymbols)) {
        ALOGE("no fonts in %s", fontDir);
        return false;
    }
    lv_display_set_dpi(lv_display_get_default(), static_cast<int>(160 * gScale));
    gFonts = {font(gBold, 42),     font(gBold, 30),    font(gBold, 20),    font(gRegular, 16),
              font(gSemiBold, 16), font(gRegular, 13), font(gRegular, 22), font(gRegular, 20)};
    return gFonts.largeTitle && gFonts.key;
}

void setDark(bool dark) {
    kSky = dark ? 0x0D2149 : 0xD3E4FF;
    kBackground = dark ? 0x000000 : 0xF1F3F5;
    kCard = dark ? 0x202224 : 0xFFFFFF;
    kText = dark ? 0xE5E5E5 : 0x191919;
    kSecondary = dark ? 0x9A9DA3 : 0x666A70;
    kSeparator = dark ? 0x34363A : 0xE7E8EA;
    kPressed = dark ? 0x35383C : 0xE5E8EC;
    kTrack = dark ? 0x3A3D42 : 0xD9DDE3;
    kKeyboard = dark ? 0x121214 : 0xE4E6EA;
    kKey = dark ? 0x333336 : 0xFFFFFF;
    kAccent = dark ? 0x317AF7 : 0x0A59F7;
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

void background(lv_obj_t* screen) {
    sky(screen);
}

Page page(const std::string& title, const std::string& back, std::function<void()> onBack) {
    lv_obj_t* old = lv_screen_active();
    lv_obj_t* s = lv_obj_create(nullptr);
    plain(s);
    sky(s);
    lv_obj_set_flex_flow(s, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_hor(s, pt(kMargin), 0);

    lv_obj_t* bar = lv_obj_create(s);
    plain(bar);
    lv_obj_t* t;
    if (back.empty()) {
        lv_obj_set_size(bar, LV_PCT(100), pt(title.empty() ? 60 : 126));
        t = line(bar, title, gFonts.largeTitle, kText, LV_PCT(100));
        lv_obj_align(t, LV_ALIGN_BOTTOM_LEFT, pt(8), -pt(18));
    } else {
        lv_obj_set_size(bar, LV_PCT(100), pt(112));
        lv_obj_t* b = lv_obj_create(bar);
        plain(b);
        lv_obj_set_size(b, pt(40), pt(40));
        lv_obj_align(b, LV_ALIGN_BOTTOM_LEFT, 0, -pt(14));
        lv_obj_set_style_radius(b, LV_RADIUS_CIRCLE, 0);
        fill(b, kCard);
        fill(b, kPressed, LV_STATE_PRESSED);
        lv_obj_set_ext_click_area(b, pt(12));
        lv_obj_center(label(b, LV_SYMBOL_LEFT, gFonts.icon, kText));
        onClick(b, std::move(onBack));
        t = line(bar, title, gFonts.title, kText,
                 lv_display_get_horizontal_resolution(nullptr) - pt(2 * kMargin + 52));
        lv_obj_align_to(t, b, LV_ALIGN_OUT_RIGHT_MID, pt(12), 0);
    }

    lv_obj_t* body = column(s, 12);
    lv_obj_set_flex_grow(body, 1);
    lv_obj_add_flag(body, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_scroll_dir(body, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(body, LV_SCROLLBAR_MODE_OFF);
    lv_obj_set_style_pad_bottom(body, pt(28), 0);

    // Takes no room until it has a button: the body goes down to the screen's edge.
    lv_obj_t* footer = column(s, 12);
    lv_obj_add_flag(footer, LV_OBJ_FLAG_HIDDEN);
    lv_obj_set_style_pad_top(footer, pt(12), 0);
    lv_obj_set_style_pad_hor(footer, pt(8), 0);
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

lv_obj_t* caption(lv_obj_t* parent, const std::string& text) {
    lv_obj_t* l = paragraph(parent, text, gFonts.footnote);
    lv_obj_set_style_pad_left(l, pt(12), 0);
    lv_obj_set_style_pad_top(l, pt(6), 0);
    return l;
}

lv_obj_t* card(lv_obj_t* parent) {
    lv_obj_t* c = column(parent, 0);
    fill(c, kCard);
    lv_obj_set_style_radius(c, pt(20), 0);
    lv_obj_set_style_clip_corner(c, true, 0);
    return c;
}

lv_obj_t* row(lv_obj_t* c, const std::string& left, const std::string& right,
              std::function<void()> onTap, uint32_t color, const std::string& detail) {
    divide(c, pt(16));
    lv_obj_t* r = lv_obj_create(c);
    plain(r);
    lv_obj_set_size(r, LV_PCT(100), pt(detail.empty() ? 54 : 66));
    lv_obj_set_style_pad_hor(r, pt(16), 0);
    lv_obj_t* rl = right.empty() ? nullptr : label(r, right, gFonts.body, kSecondary);
    if (rl) lv_obj_align(rl, LV_ALIGN_RIGHT_MID, 0, 0);
    // The left text takes what the right one leaves.
    lv_obj_update_layout(r);
    const int width = lv_obj_get_content_width(r);
    lv_obj_align(line(r, left, gFonts.body, color,
                      width - (rl ? lv_obj_get_width(rl) + pt(12) : 0)),
                 LV_ALIGN_LEFT_MID, 0, detail.empty() ? 0 : -pt(10));
    if (!detail.empty()) {
        lv_obj_align(line(r, detail, gFonts.footnote, kSecondary, width - pt(28)),
                     LV_ALIGN_LEFT_MID, 0, pt(12));
    }
    if (onTap) {
        fill(r, kPressed, LV_STATE_PRESSED);
        onClick(r, std::move(onTap));
    }
    return r;
}

lv_obj_t* item(lv_obj_t* c, const Item& i, std::function<void()> onTap) {
    const int text = pt(16 + 32 + 14);  // where the words begin
    divide(c, text);
    lv_obj_t* r = lv_obj_create(c);
    plain(r);
    lv_obj_set_size(r, LV_PCT(100), pt(i.detail.empty() ? 56 : 68));
    lv_obj_set_style_pad_hor(r, pt(16), 0);
    lv_obj_update_layout(r);
    const int width = lv_obj_get_content_width(r), chevron = onTap ? pt(20) : 0;
    const int words = width - (text - pt(16)) - chevron;
    // The value has what the title leaves, as it may change later.
    lv_point_t size;
    lv_text_get_size(&size, i.title.c_str(), gFonts.body, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
    const int title = i.value.empty() ? words
                                      : std::min<int>(size.x + pt(2), words * 3 / 4);
    lv_obj_t* value = line(r, i.value, gFonts.body, kSecondary, words - title);
    lv_obj_set_style_text_align(value, LV_TEXT_ALIGN_RIGHT, 0);
    lv_obj_align(value, LV_ALIGN_RIGHT_MID, -chevron, 0);
    if (onTap) lv_obj_align(label(r, LV_SYMBOL_RIGHT, gFonts.body, kSecondary), LV_ALIGN_RIGHT_MID,
                            pt(4), 0);

    lv_obj_t* badge = lv_obj_create(r);
    plain(badge);
    lv_obj_set_size(badge, pt(32), pt(32));
    lv_obj_align(badge, LV_ALIGN_LEFT_MID, 0, 0);
    lv_obj_set_style_radius(badge, pt(10), 0);
    fill(badge, i.color);
    lv_obj_center(label(badge, i.icon, gFonts.icon, 0xFFFFFF));

    lv_obj_align(line(r, i.title, gFonts.body, kText, title), LV_ALIGN_LEFT_MID, text - pt(16),
                 i.detail.empty() ? 0 : -pt(10));
    if (!i.detail.empty()) {
        lv_obj_align(line(r, i.detail, gFonts.footnote, kSecondary, words), LV_ALIGN_LEFT_MID,
                     text - pt(16), pt(12));
    }
    if (onTap) {
        fill(r, kPressed, LV_STATE_PRESSED);
        onClick(r, std::move(onTap));
    }
    return r;
}

lv_obj_t* toggle(lv_obj_t* c, const std::string& left, bool on, std::function<void()> onTap,
                 const std::string& detail) {
    lv_obj_t* r = row(c, left, "", std::move(onTap), kText, detail);
    lv_obj_t* s = lv_obj_create(r);
    plain(s);
    lv_obj_remove_flag(s, LV_OBJ_FLAG_CLICKABLE);  // the row is
    lv_obj_set_size(s, pt(44), pt(24));
    lv_obj_align(s, LV_ALIGN_RIGHT_MID, 0, 0);
    lv_obj_set_style_radius(s, LV_RADIUS_CIRCLE, 0);
    fill(s, on ? kAccent : kTrack);
    lv_obj_t* knob = lv_obj_create(s);
    plain(knob);
    lv_obj_remove_flag(knob, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_size(knob, pt(20), pt(20));
    lv_obj_align(knob, on ? LV_ALIGN_RIGHT_MID : LV_ALIGN_LEFT_MID, on ? -pt(2) : pt(2), 0);
    lv_obj_set_style_radius(knob, LV_RADIUS_CIRCLE, 0);
    fill(knob, 0xFFFFFF);
    lv_obj_move_to_index(s, 0);
    return r;
}

lv_obj_t* button(lv_obj_t* parent, const std::string& text, std::function<void()> onTap,
                 bool filled) {
    lv_obj_remove_flag(parent, LV_OBJ_FLAG_HIDDEN);  // a page's footer
    lv_obj_t* b = lv_obj_create(parent);
    plain(b);
    lv_obj_set_size(b, LV_PCT(100), pt(48));
    lv_obj_set_style_radius(b, LV_RADIUS_CIRCLE, 0);
    fill(b, filled ? kAccent : kPressed);
    press(b);
    lv_obj_center(label(b, text, gFonts.bold, filled ? 0xFFFFFF : kAccent));
    onClick(b, std::move(onTap));
    return b;
}

lv_obj_t* hero(lv_obj_t* parent, const char* icon, const std::string& title,
               const std::string& detail, const std::string& action, std::function<void()> onTap) {
    lv_obj_t* o = lv_obj_create(parent);
    plain(o);
    lv_obj_set_size(o, LV_PCT(100), pt(136));
    lv_obj_set_style_radius(o, pt(24), 0);
    lv_obj_set_style_pad_all(o, pt(20), 0);
    fill(o, 0x0A59F7);
    lv_obj_set_style_bg_grad_color(o, lv_color_hex(0x4FB4FF), 0);
    lv_obj_set_style_bg_grad_dir(o, LV_GRAD_DIR_HOR, 0);
    press(o);
    lv_obj_update_layout(o);
    const int width = lv_obj_get_content_width(o) - pt(56);
    lv_obj_t* badge = lv_obj_create(o);
    plain(badge);
    lv_obj_set_size(badge, pt(44), pt(44));
    lv_obj_align(badge, LV_ALIGN_TOP_RIGHT, 0, 0);
    lv_obj_set_style_radius(badge, pt(14), 0);
    lv_obj_set_style_bg_color(badge, lv_color_white(), 0);
    lv_obj_set_style_bg_opa(badge, LV_OPA_20, 0);
    lv_obj_center(label(badge, icon, gFonts.key, 0xFFFFFF));
    lv_obj_align(line(o, title, gFonts.title, 0xFFFFFF, width), LV_ALIGN_TOP_LEFT, 0, 0);
    lv_obj_align(line(o, detail, gFonts.footnote, 0xDCEBFF, width), LV_ALIGN_TOP_LEFT, 0, pt(28));
    lv_obj_t* pill = lv_obj_create(o);
    plain(pill);
    lv_obj_remove_flag(pill, LV_OBJ_FLAG_CLICKABLE);  // all of the card is
    lv_obj_set_size(pill, pt(96), pt(34));
    lv_obj_align(pill, LV_ALIGN_BOTTOM_LEFT, 0, 0);
    lv_obj_set_style_radius(pill, LV_RADIUS_CIRCLE, 0);
    fill(pill, 0xFFFFFF);
    lv_obj_center(label(pill, action, gFonts.bold, 0x0A59F7));
    onClick(o, std::move(onTap));
    return o;
}

lv_obj_t* ring(lv_obj_t* parent, float points, int value) {
    lv_obj_t* o = lv_obj_create(parent);
    plain(o);
    lv_obj_set_size(o, pt(points), pt(points));
    lv_obj_set_user_data(o, reinterpret_cast<void*>(static_cast<intptr_t>(value)));
    lv_obj_add_event_cb(o, drawRing, LV_EVENT_DRAW_MAIN, nullptr);
    return o;
}

void setRing(lv_obj_t* o, int value) {
    void* const v = reinterpret_cast<void*>(static_cast<intptr_t>(value));
    if (lv_obj_get_user_data(o) == v) return;
    lv_obj_set_user_data(o, v);
    lv_obj_invalidate(o);
}

void confirm(const std::string& title, const std::string& message, const std::string& action,
             std::function<void()> onYes, bool danger) {
    lv_obj_t* dim;
    lv_obj_t* box = panel(lv_screen_active(), &dim);
    lv_obj_set_pos(dim, -pt(kMargin), 0);  // over the page's margin
    centred(paragraph(box, title, gFonts.title, kText));
    centred(paragraph(box, message, gFonts.body, kText));
    lv_obj_t* a = answers(box);
    if (action != "OK") {
        answer(a, "Cancel", kAccent, [dim] { lv_obj_delete_async(dim); });
    }
    answer(a, action, danger ? kDanger : kAccent, [dim, onYes] {
        lv_obj_delete_async(dim);
        onYes();
    });
}

void sheet(const std::string& title, const std::vector<Choice>& choices) {
    static lv_obj_t* open = nullptr;
    if (open) {
        lv_obj_delete_async(open);
        open = nullptr;
        return;
    }
    lv_obj_t* box = panel(lv_layer_top(), &open);
    lv_obj_set_style_pad_hor(box, pt(8), 0);  // the rows have a margin of their own
    centred(paragraph(box, title, gFonts.title, kText));
    lv_obj_t* list = card(box);
    for (const auto& c : choices) {
        lv_obj_t* r = row(list, c.label, c.current ? LV_SYMBOL_OK : "", [chosen = c.chosen] {
            sheet("", {});
            chosen();
        }, c.current ? kAccent : kText);
        if (c.current) {
            lv_obj_set_style_text_color(lv_obj_get_child(r, 0), lv_color_hex(kAccent), 0);
        }
    }
    answer(answers(box), "Cancel", kAccent, [] { sheet("", {}); });
}

}  // namespace ui
