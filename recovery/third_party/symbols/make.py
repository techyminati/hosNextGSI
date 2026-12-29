#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Makes Symbols.ttf, the recovery's icons: a few of Google's Material Symbols Rounded.

    pip install fonttools
    python3 make.py MaterialSymbolsRounded[FILL,GRAD,opsz,wght].ttf Symbols.ttf

The font comes from https://github.com/google/material-design-icons (variablefont/, Apache-2.0).
LVGL's own symbols (LV_SYMBOL_*) keep their numbers, so its keyboard has these shapes too.
"""
import sys

from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.pens.transformPen import TransformPen
from fontTools.subset import Options, Subsetter
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

LINES = {  # outlined: number -> name; the last two are ui.h's
    0xF00C: "check", 0xF00D: "close", 0xF053: "arrow_back", 0xF054: "chevron_right",
    0xF071: "error", 0xF11C: "keyboard_hide", 0xF1EB: "wifi", 0xF55A: "backspace",
    0xF8A2: "keyboard_return", 0xF70A: "mobile", 0xF70B: "computer",
}
FILLED = {  # the icons of ui.h
    0xF700: "play_arrow", 0xF701: "download", 0xF702: "database", 0xF703: "restart_alt",
    0xF704: "light_mode", 0xF705: "code", 0xF706: "article", 0xF707: "verified_user",
    0xF708: "power_settings_new", 0xF709: "info", 0xF70C: "lock", 0xF70D: "wifi", 0xF70E: "deployed_code", 0xF70F: "memory",
    0xF710: "developer_board", 0xF711: "folder_zip", 0xF712: "check_circle", 0xF713: "cancel",
    0xF714: "error", 0xF715: "view_in_ar", 0xF716: "layers",
}
# From the baseline to the middle of Inter's line, and so of its capitals, in parts of the em.
MIDDLE = 0.3635


def outlines(source, wanted, fill, weight):
    font = instantiateVariableFont(
        TTFont(source), {"FILL": fill, "GRAD": 0, "opsz": 24, "wght": weight})
    options = Options()
    options.glyph_names = True
    options.layout_features = []
    subsetter = Subsetter(options)
    subsetter.populate(glyphs=list(set(wanted.values())))
    subsetter.subset(font)
    return font


def main(source, target):
    font = outlines(source, FILLED, 1, 500)
    lines = outlines(source, LINES, 0, 500)
    em = font["head"].unitsPerEm
    glyphs, metrics, numbers = {".notdef": TTGlyphPen(None).glyph()}, {".notdef": (em, 0)}, {}
    for one, wanted in ((lines, LINES), (font, FILLED)):
        shapes = one.getGlyphSet()
        for number, name in wanted.items():
            pen = TTGlyphPen(None)
            shapes[name].draw(TransformPen(pen, (1, 0, 0, 1, 0, round((MIDDLE - 0.5) * em))))
            new = "u%04X" % number
            glyphs[new], numbers[number] = pen.glyph(), new
            metrics[new] = (em, 0)

    from fontTools.fontBuilder import FontBuilder
    b = FontBuilder(em, isTTF=True)
    b.setupGlyphOrder(list(glyphs))
    b.setupCharacterMap(numbers)
    b.setupGlyf(glyphs)
    b.setupHorizontalMetrics({n: (w, b.font["glyf"][n].xMin if b.font["glyf"][n].numberOfContours
                                  else 0) for n, (w, _) in metrics.items()})
    # Inter's line, so that both are scaled and placed alike.
    b.setupHorizontalHeader(ascent=round(em * 1984 / 2048), descent=-round(em * 494 / 2048))
    b.setupNameTable({"familyName": "HosNextGSI Symbols", "styleName": "Regular",
                      "copyright": "Material Symbols, Google LLC, Apache-2.0; subset"})
    b.setupOS2()
    b.setupPost()
    b.save(target)


main(*sys.argv[1:])
