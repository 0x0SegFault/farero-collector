#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Render the store icon (512x512) and feature graphic (1024x500) from the app's own
lighthouse geometry (the 108-unit canvas of res/drawable/ic_farero_foreground.xml), so the
store art always matches the app. Needs Pillow. Run from the repository root:

    python3 scripts/store_art.py
"""
import pathlib

from PIL import Image, ImageDraw, ImageFont

OUT = pathlib.Path("fastlane/metadata/android/en-US/images")
NIGHT, SEA = (11, 32, 56), (19, 48, 79)
BEAM, BAND, TOWER, STONE, LANTERN = (255, 214, 107), (215, 38, 61), (245, 245, 240), (91, 102, 112), (43, 58, 74)
SS = 4  # supersampling factor for smooth edges

TOWER_SHAPES = [  # (colour, polygon in the 108-unit canvas), drawn in this order
    (STONE, [(42, 80), (66, 80), (66, 86), (42, 86)]),
    (TOWER, [(48, 80), (51, 41), (57, 41), (60, 80)]),
    (BAND, [(49.9, 54), (58.1, 54), (58.35, 60), (49.65, 60)]),
    (BAND, [(49.2, 67), (58.8, 67), (59, 73), (49, 73)]),
    (STONE, [(48.5, 41), (59.5, 41), (59.5, 43.5), (48.5, 43.5)]),
    (LANTERN, [(50, 31), (58, 31), (58, 41), (50, 41)]),
    (BAND, [(48.5, 31), (54, 24), (59.5, 31)]),
]


def lighthouse(img: Image.Image, ox: float, oy: float, scale: float) -> None:
    """Draw beams, tower and light onto [img] (RGBA) with the canvas origin at ox, oy."""
    p = lambda x, y: (ox + x * scale, oy + y * scale)
    w, h = img.size
    # Beams: a bright-to-clear gradient, clipped to each wedge.
    for tip in (22, 86):
        mask = Image.new("L", (w, h), 0)
        ImageDraw.Draw(mask).polygon([p(54, 35), p(tip, 22), p(tip, 48)], fill=255)
        grad = Image.new("L", (w, h), 0)
        x0, x1 = p(54, 0)[0], p(tip, 0)[0]
        gd = ImageDraw.Draw(grad)
        for x in range(int(min(x0, x1)), int(max(x0, x1)) + 1):
            t = abs(x - x0) / max(1.0, abs(x1 - x0))
            gd.line([(x, 0), (x, h)], fill=int(242 * (1 - t)))
        alpha = Image.composite(grad, Image.new("L", (w, h), 0), mask)
        layer = Image.new("RGBA", (w, h), BEAM + (0,))
        layer.putalpha(alpha)
        img.alpha_composite(layer)
    d = ImageDraw.Draw(img)
    for colour, poly in TOWER_SHAPES:
        d.polygon([p(x, y) for x, y in poly], fill=colour)
    cx, cy = p(54, 36)
    r = 3 * scale
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=(255, 194, 75))


def icon() -> None:
    size = 512 * SS
    img = Image.new("RGBA", (size, size), NIGHT + (255,))
    s = size / 108
    ImageDraw.Draw(img).rectangle([0, 72 * s, size, size], fill=SEA)
    lighthouse(img, 0, 0, s)
    img.resize((512, 512), Image.LANCZOS).save(OUT / "icon.png")


def feature_graphic() -> None:
    w, h = 1024 * SS, 500 * SS
    img = Image.new("RGBA", (w, h), NIGHT + (255,))
    ImageDraw.Draw(img).rectangle([0, int(h * 0.72), w, h], fill=SEA)
    s = (h * 0.95) / 108
    lighthouse(img, w * 0.06, h * 0.02, s)
    d = ImageDraw.Draw(img)
    bold = ImageFont.truetype("/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf", 120 * SS)
    small = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 26 * SS)
    x = w * 0.50
    # Wide letter spacing, as in the opening animation.
    cx = x
    for ch in "FARERO":
        d.text((cx, h * 0.24), ch, font=bold, fill=(255, 255, 255))
        cx += d.textlength(ch, font=bold) + 26 * SS
    d.text((x + 4 * SS, h * 0.60), "FORENSIC ANDROID RULE ENGINE", font=small, fill=BEAM)
    d.text((x + 4 * SS, h * 0.67), "& REMOTE OBSERVABILITY", font=small, fill=BEAM)
    img.convert("RGB").resize((1024, 500), Image.LANCZOS).save(OUT / "featureGraphic.png")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    icon()
    feature_graphic()
    print("wrote", OUT / "icon.png", "and", OUT / "featureGraphic.png")
