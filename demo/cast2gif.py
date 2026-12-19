#!/usr/bin/env python3
"""Render an asciinema v2 recording to an animated GIF and PNG stills.

Replays the real recorded terminal output through the pyte terminal emulator
and draws each frame with Pillow. Nothing is staged: frames are exactly what
the terminal showed.

  python3 demo/cast2gif.py demo/nightjar-demo.cast docs/demo.gif \
      --stills docs/img --still-at 12.5 30 61.2 --speed 1.6 --rows 46
"""
import argparse
import json

import pyte
from PIL import Image, ImageDraw, ImageFont

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
BG = (13, 17, 23)
FG = (201, 209, 217)
PALETTE = {  # GitHub-dark-ish ANSI colours
    "black": (72, 79, 88), "red": (255, 123, 114), "green": (63, 185, 80), "brown": (210, 153, 34),
    "yellow": (210, 153, 34), "blue": (88, 166, 255), "magenta": (188, 140, 255), "cyan": (57, 197, 207),
    "white": (177, 186, 196), "default": FG,
    "brightblack": (110, 118, 129), "brightred": (255, 161, 152), "brightgreen": (86, 211, 100),
    "brightyellow": (227, 179, 65), "brightblue": (121, 192, 255), "brightmagenta": (210, 168, 255),
    "brightcyan": (86, 212, 221), "brightwhite": (240, 246, 252),
}


def colour(c, default):
    if c == "default":
        return default
    if c in PALETTE:
        return PALETTE[c]
    if isinstance(c, str) and len(c) == 6:
        try:
            return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))
        except ValueError:
            pass
    return default


class Renderer:
    def __init__(self, cols, rows, size=15):
        self.font = ImageFont.truetype(FONT, size)
        self.bold = ImageFont.truetype(FONT_B, size)
        box = self.font.getbbox("M")
        self.cw = self.font.getlength("M")
        self.ch = int(size * 1.35)
        self.pad = 18
        self.bar = 30
        self.cols, self.rows = cols, rows
        self.w = int(self.cw * cols + 2 * self.pad)
        self.h = self.ch * rows + 2 * self.pad + self.bar

    def draw(self, screen):
        img = Image.new("RGB", (self.w, self.h), BG)
        d = ImageDraw.Draw(img)
        d.rectangle([0, 0, self.w, self.bar], fill=(22, 27, 34))
        for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            d.ellipse([14 + i * 20, 10, 26 + i * 20, 22], fill=c)
        d.text((self.w / 2 - 110, 7), "root@lab: nightjar demo", font=self.font, fill=(139, 148, 158))
        for y in range(self.rows):
            line = screen.buffer[y]
            for x in range(self.cols):
                ch = line[x]
                if ch.data in (" ", "") and ch.bg == "default" and not ch.reverse:
                    continue
                fg, bg = colour(ch.fg, FG), colour(ch.bg, BG)
                if ch.bold and ch.fg in PALETTE and not ch.fg.startswith("bright") and ch.fg != "default":
                    fg = PALETTE.get("bright" + ch.fg, fg)
                if ch.reverse:
                    fg, bg = bg, fg
                px, py = self.pad + x * self.cw, self.bar + self.pad + y * self.ch
                if bg != BG:
                    d.rectangle([px, py, px + self.cw, py + self.ch], fill=bg)
                if ch.data.strip():
                    d.text((px, py), ch.data, font=self.bold if ch.bold else self.font, fill=fg)
        return img


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cast")
    ap.add_argument("gif")
    ap.add_argument("--rows", type=int, default=0, help="terminal rows (default: from the cast)")
    ap.add_argument("--speed", type=float, default=1.0)
    ap.add_argument("--fps", type=float, default=8)
    ap.add_argument("--max-idle", type=float, default=2.0, help="cap pauses at this many seconds")
    ap.add_argument("--stills", default="")
    ap.add_argument("--still-at", type=float, nargs="*", default=[])
    ap.add_argument("--still-before", nargs="*", default=[],
                    help="take a still just before the first output containing each of these texts")
    ap.add_argument("--hold-end", type=float, default=6.0)
    a = ap.parse_args()

    with open(a.cast, encoding="utf-8") as f:
        header = json.loads(f.readline())
        events = [json.loads(l) for l in f if l.strip()]
    cols, rows = header["width"], a.rows or header["height"]
    screen = pyte.Screen(cols, rows)
    stream = pyte.ByteStream(screen)
    r = Renderer(cols, rows)

    # Compress idle time, then apply speed.
    t, last, timeline = 0.0, 0.0, []
    for ts, kind, data in events:
        if kind != "o":
            continue
        t += min(ts - last, a.max_idle)
        last = ts
        timeline.append((t / a.speed, data, ts))

    frames, durations = [], []
    step = 1.0 / a.fps
    for txt in a.still_before:
        a.still_at.append(next((ts for _, data, ts in timeline if txt in data), float("inf")))
    stills = sorted(a.still_at)
    i, now, end = 0, 0.0, timeline[-1][0] if timeline else 0
    prev = None
    while now <= end + step:
        while i < len(timeline) and timeline[i][0] <= now:
            # --still-at is in the recording's own time: take the still just
            # before the first output written after that moment.
            while stills and timeline[i][2] >= stills[0]:
                r.draw(screen).save(f"{a.stills}/demo-{len(a.still_at) - len(stills) + 1:02d}.png")
                stills.pop(0)
            stream.feed(timeline[i][1].encode("utf-8", "replace"))
            i += 1
        img = r.draw(screen)
        key = img.tobytes()
        if prev is not None and key == prev:
            durations[-1] += int(step * 1000)
        else:
            frames.append(img.quantize(colors=64, dither=Image.Dither.NONE))
            durations.append(int(step * 1000))
            prev = key
        now += step
    durations[-1] += int(a.hold_end * 1000)
    if a.stills:
        r.draw(screen).save(f"{a.stills}/demo-final.png")
    frames[0].save(a.gif, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print(f"{len(frames)} frames, {sum(durations) / 1000:.1f}s -> {a.gif}")


if __name__ == "__main__":
    main()
