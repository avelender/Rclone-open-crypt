#!/usr/bin/env python3
"""Generate a simple 32x32 padlock icon for Rclone Open Crypt."""

from __future__ import annotations

import struct
from pathlib import Path

SIZE = 32
OUT = Path(__file__).resolve().parent.parent / "cmd" / "rclone-open-crypt" / "app.ico"

BG = (31, 78, 121, 255)      # dark blue
WHITE = (245, 248, 252, 255)
DARK = (20, 45, 70, 255)


def rounded_rect(img, x0, y0, x1, y1, radius, color):
    for y in range(y0, y1 + 1):
        for x in range(x0, x1 + 1):
            cx = min(max(x, x0 + radius), x1 - radius)
            cy = min(max(y, y0 + radius), y1 - radius)
            if (x - cx) ** 2 + (y - cy) ** 2 <= radius * radius:
                img[y][x] = color


def rect(img, x0, y0, x1, y1, color):
    for y in range(y0, y1 + 1):
        for x in range(x0, x1 + 1):
            if 0 <= x < SIZE and 0 <= y < SIZE:
                img[y][x] = color


def circle(img, cx, cy, r, color):
    for y in range(cy - r, cy + r + 1):
        for x in range(cx - r, cx + r + 1):
            if 0 <= x < SIZE and 0 <= y < SIZE and (x - cx) ** 2 + (y - cy) ** 2 <= r * r:
                img[y][x] = color


def make_image():
    img = [[(0, 0, 0, 0) for _ in range(SIZE)] for _ in range(SIZE)]

    # Rounded blue background.
    rounded_rect(img, 1, 1, 30, 30, 6, BG)

    # Padlock shackle (inverted U).
    rect(img, 10, 7, 21, 9, WHITE)
    rect(img, 10, 7, 12, 15, WHITE)
    rect(img, 19, 7, 21, 15, WHITE)

    # Padlock body.
    rounded_rect(img, 7, 14, 24, 26, 3, WHITE)

    # Keyhole.
    circle(img, 15, 19, 2, DARK)
    rect(img, 14, 20, 16, 23, DARK)

    return img


def write_ico(path: Path, img):
    # XOR bitmap: bottom-up BGRA.
    xor = bytearray()
    for y in range(SIZE - 1, -1, -1):
        for x in range(SIZE):
            r, g, b, a = img[y][x]
            xor += bytes((b, g, r, a))

    # AND mask: 1 bit per pixel, bottom-up, rows padded to 4 bytes.
    and_mask = bytearray()
    for y in range(SIZE - 1, -1, -1):
        row = bytearray((SIZE + 7) // 8)
        for x in range(SIZE):
            if img[y][x][3] == 0:
                row[x // 8] |= 1 << (7 - (x % 8))
        while len(row) % 4 != 0:
            row.append(0)
        and_mask += row

    bitmap_info = struct.pack(
        "<IiiHHIIiiII",
        40,          # biSize
        SIZE,        # biWidth
        SIZE * 2,    # biHeight (XOR + AND)
        1,           # biPlanes
        32,          # biBitCount
        0,           # biCompression
        0,           # biSizeImage
        0,           # biXPelsPerMeter
        0,           # biYPelsPerMeter
        0,           # biClrUsed
        0,           # biClrImportant
    )
    image_data = bitmap_info + bytes(xor) + bytes(and_mask)

    icon_dir = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack(
        "<BBBBHHII",
        SIZE, SIZE, 0, 0, 1, 32, len(image_data), 6 + 16
    )
    path.write_bytes(icon_dir + entry + image_data)


def main():
    img = make_image()
    write_ico(OUT, img)
    print("Wrote", OUT)


if __name__ == "__main__":
    main()
