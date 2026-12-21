#!/usr/bin/env python3
"""Draw the app's icons: a plain square mark at each size the SDK asks for."""
import os

from PIL import Image, ImageDraw

for folder, size in (("icons", 14), ("glyphs", 16), ("icons", 32), ("icons", 40)):
    os.makedirs(folder, exist_ok=True)
    image = Image.new("1", (size, size), 1)
    draw = ImageDraw.Draw(image)
    edge = size // 5
    draw.rectangle([edge, edge, size - edge - 1, size - edge - 1], fill=0)
    draw.rectangle([2 * edge, 2 * edge, size - 2 * edge - 1, size - 2 * edge - 1], fill=1)
    image.save(f"{folder}/app_{size}px.gif")
