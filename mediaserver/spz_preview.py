"""Bounded orthographic poster for previously validated SPZ v3 originals."""

from __future__ import annotations

import math
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFilter

from model_preview import ModelPreviewError, RGB_BYTES, SIZE, TIMEOUT_SECONDS
from parser_sandbox import ParserSandbox
from spz_validation import HEADER, MAX_POINTS, MEMORY_LIMIT, _blocks


def render_spz_preview(source: Path) -> Image.Image:
    """Accept only a complete fixed-size RGB frame from an isolated renderer."""
    try:
        with source.open("rb") as model, tempfile.TemporaryFile() as frame:
            completed = subprocess.run(
                [sys.executable, "-E", "-s", "-B", __file__],
                stdin=model,
                stdout=frame,
                stderr=subprocess.DEVNULL,
                env={},
                timeout=TIMEOUT_SECONDS,
                check=False,
            )
            if completed.returncode or frame.tell() != RGB_BYTES:
                raise ModelPreviewError("No complete SPZ preview")
            frame.seek(0)
            return Image.frombytes("RGB", (SIZE, SIZE), frame.read(RGB_BYTES))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ModelPreviewError("SPZ renderer unavailable or timed out") from exc


def _read_points():
    """Retain only fixed-point centres, opacity and DC colour, at most 13 MB."""
    data = bytearray()
    count = 0
    for block in _blocks(sys.stdin.buffer):
        data.extend(block)
        if not count and len(data) >= HEADER.size:
            magic, version, count, *rest = HEADER.unpack_from(data)
            if (magic, version, rest) != (
                b"NGSP",
                3,
                [3, 12, 0, 0],
            ) or not 1 <= count <= MAX_POINTS:
                raise ValueError
        if count and len(data) >= HEADER.size + 13 * count:
            return memoryview(data)[HEADER.size :], count
    raise ValueError("Truncated SPZ")


def _centres(data, count, step):
    """Decode visible centres in source units of 1/4096, without point arrays."""
    for i in range(0, count, step):
        if data[9 * count + i] < 8:
            continue
        offset = 9 * i
        yield (
            int.from_bytes(data[offset : offset + 3], "little", signed=True),
            int.from_bytes(data[offset + 3 : offset + 6], "little", signed=True),
            int.from_bytes(data[offset + 6 : offset + 9], "little", signed=True),
            i,
        )


def _camera(data, count):
    """Choose a broad side view and fit trimmed bounds, tilting long objects."""
    sample = list(_centres(data, count, max(1, math.ceil(count / 12000))))
    if not sample:
        raise ValueError("No visible points")

    def extent(values):
        ordered = sorted(values)
        trim = len(ordered) // 1000
        return ordered[trim], ordered[-1 - trim]

    bottom, top = extent(y for x, y, z, i in sample)
    views = []
    for yaw in (0, -math.pi / 3, math.pi / 3):
        c, s = math.cos(yaw), math.sin(yaw)
        left, right = extent(x * c + z * s for x, y, z, i in sample)
        # Prefer a broad contiguous silhouette over an elongated profile.
        grid = 48 / max(right - left, top - bottom, 1)
        cells = {
            (round((x * c + z * s) * grid), round(y * grid)) for x, y, z, i in sample
        }
        views.append((len(cells), c, s, (right + left) / 2, right - left))
    _, c, s, cx, width = max(views)
    height = top - bottom
    diagonal = max(width, height) > 3 * min(width, height)
    scale = SIZE * 0.9 / (max(1, width + height) if diagonal else max(1, width, height))
    return c, s, cx, (top + bottom) / 2, scale, diagonal


def _render(data, count):
    """Depth-test one centre per pixel, then fill small gaps with bounded discs."""
    c, s, cx, cy, scale, diagonal = _camera(data, count)
    pixels = {}
    for x, y, z, i in _centres(data, count, 1):
        u, v = (x * c + z * s - cx) * scale, (cy - y) * scale
        if diagonal:
            u, v = u - v, u + v
        u, v = round(u + SIZE / 2), round(v + SIZE / 2)
        if 0 <= u < SIZE and 0 <= v < SIZE:
            key = v * SIZE + u
            depth = z * c - x * s
            if key not in pixels or depth > pixels[key][0]:
                pixels[key] = (depth, i)
    if not pixels:
        raise ValueError("Empty SPZ projection")
    # Undo SPZ DC packing, then evaluate the constant spherical harmonic.
    channel = [
        max(0, min(255, round(127.5 + (n - 127.5) * 0.28209479 / 0.15)))
        for n in range(256)
    ]
    frame = Image.new("RGB", (SIZE, SIZE), (240, 240, 240))
    draw = ImageDraw.Draw(frame)
    radius = min(16, max(2, round(SIZE / math.sqrt(count))))
    for key, (_, index) in sorted(pixels.items(), key=lambda item: item[1][0]):
        y, x = divmod(key, SIZE)
        offset = 10 * count + 3 * index
        color = tuple(channel[b] for b in data[offset : offset + 3])
        draw.circle((x, y), radius, fill=color)
    return frame.filter(ImageFilter.GaussianBlur(1.0))


def _worker():
    """Apply the model parser boundary before reading any uploaded bytes."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
    resource.setrlimit(resource.RLIMIT_FSIZE, (RGB_BYTES, RGB_BYTES))
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
        sandbox = (
            ParserSandbox.production()
            if os.geteuid() == 0
            else ParserSandbox(block_network=True)
        )
        sandbox.enter_child()
    with _render(*_read_points()) as frame:
        sys.stdout.buffer.write(frame.tobytes())


if __name__ == "__main__":
    _worker()
