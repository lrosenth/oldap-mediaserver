"""Validate the prepared SPZ v3 upload profile in a disposable offline process."""

from __future__ import annotations

import os
from pathlib import Path
import resource
import stat
import struct
import subprocess
import sys
from typing import BinaryIO, Iterator
import zlib

from model_validation import ModelValidationError, ModelValidationUnavailable
from parser_sandbox import ParserSandbox

MAX_SPZ_BYTES = 32 << 20
MAX_POINTS = 1_000_000
TIMEOUT_SECONDS = 15
MEMORY_LIMIT = 256 << 20
CHUNK = 64 << 10
VALIDATED = 42
INVALID = 2
HEADER = struct.Struct("<4sII4B")


def validate_spz(path: Path) -> None:
    """Validate a private upload snapshot via stdin, failing closed on worker errors."""
    try:
        with path.open("rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_SPZ_BYTES:
                raise ModelValidationError("Invalid SPZ file size or type.")
            result = subprocess.run(
                [sys.executable, "-E", "-s", "-B", __file__],
                stdin=source,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=TIMEOUT_SECONDS,
                env={},
                check=False,
            )
    except subprocess.TimeoutExpired as exc:
        raise ModelValidationError("SPZ validation time limit exceeded.") from exc
    except OSError as exc:
        raise ModelValidationUnavailable("SPZ validation unavailable.") from exc
    if result.returncode == INVALID:
        raise ModelValidationError("Invalid or unsupported SPZ model.")
    if result.returncode != VALIDATED:
        raise ModelValidationUnavailable("SPZ validation did not complete.")


def _blocks(stream: BinaryIO) -> Iterator[bytes]:
    """Yield bounded decompressed chunks, verifying the gzip framing and CRC."""
    decoder = zlib.decompressobj(31)
    chunk = stream.read(CHUNK)
    # Reject optional gzip fields (extra data, filenames and comments).
    if not chunk.startswith(b"\x1f\x8b\x08\x00"):
        raise ValueError
    consumed = len(chunk)
    while True:
        # Darwin rejects data-segment limits and does not enforce RLIMIT_AS.
        # Check resident peak in bytes at each bounded inflation step instead.
        if (
            sys.platform == "darwin"
            and resource.getrusage(resource.RUSAGE_SELF).ru_maxrss > MEMORY_LIMIT
        ):
            raise MemoryError
        yield decoder.decompress(chunk, CHUNK)
        if decoder.eof:
            if decoder.unused_data or stream.read(1):
                raise ValueError
            return
        chunk = decoder.unconsumed_tail
        if not chunk:
            chunk = stream.read(CHUNK)
            consumed += len(chunk)
            if not chunk or consumed > MAX_SPZ_BYTES:
                raise ValueError


def _check_rotations(data: bytes) -> None:
    """Verify that each smallest-three code could omit its largest component.

    Each magnitude m is rounded after scaling by 511*sqrt(2). Its smallest
    feasible magnitude is max(0, 2*m-1)/(2*511*sqrt(2)). The three minima
    plus a fourth component at least as large must fit on the unit sphere.
    Signs and the two-bit omitted index do not change this bound.
    """
    for (word,) in struct.iter_unpack("<I", data):
        a = max(0, 2 * (word & 511) - 1)
        b = max(0, 2 * ((word >> 10) & 511) - 1)
        c = max(0, 2 * ((word >> 20) & 511) - 1)
        if a * a + b * b + c * c + max(a, b, c) ** 2 > 8 * 511 * 511:
            raise ValueError


def _check_sh(data: bytes) -> None:
    """Check the pinned converter's 5/4/4-bit directional colour buckets."""
    for channel in range(45):
        step = 8 if channel < 9 else 16
        if data[channel::45].translate(None, bytes(range(0, 256, step)) + b"\xff"):
            raise ValueError


def _validate(stream: BinaryIO) -> None:
    """Consume exactly 16 + 65*n bytes without allocating point-sized arrays."""
    blocks = _blocks(stream)
    pending = bytearray()

    def take(length: int) -> bytes:
        while len(pending) < length:
            block = next(blocks, None)
            if block is None:
                raise ValueError
            pending.extend(block)
        result = bytes(pending[:length])
        del pending[:length]
        return result

    magic, version, count, degree, fractional, flags, reserved = HEADER.unpack(
        take(HEADER.size)
    )
    if not 1 <= count <= MAX_POINTS or (
        magic,
        version,
        degree,
        fractional,
        flags,
        reserved,
    ) != (b"NGSP", 3, 3, 12, 0, 0):
        raise ValueError

    # The first 16*n bytes are positions (signed 24-bit fixed point), opacity
    # (UNORM8), DC colour and log-scales (u8/16 - 10). Every encoding is finite
    # and log-scale is intrinsically bounded to [-10, 5.9375]. No floats or URIs.
    for stride, check in ((16, None), (4, _check_rotations), (45, _check_sh)):
        remaining = count
        while remaining:
            rows = min(remaining, CHUNK // stride)
            data = take(rows * stride)
            if check:
                check(data)
            remaining -= rows
    if pending or any(blocks):
        raise ValueError


def _worker() -> int:
    """Set OS limits and enter the production parser sandbox before reading stdin."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (12, 12))
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
        sandbox = (
            ParserSandbox.production()
            if os.geteuid() == 0
            else ParserSandbox(block_network=True)
        )
        sandbox.enter_child()
    try:
        _validate(sys.stdin.buffer)
    except (ValueError, zlib.error):
        return INVALID
    return VALIDATED


if __name__ == "__main__":
    sys.exit(_worker())
