"""Synthetic Gaussian fixtures for isolated SPZ validation and upload tests."""

import gzip
from pathlib import Path
import struct
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mediaserver"))
import spz_validation as spz


def spz_bytes(count=1) -> bytes:
    """Construct a complete SPZ v3 member with visible, identity-oriented points."""
    return gzip.compress(
        struct.pack("<4sII4B", b"NGSP", 3, count, 3, 12, 0, 0)
        + bytes(9 * count)
        + b"\xff" * count
        + b"\x80" * (3 * count)
        + b"\x60" * (3 * count)
        + struct.pack("<I", 3 << 30) * count
        + b"\x80" * (45 * count)
    )


def mutate(offset, patch):
    """Change one block without invalidating the gzip checksum."""
    data = bytearray(gzip.decompress(spz_bytes()))
    data[offset : offset + len(patch)] = patch
    return gzip.compress(data)


@pytest.mark.parametrize(
    "payload",
    [
        spz_bytes(),
        spz_bytes(8403),
        mutate(29, b"\xff" * 3),
        mutate(32, struct.pack("<I", 361 | (361 << 10) | (361 << 20))),
        mutate(36, b"\xff" * 45),
    ],
    ids=["single", "chunk-boundaries", "max-log-scale", "rounded-tie", "clipped-sh"],
)
def test_valid_spz(tmp_path, payload):
    """A successful isolated check leaves the original bit-identical."""
    path = tmp_path / "input.spz"
    path.write_bytes(payload)
    spz.validate_spz(path)
    assert path.read_bytes() == payload


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"ply\n",
        b"<html>invalid</html>",
        b"PK\x03\x04",
        gzip.compress(b"NGSP"),
        mutate(0, b"fake"),
        mutate(4, b"\x02"),
        mutate(8, bytes(4)),
        mutate(8, struct.pack("<I", 1_000_001)),
        mutate(8, struct.pack("<I", 2)),
        mutate(12, b"\x04"),
        mutate(13, b"\x0d"),
        mutate(14, b"\x01"),
        mutate(15, b"\x01"),
        mutate(32, b"\xff" * 4),
        mutate(32, struct.pack("<I", 500 | (500 << 10))),
        mutate(36, b"\x01"),
        mutate(45, b"\x08"),
        gzip.compress(gzip.decompress(spz_bytes())[:-1]),
        gzip.compress(gzip.decompress(spz_bytes()) + bytes(2**20)),
        spz_bytes()[:-1],
        spz_bytes()[:-8] + bytes(8),
        spz_bytes() + b"\x00",
        spz_bytes() + gzip.compress(b""),
        spz_bytes()[:3] + b"\x08" + spz_bytes()[4:10] + b"file\x00" + spz_bytes()[10:],
    ],
    ids=[
        "empty",
        "ply",
        "html",
        "zip",
        "short-header",
        "magic",
        "version",
        "zero-points",
        "point-limit",
        "count-mismatch",
        "sh-degree",
        "fractional",
        "flags",
        "reserved",
        "impossible-rotation",
        "omitted-not-largest",
        "sh-first-band",
        "sh-higher-band",
        "missing-sh",
        "expansion",
        "truncated",
        "crc",
        "trailing",
        "multiple-members",
        "gzip-metadata",
    ],
)
def test_invalid_spz(tmp_path, payload):
    path = tmp_path / "input.spz"
    path.write_bytes(payload)
    with pytest.raises(spz.ModelValidationError):
        spz.validate_spz(path)


def test_compressed_limit(tmp_path):
    path = tmp_path / "input.spz"
    with path.open("wb") as stream:
        stream.truncate(spz.MAX_SPZ_BYTES + 1)
    with pytest.raises(spz.ModelValidationError, match="size"):
        spz.validate_spz(path)


def test_worker_timeout(tmp_path, monkeypatch):
    """Wall timeouts fail closed even if a worker never signals completion."""
    path = tmp_path / "input.spz"
    path.write_bytes(spz_bytes())

    def timeout(command, **kwargs):
        assert kwargs["env"] == {} and kwargs["timeout"] == 15
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(spz.subprocess, "run", timeout)
    with pytest.raises(spz.ModelValidationError, match="time limit"):
        spz.validate_spz(path)


def test_worker_no_completion_signal(tmp_path, monkeypatch):
    """A silent zero exit is not an accepted validation result."""
    path = tmp_path / "input.spz"
    path.write_bytes(spz_bytes())
    monkeypatch.setattr(
        spz.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess([], 0),
    )
    with pytest.raises(spz.ModelValidationUnavailable):
        spz.validate_spz(path)
