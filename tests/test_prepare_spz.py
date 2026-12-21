"""Offline Gaussian PLY preflight tests using only synthetic degree-three data."""

from pathlib import Path
import gzip
import hashlib
import json
import zlib
import struct
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import prepare_spz as tool
from scripts.prepare_spz import validate_ply


FIELDS = (
    "x",
    "y",
    "z",
    *(f"f_dc_{i}" for i in range(3)),
    *(f"f_rest_{i}" for i in range(45)),
    "opacity",
    *(f"scale_{i}" for i in range(3)),
    *(f"rot_{i}" for i in range(4)),
)


def header(count: int, *, brush: bool = False, fields=FIELDS) -> bytes:
    """Reproduce the two supported header conventions independently of the reader."""
    lines = ["ply", "format binary_little_endian 1.0"]
    if brush:
        lines.extend(
            [
                "comment Exported from Brush",
                "comment Vertical axis: y",
                "comment SH degree: 3",
            ]
        )
    lines.append(f"element vertex {count}")
    lines.extend(f"property float {key}" for key in fields)
    lines.append("end_header")
    return ("\n".join(lines) + "\n").encode("ascii")


def vertex(**changes: float) -> bytes:
    """Make a finite Gaussian with identity rotation, replacing selected fields."""
    values = dict.fromkeys(FIELDS, 0.0)
    values.update(rot_0=1.0, scale_0=-4.0, scale_1=-5.0, scale_2=-6.0)
    values.update(changes)
    return struct.pack("<59f", *values.values())


@pytest.mark.parametrize("brush", [False, True])
def test_supported_layout_preserves_source(tmp_path, brush):
    source = tmp_path / "original.ply"
    raw = header(2, brush=brush) + vertex() + vertex(x=-0.25, f_rest_44=0.4)
    source.write_bytes(raw)
    assert validate_ply(source) == 2
    assert source.read_bytes() == raw


def test_representable_fixed_point_endpoints(tmp_path):
    """SPZ v3 stores signed 24-bit positions with twelve fractional bits."""
    source = tmp_path / "limits.ply"
    source.write_bytes(header(1) + vertex(x=-2048, y=2048 - 2**-12, rot_0=2.0))
    assert validate_ply(source) == 1


@pytest.mark.parametrize(
    "old,new",
    [
        ("binary_little_endian", "binary_big_endian"),
        ("binary_little_endian", "ascii"),
        ("float x", "double x"),
        ("f_rest_44", "f_rest_43"),
        ("float x\nproperty float y", "float y\nproperty float x"),
        ("Vertical axis: y", "Vertical axis: z"),
        ("SH degree: 3", "SH degree: 2"),
        ("end_header", "element face 1\nend_header"),
        ("end_header", "comment unfinished"),
    ],
)
def test_unsupported_ply_header(tmp_path, old, new):
    source = tmp_path / "unsupported.ply"
    source.write_bytes(
        header(1, brush=True).replace(old.encode(), new.encode()) + vertex()
    )
    with pytest.raises(ValueError):
        validate_ply(source)


@pytest.mark.parametrize(
    "invalid",
    [
        header(1, fields=("x", "y", "z")) + struct.pack("<3f", 1, 2, 3),
        header(0),
        header(-1),
        header(1_000_001),
        header(2) + vertex(),
        header(1) + vertex()[:-1],
        header(1) + vertex() + b"\x00",
    ],
    ids=[
        "point-cloud",
        "empty",
        "negative",
        "over-limit",
        "missing-row",
        "short",
        "trailing",
    ],
)
def test_invalid_layout_or_length(tmp_path, invalid):
    source = tmp_path / "invalid.ply"
    source.write_bytes(invalid)
    with pytest.raises(ValueError):
        validate_ply(source)


@pytest.mark.parametrize(
    "field,value",
    [
        ("x", 2048.0),
        ("y", -2049.0),
        ("z", float("nan")),
        ("f_dc_1", float("inf")),
        ("f_rest_44", float("-inf")),
        ("f_rest_44", 1e9),
        ("opacity", float("nan")),
        ("scale_1", float("inf")),
        ("rot_3", float("nan")),
        ("rot_0", 0.0),
        ("rot_0", 1e-8),
        ("rot_0", 1e8),
    ],
)
def test_invalid_final_vertex(tmp_path, field, value):
    """Preflight must inspect the entire payload, including non-position fields."""
    source = tmp_path / "invalid.ply"
    source.write_bytes(header(2) + vertex() + vertex(**{field: value}))
    with pytest.raises(ValueError):
        validate_ply(source)


@pytest.fixture
def job(tmp_path):
    """Provide disjoint input, publication and private inventory directories."""
    source = tmp_path / "capture.ply"
    source.write_bytes(header(1) + vertex())
    return dict(
        source=source,
        output=tmp_path / "ready" / "capture.spz",
        checkout=tmp_path / "codec",
        inventory=tmp_path / "private",
        credit="Museum",
        limitations="Unknown physical scale",
    )


def compressed_point() -> bytes:
    """One SPZ v3 record with the expected zero centre for the synthetic input."""
    return gzip.compress(struct.pack("<4sII4B", b"NGSP", 3, 1, 3, 12, 0, 0) + bytes(65))


def fake_codec(monkeypatch, payload):
    """Exercise the publication boundary independently of native build tools."""
    monkeypatch.setattr(
        tool, "build_encoder", lambda checkout, work: work / "source.ply"
    )

    def encode(command, **kwargs):
        if payload is not None:
            command[-1].write_bytes(payload)

    monkeypatch.setattr(tool.subprocess, "run", encode)


def test_inventory_and_no_overwrite(job, monkeypatch):
    """The candidate is complete and repeat calls cannot replace either artifact."""
    payload = compressed_point()
    fake_codec(monkeypatch, payload)
    receipt = tool.prepare(**job)
    record = json.loads(receipt.read_text())
    assert record["asset_id"] is None
    assert (
        record["source_sha256"]
        == hashlib.sha256(job["source"].read_bytes()).hexdigest()
    )
    assert record["output_sha256"] == hashlib.sha256(payload).hexdigest()
    assert receipt.stat().st_mode & 0o077 == 0
    assert job["output"].read_bytes() == payload
    with pytest.raises(FileExistsError):
        tool.prepare(**job)
    job["output"].unlink()
    with pytest.raises(FileExistsError):
        tool.prepare(**job)
    assert not job["output"].exists()
    assert json.loads(receipt.read_text()) == record


@pytest.mark.parametrize(
    "payload",
    [
        None,
        b"",
        compressed_point()[:-2],
        compressed_point() + b"x",
        compressed_point() + compressed_point(),
        gzip.compress(bytes(82)),
        gzip.compress(bytes(81)),
        gzip.compress(gzip.decompress(compressed_point())[:16] + b"\x01" + bytes(64)),
    ],
    ids=[
        "missing",
        "empty",
        "truncated",
        "trailing",
        "second-member",
        "inflated-size",
        "header",
        "drift",
    ],
)
def test_invalid_output_never_published(job, monkeypatch, payload):
    fake_codec(monkeypatch, payload)
    with pytest.raises((ValueError, OSError, zlib.error)):
        tool.prepare(**job)
    assert not list(job["output"].parent.iterdir())
    assert not list(job["inventory"].iterdir())


def test_bad_input_stops_before_build(job, monkeypatch):
    job["source"].write_bytes(header(1) + vertex(opacity=float("nan")))
    monkeypatch.setattr(
        tool, "build_encoder", lambda *_: pytest.fail("Unexpected build")
    )
    with pytest.raises(ValueError, match="Nonfinite"):
        tool.prepare(**job)
    assert not list(job["output"].parent.iterdir())
    assert not list(job["inventory"].iterdir())


def test_modified_codec_sources_rejected(job):
    for name in tool.BUILD_FILES:
        path = job["checkout"] / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("modified")
    with pytest.raises(ValueError, match="unmodified"):
        tool.prepare(**job)
    assert not job["output"].exists()


def test_competing_destination_survives(job, monkeypatch):
    """Even a file created after preflight must survive without a misleading receipt."""
    fake_codec(monkeypatch, compressed_point())
    link = tool.os.link

    def compete(src, dst):
        if dst == job["output"]:
            dst.write_bytes(b"existing")
        link(src, dst)

    monkeypatch.setattr(tool.os, "link", compete)
    with pytest.raises(FileExistsError):
        tool.prepare(**job)
    assert job["output"].read_bytes() == b"existing"
    assert not list(job["inventory"].iterdir())
