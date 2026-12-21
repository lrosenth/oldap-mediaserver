"""Offline static mesh profile checks with generated, redistributable geometry."""

import io
import json
from pathlib import Path
import struct
import sys

from PIL import Image
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mediaserver"))
import model_validation as model


def textured_glb(edit=None, *, fmt="PNG", width=2, index=2) -> bytes:
    """Create one indexed, quantized triangle and allow focused metadata mutations."""
    image = io.BytesIO()
    Image.new("RGB", (width, 2), "blue").save(image, fmt)
    vertices = struct.pack("<12H", 0, 0, 0, 0, 65535, 0, 0, 0, 0, 65535, 0, 0)
    uv = struct.pack("<6f", 0, 0, 1, 0, 0, 1)
    binary = vertices + uv + struct.pack("<4H", 0, 1, index, 0) + image.getvalue()
    transform = "KHR_texture_transform"
    doc = {
        "asset": {"version": "2.0"},
        "extensionsUsed": ["KHR_mesh_quantization", transform],
        "extensionsRequired": ["KHR_mesh_quantization"],
        "scene": 0,
        "scenes": [{"nodes": [0]}],
        "nodes": [{"mesh": 0}],
        "meshes": [
            {
                "primitives": [
                    {
                        "attributes": {"POSITION": 0, "TEXCOORD_0": 1},
                        "indices": 2,
                        "material": 0,
                    }
                ]
            }
        ],
        "materials": [
            {
                "pbrMetallicRoughness": {
                    "baseColorTexture": {
                        "index": 0,
                        "extensions": {transform: {"scale": [0.5, 0.5]}},
                    }
                }
            }
        ],
        "textures": [{"source": 0}],
        "images": [{"mimeType": Image.MIME[fmt], "bufferView": 3}],
        "buffers": [{"byteLength": len(binary)}],
        "bufferViews": [
            {"buffer": 0, "byteLength": 24, "byteStride": 8, "target": 34962},
            {"buffer": 0, "byteOffset": 24, "byteLength": 24, "target": 34962},
            {"buffer": 0, "byteOffset": 48, "byteLength": 6, "target": 34963},
            {"buffer": 0, "byteOffset": 56, "byteLength": len(image.getvalue())},
        ],
        "accessors": [
            {
                "bufferView": 0,
                "componentType": 5123,
                "normalized": True,
                "count": 3,
                "type": "VEC3",
                "min": [0, 0, 0],
                "max": [65535, 65535, 0],
            },
            {"bufferView": 1, "componentType": 5126, "count": 3, "type": "VEC2"},
            {"bufferView": 2, "componentType": 5123, "count": 3, "type": "SCALAR"},
        ],
    }
    if edit:
        edit(doc)
    metadata = json.dumps(doc).encode()
    metadata += b" " * (-len(metadata) % 4)
    binary += b"\0" * (-len(binary) % 4)
    return (
        struct.pack(
            "<4sIII4s",
            b"glTF",
            2,
            28 + len(metadata) + len(binary),
            len(metadata),
            b"JSON",
        )
        + metadata
        + struct.pack("<I4s", len(binary), b"BIN\0")
        + binary
    )


@pytest.mark.parametrize("fmt", ["PNG", "JPEG"])
def test_textured_model(tmp_path, fmt):
    path = tmp_path / "upload"
    path.write_bytes(textured_glb(fmt=fmt))
    model.validate_glb(path)


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d["buffers"][0].update(uri="https://example.invalid/file.bin"),
        lambda d: d["images"][0].update(uri="data:image/png;base64,AAAA"),
        lambda d: d.update(animations=[{}]),
        lambda d: d.update(skins=[{}]),
        lambda d: d["nodes"][0].update(extensions={"EXT_mesh_gpu_instancing": {}}),
        lambda d: d["extensionsUsed"].append("KHR_draco_mesh_compression"),
        lambda d: d["images"][0].update(mimeType="image/jpeg"),
        lambda d: d["bufferViews"][3].update(byteLength=40),
        lambda d: d["bufferViews"][0].update(byteOffset=4096),
        lambda d: d["accessors"][0].update(count=model.MAX_VERTICES + 1),
        lambda d: d["nodes"][0].update(children=[0]),
        lambda d: d.update(
            nodes=[{"children": [i + 1]} for i in range(model.MAX_DEPTH)]
            + [{"mesh": 0}]
        ),
        lambda d: d["meshes"][0]["primitives"][0].update(mode=0),
        lambda d: d.update(asset={"version": "1.0"}),
    ],
)
def test_rejected_features(tmp_path, edit):
    """Reject external inputs, dynamic content, invalid bounds and unsupported formats."""
    path = tmp_path / "upload"
    path.write_bytes(textured_glb(edit))
    with pytest.raises(model.ModelValidationError):
        model.validate_glb(path)


@pytest.mark.parametrize(
    "payload",
    [
        textured_glb(index=3),
        textured_glb(width=model.MAX_SIDE + 1),
        textured_glb()[:-1],
        textured_glb().replace(b"glTF", b"jpeg", 1),
    ],
)
def test_invalid_bytes(tmp_path, payload):
    """Exercise actual index values, decoded dimensions and envelope checks."""
    path = tmp_path / "model.glb"
    path.write_bytes(payload)
    with pytest.raises(model.ModelValidationError):
        model.validate_glb(path)


def test_shared_mesh_budget():
    """Charge instancing against rendered geometry even with shared buffer views."""
    doc, _ = model._read_glb(textured_glb())
    doc["nodes"].append({"mesh": 0})
    doc["scenes"][0]["nodes"].append(1)
    doc["accessors"][2]["count"] = 1_500_003
    with pytest.raises(model.ModelValidationError):
        model._check_geometry(doc)


def test_timeout(tmp_path, monkeypatch):
    """Force an actual child deadline without sleeping through the full budget."""
    path = tmp_path / "model.glb"
    path.write_bytes(textured_glb())
    monkeypatch.setattr(model, "TIMEOUT_SECONDS", 0)
    with pytest.raises(model.ModelValidationError, match="time limit"):
        model.validate_glb(path)


def test_missing_validator_is_not_success(tmp_path, monkeypatch):
    """A missing tool must fail closed, separately from a content rejection."""
    monkeypatch.setattr(model.shutil, "which", lambda name: None)
    with pytest.raises(model.ModelValidationUnavailable):
        model.validate_glb(tmp_path / "model.glb")
