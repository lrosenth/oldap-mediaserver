"""Single-file GLB validation in a disposable, resource-limited process."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys

from PIL import Image

from parser_sandbox import ParserSandbox

MAX_GLB_BYTES = 32 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_NODES = 1024
MAX_DEPTH = 32
MAX_VERTICES = 1_000_000
MAX_TRIANGLES = 1_000_000
MAX_PIXELS = 32 * 1024 * 1024
MAX_SIDE = 4096
TIMEOUT_SECONDS = 15
EXTENSIONS = {"KHR_mesh_quantization", "KHR_texture_transform"}
VALIDATED = 42  # Explicit completion signal from validate_glb.cjs.


class ModelValidationError(ValueError):
    """The uploaded file violates the static GLB profile."""


class ModelValidationUnavailable(RuntimeError):
    """The isolated parser could not complete a trustworthy validation."""


def validate_glb(path: Path) -> None:
    """Validate a temporary regular file before storage, without sharing credentials.

    The child replaces itself with the Khronos validator so one wall-clock
    timeout and one set of OS limits cover both parsers. No file is written.
    """
    node = shutil.which("node")
    if not node:
        raise ModelValidationUnavailable("GLB validator is unavailable.")
    try:
        with path.open("rb") as source:
            if not 28 <= os.fstat(source.fileno()).st_size <= MAX_GLB_BYTES:
                raise ModelValidationError("Invalid GLB file size.")
            result = subprocess.run(
                [sys.executable, "-E", "-s", "-B", __file__, node],
                stdin=source,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=TIMEOUT_SECONDS,
                env={},
                check=False,
            )
    except subprocess.TimeoutExpired as exc:
        raise ModelValidationError("GLB validation time limit exceeded.") from exc
    except OSError as exc:
        raise ModelValidationUnavailable("GLB validation unavailable.") from exc
    if result.returncode == 2:
        raise ModelValidationError("Invalid or unsupported static GLB model.")
    if result.returncode != VALIDATED:
        raise ModelValidationUnavailable("GLB validation did not complete.")


def _require(condition: bool) -> None:
    """Reject a profile violation without echoing untrusted metadata."""
    if not condition:
        raise ModelValidationError()


def _unique_object(pairs: list[tuple]) -> dict:
    """Avoid ambiguous JSON and enforce the extension policy at every level."""
    obj = dict(pairs)
    _require(len(obj) == len(pairs) and "uri" not in obj)
    if "extensions" in obj:
        _require(
            isinstance(obj["extensions"], dict)
            and obj["extensions"].keys() <= EXTENSIONS
        )
    return obj


def _read_glb(raw: bytes) -> tuple[dict, memoryview]:
    """Accept exactly one JSON chunk followed by one embedded binary buffer."""
    magic, version, size, length, kind = struct.unpack_from("<4sIII4s", raw)
    _require((magic, version, size, kind) == (b"glTF", 2, len(raw), b"JSON"))
    _require(0 < length <= MAX_JSON_BYTES and length % 4 == 0)
    end = 20 + length
    binary_size, kind = struct.unpack_from("<I4s", raw, end)
    binary = memoryview(raw)[end + 8 :]
    _require(kind == b"BIN\0" and binary_size == len(binary) and binary_size % 4 == 0)
    doc = json.loads(raw[20:end].decode("utf-8"), object_pairs_hook=_unique_object)
    _require(doc["asset"]["version"] == "2.0" and len(doc["buffers"]) == 1)
    _require(0 <= binary_size - doc["buffers"][0]["byteLength"] <= 3)
    for key in ("extensionsUsed", "extensionsRequired"):
        _require(set(doc.get(key, [])) <= EXTENSIONS)
    _require(not {"animations", "skins"} & doc.keys())
    return doc, binary


def _check_geometry(doc: dict) -> None:
    """Bound static triangle geometry including repeated mesh instances."""
    nodes = doc["nodes"]
    _require(0 < len(nodes) <= MAX_NODES and len(doc["scenes"]) == 1)
    accessors = doc["accessors"]
    for accessor in accessors:
        _require("sparse" not in accessor and "bufferView" in accessor)
        _require(0 < accessor["count"] <= 3 * MAX_TRIANGLES)
    costs = []
    for mesh in doc["meshes"]:
        vertices = indices = 0
        for primitive in mesh["primitives"]:
            _require(primitive.get("mode", 4) == 4 and "targets" not in primitive)
            count = accessors[primitive["attributes"]["POSITION"]]["count"]
            vertices += count
            indices += (
                accessors[primitive["indices"]]["count"]
                if "indices" in primitive
                else count
            )
        _require(0 < vertices <= MAX_VERTICES and 0 < indices <= 3 * MAX_TRIANGLES)
        costs.append((vertices, indices))

    pending = [(root, 1) for root in doc["scenes"][0]["nodes"]]
    seen = set()
    vertices = indices = 0
    while pending:
        index, depth = pending.pop()
        _require(index not in seen and depth <= MAX_DEPTH)
        seen.add(index)
        node = nodes[index]
        _require("skin" not in node and "weights" not in node)
        if "mesh" in node:
            v, i = costs[node["mesh"]]
            vertices += v
            indices += i
        pending.extend((child, depth + 1) for child in node.get("children", []))
    _require(
        len(seen) == len(nodes)
        and 0 < vertices <= MAX_VERTICES
        and 0 < indices <= 3 * MAX_TRIANGLES
    )


def _check_images(doc: dict, binary: memoryview) -> None:
    """Verify embedded JPEG/PNG data and decode each bounded, single-frame texture."""
    pixels = 0
    for image in doc.get("images", []):
        fmt = {"image/jpeg": "JPEG", "image/png": "PNG"}[image["mimeType"]]
        view = doc["bufferViews"][image["bufferView"]]
        start = view.get("byteOffset", 0)
        end = start + view["byteLength"]
        _require(view["buffer"] == 0 and 0 <= start < end <= len(binary))
        stream = io.BytesIO(binary[start:end])
        with Image.open(stream, formats=[fmt]) as texture:
            pixels += texture.width * texture.height
            _require(max(texture.size) <= MAX_SIDE and pixels <= MAX_PIXELS)
            _require(getattr(texture, "n_frames", 1) == 1)
            texture.verify()
        with Image.open(stream, formats=[fmt]) as texture:
            texture.load()


def _worker(node: str) -> None:
    """Apply process limits before reading stdin, then exec the structural validator."""
    script = Path(__file__).resolve().with_name("validate_glb.cjs")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (12, 12))
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (1536 << 20, 1536 << 20))
        sandbox = (
            ParserSandbox.production()
            if os.geteuid() == 0
            else ParserSandbox(block_network=True)
        )
        sandbox.enter_child()
    try:
        doc, binary = _read_glb(sys.stdin.buffer.read(MAX_GLB_BYTES + 1))
        _check_geometry(doc)
        _check_images(doc, binary)
    except (
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        struct.error,
        RecursionError,
        OSError,
        SyntaxError,
        OverflowError,
        Image.DecompressionBombError,
    ):
        sys.exit(2)
    os.lseek(0, 0, os.SEEK_SET)
    os.execv(node, [node, "--jitless", "--max-old-space-size=256", str(script)])


if __name__ == "__main__":
    _worker(sys.argv[1])
