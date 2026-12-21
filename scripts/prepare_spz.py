"""Prepare one private Gaussian PLY for upload with the pinned offline SPZ encoder."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
from tempfile import TemporaryDirectory
import zlib

COMMIT = "2cf0be04d86b5f9632d9073ccbbe3b1e6a609f31"
# SHA-256 of the concatenated per-file binary digests in BUILD_FILES order.
BUILD_HASH = "de098b6ce79422d26c8fe6ade1336cfffb3e1b91b8ab49d9140f589b1bf4d57b"
BUILD_FILES = (
    "CMakeLists.txt",
    "cmake/spzConfig.cmake.in",
    "cli_tools/src/ply_to_spz.cpp",
    "cli_tools/src/spz_info.cpp",
    "cli_tools/src/spz_to_ply.cpp",
    *(
        f"src/cc/{name}.{ext}"
        for name in ("load-spz", "splat-c-types", "splat-types")
        for ext in ("cc", "h")
    ),
)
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
ROW = struct.Struct("<59f")
MAX_POINTS = 1_000_000
MAX_HEADER = 8192
MAX_SPZ = 32 * 1024**2


def read_header(stream) -> int:
    """Accept the exact channel-major SH3 layout with optional known Brush comments."""

    def line():
        raw = stream.readline(513)
        if len(raw) > 512 or not raw.endswith(b"\n") or stream.tell() > MAX_HEADER:
            raise ValueError("Invalid or oversized PLY header")
        return raw[:-1].decode("ascii")

    if line() != "ply" or line() != "format binary_little_endian 1.0":
        raise ValueError("Expected binary little-endian PLY 1.0")
    current = line()
    if current == "comment Exported from Brush":
        if line() != "comment Vertical axis: y" or line() != "comment SH degree: 3":
            raise ValueError("Unsupported Brush orientation or SH degree")
        current = line()
        if current.startswith("comment Local silver appearance grade of "):
            current = line()
    match = re.fullmatch(r"element vertex ([1-9][0-9]{0,6})", current)
    if not match or (count := int(match[1])) > MAX_POINTS:
        raise ValueError("Unsupported PLY convention or vertex count")
    if (
        any(line() != "property float " + name for name in FIELDS)
        or line() != "end_header"
    ):
        raise ValueError(
            "Expected 59 ordered Gaussian float properties and no other elements"
        )
    if os.fstat(stream.fileno()).st_size != stream.tell() + count * ROW.size:
        raise ValueError("PLY size does not match vertex count")
    return count


def validate_ply(path: Path) -> int:
    """Scan every float before the native encoder allocates any point arrays."""
    with path.open("rb") as stream:
        count = read_header(stream)
        for index in range(count):
            row = ROW.unpack(stream.read(ROW.size))
            if not all(map(math.isfinite, row)):
                raise ValueError(f"Nonfinite float at vertex {index}")
            if not all(-2048 <= x <= 2048 - 2**-12 for x in row[:3]):
                raise ValueError(f"SPZ position overflow at vertex {index}")
            if not 1e-6 <= math.hypot(*row[-4:]) <= 1e6:
                raise ValueError(f"Invalid rotation at vertex {index}")
            # Keep the codec's rounded SH * 128 within signed int32.
            if max(map(abs, row[3:55])) > 1e6:
                raise ValueError(f"Extreme Gaussian attribute at vertex {index}")
        return count


def build_encoder(checkout: Path, work: Path) -> Path:
    """Compile a clean source snapshot, ignoring checkout binaries and build caches."""
    source = work / "src"
    digest = hashlib.sha256()
    for name in BUILD_FILES:
        data = (checkout / name).read_bytes()
        digest.update(hashlib.sha256(data).digest())
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if digest.hexdigest() != BUILD_HASH:
        raise ValueError(f"Expected unmodified nianticlabs/spz {COMMIT}")
    build = work / "build"
    subprocess.run(
        ["cmake", "-S", source, "-B", build, "-DCMAKE_BUILD_TYPE=Release"], check=True
    )
    subprocess.run(
        ["cmake", "--build", build, "--target", "ply_to_spz", "-j", "4"], check=True
    )
    return build / "ply_to_spz"


def verify_spz(output: Path, source: Path, count: int) -> dict:
    """Check a single bounded gzip member, then compare every decoded centre to the PLY."""
    if not 0 < output.stat().st_size <= MAX_SPZ:
        raise ValueError("Empty output or SPZ exceeds 32 MiB")
    expected = 16 + count * 65
    decoder = zlib.decompressobj(31)
    data = decoder.decompress(output.read_bytes(), expected + 1)
    if not decoder.eof or decoder.unused_data or len(data) != expected:
        raise ValueError("Incomplete, oversized or trailing SPZ payload")
    if data[:16] != struct.pack("<4sII4B", b"NGSP", 3, count, 3, 12, 0, 0):
        raise ValueError("Unexpected SPZ header")
    lower = [math.inf] * 3
    upper = [-math.inf] * 3
    drift = 0.0
    with source.open("rb") as stream:
        read_header(stream)
        for start in range(16, 16 + count * 9, 9):
            xyz = struct.unpack_from("<3f", stream.read(ROW.size))
            for axis, value in enumerate(xyz):
                i = start + axis * 3
                decoded = int.from_bytes(data[i : i + 3], "little", signed=True) / 4096
                lower[axis] = min(lower[axis], decoded)
                upper[axis] = max(upper[axis], decoded)
                drift = max(drift, abs(value - decoded))
    if drift > 1 / 8192:
        raise ValueError("Decoded position outside half a quantization step")
    return {"min": lower, "max": upper, "max_axis_error": drift}


def sha256(path: Path) -> str:
    """Hash a local file without loading it into memory."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prepare(
    source: Path,
    output: Path,
    *,
    checkout: Path,
    inventory: Path,
    credit: str,
    limitations: str,
) -> Path:
    """Publish a verified file without replacement, keeping its provenance separate."""
    if source.suffix.lower() != ".ply" or output.suffix != ".spz":
        raise ValueError("Expected .ply input and .spz output")
    if not credit.strip() or not limitations.strip():
        raise ValueError("Credit and capture limitations are required")
    if source.is_symlink() or not source.is_file():
        raise ValueError("Expected a regular PLY file")
    if (
        source.parent.resolve() == output.parent.resolve()
        or inventory.resolve() == output.parent.resolve()
    ):
        raise ValueError("Keep upload files separate from originals and inventory")
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    inventory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if inventory.is_symlink() or inventory.stat().st_mode & 0o077:
        raise ValueError("Inventory must be a private directory (0700)")
    receipt = inventory / (output.name + ".json")
    for path in (output, receipt):
        if path.exists() or path.is_symlink():
            raise FileExistsError(path)
    with TemporaryDirectory(dir=inventory) as private, TemporaryDirectory(
        dir=output.parent
    ) as staging:
        work = Path(private)
        snapshot = work / "source.ply"
        # Only the immutable, bounded private copy reaches the native parser.
        with source.open("rb") as src, snapshot.open("xb") as dst:
            info = os.fstat(src.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_size > MAX_HEADER + MAX_POINTS * ROW.size
            ):
                raise ValueError("Invalid source size or type")
            remaining = info.st_size
            while remaining:
                block = src.read(min(remaining, 1024**2))
                if not block:
                    raise ValueError("Truncated source")
                dst.write(block)
                remaining -= len(block)
        count = validate_ply(snapshot)
        original_hash = sha256(snapshot)
        encoder = build_encoder(checkout, work)
        candidate = Path(staging) / "encoded.tmp"
        subprocess.run([encoder, snapshot, candidate], check=True, timeout=180)
        bounds = verify_spz(candidate, snapshot, count)
        if sha256(source) != original_hash:
            raise ValueError("Source changed during processing")
        record = {
            "source": str(source.resolve()),
            "source_sha256": original_hash,
            "output": output.name,
            "output_sha256": sha256(candidate),
            "bytes": candidate.stat().st_size,
            "asset_id": None,
            "credit": credit,
            "limitations": limitations,
            "encoder": {
                "commit": COMMIT,
                "build_inputs_sha256": BUILD_HASH,
                "executable_sha256": sha256(encoder),
            },
            "points": count,
            "bounds": bounds,
            "settings": {
                "spz": 3,
                "sh_degree": 3,
                "sh_bits": [5, 4, 4],
                "position_fraction_bits": 12,
                "basis": "source",
                "scale_factor": 1,
                "loss": "Quantized positions, log scales, rotations, alpha and SH. Scale and colour may clip.",
            },
        }
        metadata = work / "inventory.json"
        metadata.write_text(
            json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        metadata.chmod(0o600)
        candidate.chmod(0o600)
        # Atomic create-only links. A failed publication cannot replace an existing file.
        os.link(metadata, receipt)
        try:
            os.link(candidate, output)
        except OSError:
            receipt.unlink()
            raise
    return receipt


def main() -> None:
    """Convert one capture using a local pinned checkout, with no network fetch."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--checkout",
        required=True,
        type=Path,
        help="Local nianticlabs/spz v2.1.0 source",
    )
    parser.add_argument(
        "--inventory", required=True, type=Path, help="Private inventory directory"
    )
    parser.add_argument("--credit", required=True)
    parser.add_argument("--limitations", required=True)
    try:
        print(prepare(**vars(parser.parse_args())))
    except (ValueError, OSError, subprocess.SubprocessError, zlib.error) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
