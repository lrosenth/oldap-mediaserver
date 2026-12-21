"""Offline poster generation for static GLBs already accepted by validate_glb."""

from __future__ import annotations

import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import tempfile

from PIL import Image

from parser_sandbox import ParserSandbox

SIZE = 512
RGB_BYTES = SIZE * SIZE * 3
TIMEOUT_SECONDS = 10


class ModelPreviewError(RuntimeError):
    """The renderer failed or did not produce a complete RGB frame."""


def render_model_preview(source: Path) -> Image.Image:
    """Return a fixed-size RGB poster, or raise ModelPreviewError for icon fallback.

    Only read-only input and a bounded anonymous output file cross the process
    boundary. Never decode a child-supplied image format in the upload process.
    """
    node = shutil.which("node")
    if not node:
        raise ModelPreviewError("Node unavailable")
    try:
        with source.open("rb") as model, tempfile.TemporaryFile() as frame:
            completed = subprocess.run(
                [sys.executable, "-E", "-s", "-B", __file__, node],
                stdin=model,
                stdout=frame,
                stderr=subprocess.DEVNULL,
                env={},
                timeout=TIMEOUT_SECONDS,
                check=False,
            )
            if completed.returncode or frame.tell() != RGB_BYTES:
                raise ModelPreviewError("No complete GLB preview")
            frame.seek(0)
            return Image.frombytes("RGB", (SIZE, SIZE), frame.read(RGB_BYTES))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ModelPreviewError("GLB renderer unavailable or timed out") from exc


def _worker(node: str) -> None:
    """Apply limits before the renderer can read model data or load native codecs."""
    script = Path(__file__).resolve().with_name("render_glb.cjs")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
    resource.setrlimit(resource.RLIMIT_FSIZE, (RGB_BYTES, RGB_BYTES))
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (1536 << 20, 1536 << 20))
        sandbox = (
            ParserSandbox.production()
            if os.geteuid() == 0
            else ParserSandbox(block_network=True)
        )
        sandbox.enter_child()
    os.environ.update(VIPS_CONCURRENCY="1", MALLOC_ARENA_MAX="2")
    os.execv(
        node,
        [
            node,
            "--max-old-space-size=256",
            "--disable-wasm-trap-handler",
            str(script),
            str(SIZE),
        ],
    )


if __name__ == "__main__":
    _worker(sys.argv[1])
