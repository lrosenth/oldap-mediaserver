"""Reusable derivative generation independent of Flask request handling.

The processor consumes a stored work-file plus a typed media classification and
returns the exact files it created. HTTP handlers and future batch workers can
therefore share conversion behavior without importing Flask globals.
"""

from __future__ import annotations

import logging
import json
import importlib
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from pdf2image import convert_from_path
from pdf2image.exceptions import (
    PDFInfoNotInstalledError,
    PDFPageCountError,
    PDFPopplerTimeoutError,
    PDFSyntaxError,
)
from PIL import Image, ImageOps

from image_normalization import (
    InvalidImageError,
    normalize_image,
    validate_delivery_tiff,
    validate_source_pages,
)

from model_preview import ModelPreviewError, render_model_preview
from spz_preview import render_spz_preview

from media import (
    InvalidPdfError,
    MediaType,
    UploadClassification,
    probe_first_audio_stream,
)


DOCUMENT_DERIVATIVE_NAME = "document.pdf"
THUMBNAIL_SIZES = (128, 256)
PDF_RENDER_SIZE = 512
PDF_RENDER_TIMEOUT_SECONDS = 30
HTJ2K_ENCODE_TIMEOUT_SECONDS = 300
HTJ2K_ENCODE_THREADS = 2


@dataclass(frozen=True, slots=True)
class DerivativeResult:
    """Paths created for delivery from one original media bitstream."""

    primary: Path
    thumbnails: tuple[Path, ...] = ()


class DerivativeProcessor:
    """Create current media derivatives using bounded native tools.

    Dependencies are assignable callables to make native-tool behavior directly
    testable. Production uses subprocess, libvips, and Poppler defaults.
    """

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self.logger = logger or logging.getLogger(__name__)
        self.command_runner: Callable[..., subprocess.CompletedProcess[str]] = (
            subprocess.run
        )
        # Resolve libvips lazily so non-image routes and lightweight tests do
        # not require an initialized native image loader at construction time.
        self.vips_loader: Callable[..., object] | None = None
        self.pdf_renderer = convert_from_path
        self.model_renderer = render_model_preview
        self.spz_renderer = render_spz_preview

    def generate(
        self,
        source: Path,
        derived_directory: Path,
        classification: UploadClassification,
    ) -> DerivativeResult:
        """Generate the canonical derivative set for one classified upload."""

        media_type = classification.media_type
        if media_type is MediaType.IMAGE:
            if classification.target_format == "htj2k":
                primary = derived_directory / "master.jph"
                self._create_htj2k(source, primary)
            else:
                primary = derived_directory / "master.tif"
                self._create_pyramidal_tiff(source, primary)
            return DerivativeResult(primary=primary)

        if media_type is MediaType.VIDEO:
            primary = derived_directory / "web.mp4"
            thumbnails = self._thumbnail_paths(derived_directory)
            self._create_mp4(source, primary)
            for thumbnail in thumbnails:
                self._create_video_thumbnail(
                    source, thumbnail, self._thumbnail_size(thumbnail)
                )
            return DerivativeResult(primary=primary, thumbnails=thumbnails)

        if media_type is MediaType.AUDIO:
            probe_first_audio_stream(source, command_runner=self.command_runner)
            if classification.target_format == "mp3":
                primary = derived_directory / "web.mp3"
                self._create_mp3(source, primary)
            else:
                primary = derived_directory / "web.m4a"
                self._create_m4a(source, primary)
            return DerivativeResult(primary=primary)

        if media_type is MediaType.MODEL3D:
            # Only the single-file upload path validates these encodings.
            # Copy verified bytes directly and never send splats to the mesh renderer.
            if classification.target_format not in {"glb", "spz"}:
                raise ValueError("Unsupported 3D derivative format.")
            primary = derived_directory / f"web.{classification.target_format}"
            shutil.copyfile(source, primary)
            renderer = (
                self.spz_renderer
                if classification.target_format == "spz"
                else self.model_renderer
            )
            try:
                preview = renderer(source)
            except ModelPreviewError:
                self.logger.warning(
                    "%s preview unavailable, using icon fallback",
                    classification.target_format.upper(),
                )
                return DerivativeResult(primary=primary)
            thumbnails = self._thumbnail_paths(derived_directory)
            with preview:
                for path in thumbnails:
                    size = self._thumbnail_size(path)
                    with preview.resize(
                        (size, size), Image.Resampling.LANCZOS
                    ) as thumbnail:
                        thumbnail.save(path, format="JPEG", quality=85, optimize=True)
            return DerivativeResult(primary=primary, thumbnails=thumbnails)

        if media_type is MediaType.DOCUMENT:
            if classification.target_format == "txt":
                primary = derived_directory / "document.txt"
                shutil.copy2(source, primary)
                return DerivativeResult(primary=primary)
            primary = derived_directory / DOCUMENT_DERIVATIVE_NAME
            thumbnails = self._thumbnail_paths(derived_directory)
            shutil.copy2(source, primary)
            self._create_pdf_thumbnails(
                source,
                {self._thumbnail_size(path): path for path in thumbnails},
            )
            return DerivativeResult(primary=primary, thumbnails=thumbnails)

        raise ValueError(f"Unsupported media type: {media_type.value}")

    def _normalized_image(self, source: Path):
        """Load one accepted source and return its lazy, normalized libvips image."""
        if self.vips_loader is not None:
            loader = self.vips_loader
        else:
            pyvips = importlib.import_module("pyvips")
            loader = pyvips.Image.new_from_file
        # Orientation normalization can rotate rows into columns or reverse them.
        # Allow libvips to cache/spool decoder input for these nonsequential reads.
        image = loader(str(source), access="random", revalidate=True)
        validate_source_pages(source, image)
        return normalize_image(image)

    def _create_pyramidal_tiff(self, source: Path, destination: Path) -> None:
        """Write and validate the default upright 8-bit tiled TIFF pyramid."""
        image = self._normalized_image(source)
        image.tiffsave(
            str(destination),
            tile=True,
            pyramid=True,
            compression="none",
            tile_width=256,
            tile_height=256,
            bigtiff=True,
        )
        validate_delivery_tiff(destination)

    def _create_htj2k(self, source: Path, destination: Path) -> None:
        """Encode normalized gray/RGB8 losslessly with the pinned Grok CLI.

        Alpha is unsupported by SIPI's JPH reader and must never be discarded
        silently. A private, non-pyramidal TIFF transfers pixels and ICC to Grok;
        it is removed even if encoding fails. The caller owns asset publication
        and cleanup of the destination after errors.
        """
        image = self._normalized_image(source)
        if image.hasalpha():
            raise InvalidImageError(
                "HTJ2K does not support transparency; use targetFormat=tiff."
            )
        # Small images cannot accommodate six wavelet resolution levels.
        resolutions = min(6, min(image.width, image.height).bit_length())
        with tempfile.TemporaryDirectory(
            prefix="htj2k-", dir=destination.parent
        ) as work:
            intermediate = Path(work) / "normalized.tif"
            image.tiffsave(str(intermediate), compression="none", bigtiff=True)
            # .jph selects HT block coding. No -I or rate limit: reversible 5/3,
            # one lossless layer. Two codec threads bound per-request fan-out.
            command = [
                "grk_compress",
                "-i",
                str(intermediate),
                "-o",
                str(destination),
                "-n",
                str(resolutions),
                "-t",
                "1024,1024",
                "-H",
                str(HTJ2K_ENCODE_THREADS),
            ]
            try:
                completed = self.command_runner(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=HTJ2K_ENCODE_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired as error:
                raise RuntimeError("HTJ2K encoding exceeded its time limit.") from error
            if completed.returncode != 0:
                # Grok's default spdlog sink writes errors to stdout.
                self.logger.error(
                    "Grok HTJ2K encoding failed: %s",
                    "\n".join(
                        part for part in (completed.stderr, completed.stdout) if part
                    ),
                )
                raise RuntimeError("HTJ2K encoding failed.")
            # Catch missing/incorrect outputs even if a tool reports success.
            # Pixel, profile and HT-marker correctness are covered by native tests.
            with destination.open("rb") as encoded:
                header = encoded.read(24)
            if (
                header[:12] != b"\x00\x00\x00\x0cjP  \r\n\x87\n"
                or header[16:24] != b"ftypjph "
            ):
                raise RuntimeError("HTJ2K encoder did not produce a JPH image.")

    def _create_mp4(self, source: Path, destination: Path) -> None:
        """Create web video, preserving supported HE-AAC audio without re-encoding.

        Both multipart uploads and ZIP imports use this path. Explicit stream
        mapping keeps the probed audio identical to the audio selected by ffmpeg.
        Videos without audio remain valid; other audio retains AAC normalization.
        """
        probe = self.command_runner(
            [
                "ffprobe",
                "-v",
                "error",
                "-select_streams",
                "a:0",
                "-show_entries",
                "stream=codec_name,profile,channels",
                "-of",
                "json",
                str(source),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if probe.returncode != 0:
            raise RuntimeError("Could not probe video audio.")
        streams = json.loads(probe.stdout).get("streams", [])
        audio = streams[0] if streams else {}
        preserve_audio = (
            audio.get("codec_name") == "aac"
            and audio.get("profile") == "HE-AAC"
            and audio.get("channels") in (1, 2)
        )
        audio_options = (
            ["-c:a", "copy"]
            if preserve_audio
            else ["-c:a", "aac", "-b:a", "128k", "-ac", "2"]
        )
        self._run(
            [
                "ffmpeg",
                "-y",
                "-i",
                str(source),
                "-map",
                "0:v:0",
                "-map",
                "0:a:0?",
                "-c:v",
                "libx264",
                "-preset",
                "medium",
                "-crf",
                "22",
                "-pix_fmt",
                "yuv420p",
                *audio_options,
                "-movflags",
                "+faststart",
                str(destination),
            ],
            "ffmpeg mp4",
        )

    def _create_mp3(self, source: Path, destination: Path) -> None:
        self._run(
            [
                "ffmpeg",
                "-y",
                "-i",
                str(source),
                "-map",
                "0:a:0",
                "-vn",
                "-c:a",
                "libmp3lame",
                "-q:a",
                "2",
                str(destination),
            ],
            "ffmpeg mp3",
        )

    def _create_m4a(self, source: Path, destination: Path) -> None:
        self._run(
            [
                "ffmpeg",
                "-y",
                "-i",
                str(source),
                "-map",
                "0:a:0",
                "-vn",
                "-c:a",
                "aac",
                "-b:a",
                "128k",
                "-movflags",
                "+faststart",
                str(destination),
            ],
            "ffmpeg m4a",
        )

    def _create_video_thumbnail(
        self, source: Path, destination: Path, size: int
    ) -> None:
        scale_pad = (
            "thumbnail,"
            f"scale={size}:{size}:force_original_aspect_ratio=decrease,"
            f"pad={size}:{size}:(ow-iw)/2:(oh-ih)/2"
        )
        self._run(
            [
                "ffmpeg",
                "-y",
                "-i",
                str(source),
                "-vf",
                scale_pad,
                "-frames:v",
                "1",
                str(destination),
            ],
            f"ffmpeg thumbnail {size}",
        )

    def _create_pdf_thumbnails(
        self, source: Path, destinations: dict[int, Path]
    ) -> None:
        try:
            pages = self.pdf_renderer(
                source,
                first_page=1,
                last_page=1,
                fmt="png",
                size=PDF_RENDER_SIZE,
                single_file=True,
                thread_count=1,
                timeout=PDF_RENDER_TIMEOUT_SECONDS,
                strict=True,
            )
        except PDFInfoNotInstalledError as exc:
            raise RuntimeError("Poppler PDF rendering tools are not installed") from exc
        except (PDFPageCountError, PDFPopplerTimeoutError, PDFSyntaxError) as exc:
            raise InvalidPdfError(
                f"Could not render the first PDF page: {exc}"
            ) from exc

        if not pages:
            raise InvalidPdfError(
                "Uploaded PDF does not contain a renderable first page"
            )

        page = None
        try:
            page = pages[0].convert("RGB")
            for size, destination in destinations.items():
                thumbnail = ImageOps.contain(
                    page,
                    (size, size),
                    method=Image.Resampling.LANCZOS,
                )
                canvas = Image.new("RGB", (size, size), "white")
                try:
                    offset = (
                        (size - thumbnail.width) // 2,
                        (size - thumbnail.height) // 2,
                    )
                    canvas.paste(thumbnail, offset)
                    canvas.save(destination, format="JPEG", quality=85, optimize=True)
                finally:
                    thumbnail.close()
                    canvas.close()
        finally:
            if page is not None:
                page.close()
            for rendered_page in pages:
                rendered_page.close()

    def _run(self, command: list[str], label: str) -> None:
        self.logger.debug("Running %s: %s", label, " ".join(command))
        completed = self.command_runner(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"{label} failed (exit {completed.returncode}): {completed.stderr}"
            )

    @staticmethod
    def _thumbnail_paths(derived_directory: Path) -> tuple[Path, ...]:
        return tuple(derived_directory / f"thumb{size}.jpg" for size in THUMBNAIL_SIZES)

    @staticmethod
    def _thumbnail_size(path: Path) -> int:
        return int(path.stem.removeprefix("thumb"))
