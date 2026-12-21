"""Exercise the real offline poster worker with synthetic glTF geometry."""

from pathlib import Path

import pytest
from PIL import Image, ImageChops

from test_model_validation import textured_glb
import model_preview


@pytest.mark.parametrize("fmt", ["PNG", "JPEG"])
def test_textured_poster_fits_transformed_bounds(tmp_path: Path, fmt: str):
    """The worker must honor scene placement, quantization and base color."""
    source = tmp_path / "triangle.glb"
    source.write_bytes(
        textured_glb(
            lambda doc: doc["nodes"][0].update(
                translation=[12, -25, 3], scale=[2, 2, 2]
            ),
            fmt=fmt,
        )
    )
    with model_preview.render_model_preview(source) as frame:
        assert frame.mode == "RGB" and frame.size == (512, 512)
        background = Image.new("RGB", frame.size, (240, 240, 240))
        left, top, right, bottom = ImageChops.difference(frame, background).getbbox()
        assert 0 < left < 100 and 0 < top < 100
        assert 400 < right < 512 and 400 < bottom < 512
        assert frame.getchannel("R").getextrema()[0] < 10
        assert frame.getchannel("B").getextrema()[0] > 120


def test_untextured_poster(tmp_path: Path):
    """A mesh can have a material factor without a texture."""

    def untextured(doc):
        doc["materials"][0]["pbrMetallicRoughness"] = {"baseColorFactor": [1, 0, 0, 1]}

    source = tmp_path / "solid.glb"
    source.write_bytes(textured_glb(untextured))
    with model_preview.render_model_preview(source) as frame:
        assert frame.getchannel("R").getextrema()[0] > 120
        assert frame.getchannel("B").getextrema()[0] == 0


def test_renderer_deadline(tmp_path: Path, monkeypatch):
    """Deadline expiry must be reported as a recoverable preview failure."""
    source = tmp_path / "triangle.glb"
    source.write_bytes(textured_glb())
    monkeypatch.setattr(model_preview, "TIMEOUT_SECONDS", 0)
    with pytest.raises(model_preview.ModelPreviewError):
        model_preview.render_model_preview(source)
