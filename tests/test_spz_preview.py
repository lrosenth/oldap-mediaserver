"""Check SPZ previews and icon fallback with generated, redistributable models."""

import gzip

import pytest
from PIL import Image, ImageChops

from test_spz_validation import spz_bytes
from test_document_upload import media_app
from test_model_upload import model_upload
from test_spz_upload import upload_spz
import spz_preview


def instrument():
    """Build a long line of bright red centres on the Y axis."""
    count = 80
    record = bytearray(gzip.decompress(spz_bytes(count)))
    for i in range(count):
        start = 16 + i * 9 + 3
        record[start : start + 3] = ((i - count // 2) * 32).to_bytes(
            3, "little", signed=True
        )
    start = 16 + 10 * count
    record[start : start + 3 * count] = bytes((200, 70, 70)) * count
    return gzip.compress(record)


def test_diagonal_fit_and_colour(tmp_path):
    source = tmp_path / "instrument.spz"
    data = instrument()
    source.write_bytes(data)
    with spz_preview.render_spz_preview(source) as frame:
        background = Image.new("RGB", frame.size, (240, 240, 240))
        left, top, right, bottom = ImageChops.difference(frame, background).getbbox()
        assert 0 < left < 80 and 0 < top < 80
        assert 440 < right < 512 and 440 < bottom < 512
        r, g, b = frame.getpixel((256, 256))
        assert r > 230 and g < 50 and b < 50
        with spz_preview.render_spz_preview(source) as repeated:
            assert frame.tobytes() == repeated.tobytes()
    assert source.read_bytes() == data


def test_spz_upload_produces_posters(upload_spz, media_app):
    _, _, root = media_app
    data = instrument()
    response = upload_spz(data)
    assert response.status_code == 200
    body = response.get_json()
    derived = root / body["storedPath"] / body["assetId"] / "derived"
    assert (derived / "web.spz").read_bytes() == data
    for size in (128, 256):
        name = f"thumb{size}.jpg"
        assert body[f"thumb{size}Name"] == name
        assert body[f"thumb{size}Url"] == f"{body['assetUrl']}?derivative={name}"
        with Image.open(derived / name) as thumb:
            assert thumb.format == "JPEG" and thumb.size == (size, size)
            assert thumb.getchannel("G").getextrema()[0] < 100


@pytest.mark.parametrize("failure", ["timeout", "transparent"])
def test_preview_failure_keeps_model_without_broken_links(
    upload_spz, media_app, monkeypatch, failure
):
    _, _, root = media_app
    data = bytearray(gzip.decompress(spz_bytes()))
    if failure == "timeout":
        monkeypatch.setattr(spz_preview, "TIMEOUT_SECONDS", 0)
    else:
        data[16 + 9] = 0
    payload = gzip.compress(data)
    response = upload_spz(payload)
    assert response.status_code == 200
    body = response.get_json()
    for size in (128, 256):
        assert body[f"thumb{size}Name"] is body[f"thumb{size}Url"] is None
    derived = root / body["storedPath"] / body["assetId"] / "derived"
    assert list(derived.iterdir()) == [derived / "web.spz"]
    assert (derived / "web.spz").read_bytes() == payload


def test_failed_poster_write_rolls_back_upload(upload_spz, monkeypatch):
    """Unlike a renderer failure, partial JPEG storage must abort registration."""
    save = Image.Image.save

    def fail_second(self, path, *args, **kwargs):
        if path.name == "thumb256.jpg":
            raise OSError("No space")
        return save(self, path, *args, **kwargs)

    monkeypatch.setattr(Image.Image, "save", fail_second)
    assert upload_spz(instrument()).status_code == 500
