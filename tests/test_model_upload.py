"""Single-file model upload gates using a temporary media root and fake OLDAP."""

import hashlib
import io

import pytest
from PIL import Image

from test_document_upload import FakeOldapClient, PDF_BYTES, _upload_token, media_app
from test_model_validation import textured_glb


@pytest.fixture()
def model_upload(media_app, monkeypatch):
    """Assert temporary cleanup on every request and full rollback on errors."""
    module, client, root = media_app
    monkeypatch.setattr(module, "OldapClient", FakeOldapClient)
    monkeypatch.setattr(FakeOldapClient, "created", [])
    monkeypatch.setattr(FakeOldapClient, "updated", [])

    def post(data, *, filename="example.glb", mime="", target="GLB", **fields):
        response = client.post(
            "/upload",
            headers={"Authorization": f"Bearer {_upload_token()}"},
            data={
                "projectId": "test",
                "identifier": "model-id",
                "targetFormat": target,
                "file": (io.BytesIO(data), filename, mime),
                **fields,
            },
        )
        if response.status_code != 200:
            assert FakeOldapClient.created == FakeOldapClient.updated == []
            assert not list((root / "testproject").rglob("model-id"))
            assert response.get_json().get("message") or response.get_json().get(
                "error"
            )
        assert not list((root / "_tmp").glob("*"))
        return response

    return post


@pytest.mark.parametrize(
    "filename", ["models/Flöte #1? 20%.GLB", r"C:\fakepath\Flöte #1? 20%.GLB"]
)
def test_staging_model_preserves_bytes_and_registers_http_asset(
    model_upload, media_app, filename
):
    """Run both isolated parsers with a real mesh, empty MIME and browser paths."""
    _, _, root = media_app
    data = textured_glb()
    response = model_upload(
        data,
        filename=filename,
        resourceClass="shared:StagingMediaObject",
        stagingAreaIri="test:Area",
        stagingFolderIri="test:Photos",
        **{
            "dcterms:type": "dcmitype:StillImage",
            "shared:originalName": "fake.png",
            "shared:checksum": "fake",
            "shared:derivativeName": "fake.png",
            "shared:mediaUrl": "https://example.invalid/model.glb",
            "http://oldap.org/shared#thumbnailUrl": "https://example.invalid/preview.jpg",
        },
    )
    assert response.status_code == 200
    payload = response.get_json()
    [(resource, metadata)] = FakeOldapClient.created
    assert resource == "shared:StagingMediaObject"
    assert metadata["shared:inStagingArea"] == "test:Area"
    assert metadata["shared:inStagingFolder"] == "test:Photos"
    assert metadata["shared:stagingStatus"] == "shared:StagingStatusNew"
    assert metadata["shared:mediaAccessMode"] == "local"
    assert "shared:mediaUrl" not in metadata
    assert "http://oldap.org/shared#thumbnailUrl" not in metadata
    assert metadata["shared:assetId"] == payload["assetId"] == "model-id"
    assert (
        metadata["shared:path"]
        == payload["storedPath"]
        == "testproject/model3d/trusted-staging"
    )
    assert metadata["shared:protocol"] == payload["protocol"] == "http"
    assert metadata["dcterms:type"] == payload["dctermsType"] == "dcmitype:Dataset"
    assert (
        metadata["shared:originalName"]
        == payload["originalName"]
        == "Flöte #1? 20%.GLB"
    )
    assert (
        metadata["shared:originalMimeType"]
        == payload["originalMimeType"]
        == "model/gltf-binary"
    )
    assert metadata["shared:derivativeName"] == payload["derivativeName"] == "web.glb"
    assert (
        metadata["shared:checksum"]
        == payload["checksum"]
        == hashlib.sha256(data).hexdigest()
    )
    assert payload["mediaType"] == "model3d"
    assert payload["assetUrl"] == "http://media.example/asset/model-id"
    assert payload["iiifInfoUrl"] is None
    asset = root / payload["storedPath"] / "model-id"
    assert (asset / "original/Flöte #1? 20%.GLB").read_bytes() == data
    assert (asset / "derived/web.glb").read_bytes() == data
    for size in (128, 256):
        name = f"thumb{size}.jpg"
        assert payload[f"thumb{size}Name"] == name
        assert payload[f"thumb{size}Url"] == f"{payload['assetUrl']}?derivative={name}"
        with Image.open(asset / "derived" / name) as thumb:
            assert thumb.format == "JPEG" and thumb.size == (size, size)
            assert thumb.getextrema()[0][0] < thumb.getextrema()[0][1]


def test_preview_failure_preserves_verified_model(model_upload, media_app, monkeypatch):
    """A missing preview signals the icon fallback without dangling URLs."""
    from model_preview import ModelPreviewError

    def fail_render(source):
        raise ModelPreviewError("renderer timeout")

    module, _, root = media_app
    monkeypatch.setattr(module.DERIVATIVE_PROCESSOR, "model_renderer", fail_render)
    data = textured_glb()
    response = model_upload(data)
    assert response.status_code == 200
    payload = response.get_json()
    assert len(FakeOldapClient.created) == 1
    for size in (128, 256):
        assert payload[f"thumb{size}Name"] is payload[f"thumb{size}Url"] is None
    derived = root / payload["storedPath"] / "model-id/derived"
    assert list(derived.iterdir()) == [derived / "web.glb"]
    assert (derived / "web.glb").read_bytes() == data


@pytest.mark.parametrize("failure", ["registration", "thumbnail_write"])
def test_model_cleanup_after_partial_write(
    model_upload, media_app, monkeypatch, failure
):
    """Abort registration and remove only the new asset on storage or API failure."""
    module, _, root = media_app
    neighbor = root / "testproject/model3d/other-model"
    neighbor.mkdir(parents=True)
    monkeypatch.setattr(
        module.DERIVATIVE_PROCESSOR,
        "model_renderer",
        lambda source: Image.new("RGB", (512, 512), "white"),
    )
    if failure == "registration":

        def reject(self, resource, resource_data):
            assert (neighbor.parent / "model-id/derived/thumb256.jpg").is_file()
            raise RuntimeError("registration failed")

        monkeypatch.setattr(FakeOldapClient, "create_resource", reject)
    else:
        save = Image.Image.save

        def fail_second(self, path, *args, **kwargs):
            if getattr(path, "name", None) == "thumb256.jpg":
                raise OSError("storage full")
            save(self, path, *args, **kwargs)

        monkeypatch.setattr(Image.Image, "save", fail_second)

    response = model_upload(textured_glb())
    assert response.status_code == 500
    assert (
        "registration failed" if failure == "registration" else "storage full"
    ) in response.get_json()["error"]
    assert neighbor.is_dir()


@pytest.mark.parametrize(
    ("filename", "mime", "target", "data"),
    [
        ("x" * 252 + ".glb", "", "GLB", textured_glb()),
        ("model.glb", "model/gltf-binary", "GLB", PDF_BYTES),
        ("model.glb", "application/octet-stream", "GLB", b"glTF"),
        ("model.glb", "model/gltf-binary", "MP4", b"glTF"),
        ("model.pdf", "application/pdf", "PDF", b"glTF" + PDF_BYTES),
    ],
)
def test_invalid_model_rejected(model_upload, filename, mime, target, data):
    """Neither a misleading declaration nor a renamed model bypasses validation."""
    assert (
        model_upload(data, filename=filename, mime=mime, target=target).status_code
        == 400
    )


def test_external_buffer_rejected_before_storage(model_upload):
    """A remote buffer in a structurally complete GLB is forbidden."""
    data = textured_glb(
        lambda doc: doc["buffers"][0].update(uri="https://example.test/buffer.bin")
    )
    assert model_upload(data).status_code == 400


def test_staging_quota_applies_before_model_validation(model_upload, monkeypatch):
    """A model larger than the authorized quota must not start the validator."""
    monkeypatch.setitem(FakeOldapClient.staging_target, "quotaBytes", 3)
    response = model_upload(
        b"glTF",
        resourceClass="shared:StagingMediaObject",
        stagingAreaIri="test:Area",
        stagingFolderIri="test:Photos",
    )
    assert response.status_code == 413
    assert "quota" in response.get_json()["message"]


def test_oversize_glb_rejected_before_copy(model_upload, media_app, monkeypatch):
    """Do not copy an over-limit multipart part into a validation workspace."""
    module, _, root = media_app
    monkeypatch.setattr(module, "MAX_GLB_BYTES", 3)
    assert model_upload(b"glTF").status_code == 413
    assert not (root / "testproject").exists()


@pytest.mark.parametrize("status", [400, 503])
def test_model_validation_precedes_preservation(
    model_upload, media_app, monkeypatch, status
):
    """Invalid or unverified models must never reach original storage."""
    module, _, root = media_app
    validated = []

    def validate(path):
        assert path.is_relative_to(root / "_tmp")
        assert path.read_bytes() == b"glTF"
        validated.append(path)
        if status == 400:
            raise module.ModelValidationError("GLB validation timeout")
        if status == 503:
            raise module.ModelValidationUnavailable("private runtime failure")

    monkeypatch.setattr(module, "validate_glb", validate)
    monkeypatch.setattr(
        module, "store_original_with_sha256", lambda *_: pytest.fail("unexpected copy")
    )
    response = model_upload(b"glTF", mime="model/gltf-binary")
    assert response.status_code == status
    assert len(validated) == 1
    assert "private runtime failure" not in response.get_json()["message"]


def test_multipart_cannot_relabel_document_as_glb(media_app, monkeypatch):
    """The server determines media facts while retaining custom catalogue fields."""
    module, client, _ = media_app
    monkeypatch.setattr(module, "OldapClient", FakeOldapClient)
    monkeypatch.setattr(FakeOldapClient, "created", [])
    monkeypatch.setattr(
        module.DERIVATIVE_PROCESSOR,
        "pdf_renderer",
        lambda *args, **kwargs: [Image.new("RGB", (4, 4))],
    )
    response = client.post(
        "/upload",
        headers={"Authorization": f"Bearer {_upload_token()}"},
        data={
            "projectId": "test",
            "identifier": "doc",
            "file": (io.BytesIO(PDF_BYTES), "scan.pdf", "application/pdf"),
            "dcterms:type": "dcmitype:Dataset",
            "http://purl.org/dc/terms/type": "dcmitype:Dataset",
            "shared:originalMimeType": "model/gltf-binary",
            "http://oldap.org/shared#originalMimeType": "model/gltf-binary",
            "shared:checksum": "forged",
            "shared:path": "untrusted",
            "shared:derivativeName": "web.glb",
            "schema:name": "Scan@en",
        },
    )
    assert response.status_code == 200
    _, metadata = FakeOldapClient.created[0]
    assert metadata["dcterms:type"] == "dcmitype:Text"
    assert metadata["shared:originalMimeType"] == "application/pdf"
    assert metadata["shared:checksum"] == hashlib.sha256(PDF_BYTES).hexdigest()
    assert metadata["shared:path"] == "testproject/document"
    assert metadata["shared:derivativeName"] == "document.pdf"
    assert "http://purl.org/dc/terms/type" not in metadata
    assert "http://oldap.org/shared#originalMimeType" not in metadata
    assert metadata["schema:name"] == ["Scan@en"]
