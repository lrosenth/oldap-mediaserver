"""Exercise SPZ multipart ingestion against private storage and isolated OLDAP fixtures."""

import hashlib
import io
import os
from pathlib import Path

import pytest

from test_document_upload import FakeOldapClient, media_app
from test_model_upload import model_upload
from test_model_validation import textured_glb
from test_spz_validation import spz_bytes

SPZ_MIME = "model/x.oldap.spz"
STAGING = {
    "resourceClass": "shared:StagingMediaObject",
    "stagingAreaIri": "test:Area",
    "stagingFolderIri": "test:Photos",
}


@pytest.fixture()
def upload_spz(model_upload, monkeypatch):
    """Opt into the isolated SPZ route only for tests that exercise ingestion."""
    monkeypatch.setenv("SPZ_UPLOADS_ENABLED", "true")

    def post(data, *, filename="model.spz", mime="", target="SPZ", **fields):
        return model_upload(data, filename=filename, mime=mime, target=target, **fields)

    return post


@pytest.mark.parametrize("setting", [None, "false", "unexpected"])
def test_spz_gate_closed(model_upload, monkeypatch, setting):
    """Without explicit opt-in, SPZ uploads must leave no asset or registration."""
    if setting is None:
        monkeypatch.delenv("SPZ_UPLOADS_ENABLED", raising=False)
    else:
        monkeypatch.setenv("SPZ_UPLOADS_ENABLED", setting)
    assert (
        model_upload(spz_bytes(), filename="model.spz", target="SPZ").status_code == 403
    )


@pytest.mark.parametrize("staged", [False, True], ids=["archive", "staging"])
@pytest.mark.parametrize("mime", ["", "application/octet-stream", SPZ_MIME])
def test_spz_bytes_and_identity(upload_spz, media_app, monkeypatch, staged, mime):
    """Verify the two stored copies and authoritative registration for each route.

    Set SPZ_TEST_FILE to a private capture to exercise both routes with real bytes
    for the empty browser MIME case. Other cases always use generated fixtures.
    """
    _, _, root = media_app
    capture = os.environ.get("SPZ_TEST_FILE") if not mime else None
    if capture:
        source = Path(capture)
        data = source.read_bytes()
        name = source.name
        monkeypatch.setitem(FakeOldapClient.staging_target, "quotaBytes", 32 * 1024**2)
    else:
        data = spz_bytes()
        name = "Flöte #1.SPZ"
    digest = hashlib.sha256(data).hexdigest()
    placement = (
        STAGING
        if staged
        else {"resourceClass": "test:ArchiveMediaObject", "path": "archive"}
    )
    response = upload_spz(
        data,
        filename="C:\\fakepath\\" + name,
        mime=mime,
        **placement,
        **{
            "shared:originalName": "scan.glb",
            "shared:originalMimeType": "model/gltf-binary",
            "http://oldap.org/shared#originalMimeType": "application/pdf",
            "shared:path": "outside",
            "shared:mediaUrl": "https://example.test/external",
            "shared:derivativeName": "web.glb",
            "dcterms:type": "dcmitype:StillImage",
            "shared:checksum": "forged",
            "schema:name": "Instrument@en",
        },
    )
    payload = response.get_json()
    assert response.status_code == 200, payload
    [(resource, metadata)] = FakeOldapClient.created
    assert resource == placement["resourceClass"]
    assert metadata["schema:name"] == ["Instrument@en"]
    assert "http://oldap.org/shared#originalMimeType" not in metadata
    assert "shared:mediaUrl" not in metadata
    if staged:
        assert (
            metadata["attachedToRole"]
            == FakeOldapClient.staging_target["attachedToRole"]
        )
        assert metadata["shared:inStagingArea"] == "test:Area"
        assert metadata["shared:inStagingFolder"] == "test:Photos"
        assert metadata["shared:stagingStatus"] == "shared:StagingStatusNew"
    path = "testproject/model3d/" + ("trusted-staging" if staged else "archive")
    assert metadata["shared:path"] == payload["storedPath"] == path
    assert metadata["dcterms:type"] == payload["dctermsType"] == "dcmitype:Dataset"
    assert metadata["shared:mediaAccessMode"] == "local"
    assert payload["mediaType"] == "model3d"
    assert payload["iiifInfoUrl"] is None
    for key, expected in {
        "originalName": name,
        "originalMimeType": SPZ_MIME,
        "derivativeName": "web.spz",
        "checksum": digest,
        "assetId": "model-id",
        "protocol": "http",
    }.items():
        assert metadata["shared:" + key] == payload[key] == expected
    asset = root / path / "model-id"
    assert (asset / "original" / name).read_bytes() == data
    assert (asset / "derived/web.spz").read_bytes() == data
    assert not (asset / "derived/web.glb").exists()


@pytest.mark.parametrize(
    "filename,mime,target",
    [
        ("model.glb", SPZ_MIME, "SPZ"),
        ("model.spz", "model/gltf-binary", "SPZ"),
        ("model.spz", "application/gzip", "SPZ"),
        ("model.spz", SPZ_MIME, "GLB"),
        ("model.pdf", "application/pdf", "PDF"),
        ("model.spz.zip", SPZ_MIME, "SPZ"),
        ("x" * 252 + ".spz", "", "SPZ"),
    ],
)
def test_incompatible_labels(upload_spz, filename, mime, target):
    assert (
        upload_spz(spz_bytes(), filename=filename, mime=mime, target=target).status_code
        == 400
    )


@pytest.mark.parametrize(
    "data",
    [
        textured_glb(),
        b"<html>viewer</html>",
        b"ply\nformat ascii 1.0\n",
        b"PK\x03\x04archive",
        spz_bytes()[:-2],
    ],
    ids=["glb", "html", "ply", "zip", "truncated"],
)
def test_invalid_bytes_rejected(upload_spz, data):
    assert upload_spz(data, mime=SPZ_MIME).status_code == 400


@pytest.mark.parametrize("limit", ["quota", "compressed"])
def test_limit_before_validation(upload_spz, media_app, monkeypatch, limit):
    module, _, _ = media_app
    monkeypatch.setattr(
        module, "validate_spz", lambda path: pytest.fail("unexpected validation")
    )
    if limit == "quota":
        monkeypatch.setitem(FakeOldapClient.staging_target, "quotaBytes", 1)
    else:
        monkeypatch.setattr(module, "MAX_SPZ_BYTES", 1)
    response = upload_spz(spz_bytes(), **STAGING)
    assert response.status_code == 413
    if limit == "quota":
        assert "quota" in response.get_json()["message"]


@pytest.mark.parametrize("status", [400, 503])
def test_validation_failure_blocks_storage(upload_spz, media_app, monkeypatch, status):
    module, _, root = media_app

    def fail(path):
        assert path.is_relative_to(root / "_tmp")
        if status == 400:
            raise module.ModelValidationError("SPZ validation time limit exceeded.")
        raise module.ModelValidationUnavailable("internal error")

    monkeypatch.setattr(module, "validate_spz", fail)
    monkeypatch.setattr(
        module,
        "store_original_with_sha256",
        lambda *_: pytest.fail("unexpected storage"),
    )
    response = upload_spz(spz_bytes())
    assert response.status_code == status
    assert "internal error" not in response.get_json()["message"]


@pytest.mark.parametrize("malformed", [False, True], ids=["exception", "missing-iri"])
def test_registration_rollback(upload_spz, media_app, monkeypatch, malformed):
    """The shared upload fixture asserts no created records or partial model remain."""
    _, _, root = media_app
    data = spz_bytes()
    neighbor = root / "testproject/model3d/neighbor"
    neighbor.parent.mkdir(parents=True)
    neighbor.write_bytes(b"keep")
    calls = []

    def reject(self, resource, resource_data):
        calls.append(resource)
        assert (neighbor.parent / "model-id/derived/web.spz").read_bytes() == data
        if malformed:
            return {}
        raise RuntimeError("registration failed")

    monkeypatch.setattr(FakeOldapClient, "create_resource", reject)
    response = upload_spz(data)
    assert response.status_code == 500
    error = "Missing OLDAP registration IRI" if malformed else "registration failed"
    assert len(calls) == 1 and error in response.get_json()["error"]
    assert neighbor.read_bytes() == b"keep"


@pytest.mark.parametrize(
    "target",
    [[], "", ["SPZ", "GLB"], ["SPZ", "SPZ"]],
    ids=["missing", "blank", "mixed", "repeated"],
)
def test_one_explicit_target_required(upload_spz, target):
    assert upload_spz(spz_bytes(), target=target).status_code == 400


@pytest.mark.parametrize("same_field", [True, False])
def test_extra_file_rejected(upload_spz, same_field):
    first = (io.BytesIO(spz_bytes()), "first.spz", SPZ_MIME)
    second = (io.BytesIO(b"sidecar"), "extra.bin", "application/octet-stream")
    fields = {"file": [first, second]} if same_field else {"extra": second}
    assert upload_spz(spz_bytes(), **fields).status_code == 400


def test_failed_derivative_removes_partial_copies(upload_spz, media_app, monkeypatch):
    """A partial web copy must not register a reference or leave an original."""
    module, _, _ = media_app

    def fail_copy(source, target):
        assert target.name == "web.spz"
        target.write_bytes(b"partial")
        raise OSError("No space left")

    monkeypatch.setattr(module.shutil, "copyfile", fail_copy)
    assert upload_spz(spz_bytes()).status_code == 500


def test_missing_permission_stops_spz_before_validation(media_app, monkeypatch):
    """A media capability must not authorize a prepared SPZ upload."""
    from test_document_upload import _codec

    module, client, root = media_app
    monkeypatch.setenv("SPZ_UPLOADS_ENABLED", "true")
    monkeypatch.setattr(
        module, "OldapClient", lambda **kwargs: pytest.fail("unexpected OLDAP call")
    )
    token = _codec().issue_media_token("tester", {"assetId": "model-id"})
    response = client.post(
        "/upload",
        headers={"Authorization": f"Bearer {token}"},
        data={
            "projectId": "test",
            "targetFormat": "SPZ",
            "file": (io.BytesIO(spz_bytes()), "example.spz", SPZ_MIME),
        },
    )
    assert response.status_code == 401
    assert not list(root.rglob("*.spz"))
