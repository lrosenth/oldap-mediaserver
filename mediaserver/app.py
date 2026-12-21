import json
import os
import shutil
import mimetypes
from dataclasses import replace
from pathlib import Path
from typing import Optional
from urllib.parse import quote
from uuid import UUID, uuid4

import requests
from flask import Flask, request, jsonify, abort, logging, Response

from flask_cors import CORS
from nanoid import generate
from oldaplib.src.authentication import AuthorizationContext, TokenCodec
from oldaplib.src.enums.adminpermissions import AdminPermission
from oldaplib.src.enums.datapermissions import DataPermission
from oldaplib.src.helpers.oldaperror import OldapError, OldapErrorConfiguration
from oldaplib.src.xsd.iri import Iri
from oldaplib.src.xsd.xsd_qname import Xsd_QName

from oldap_client import OldapApiError, OldapClient
from config import MediahelperSettings, ZipImportLimits
from derivatives import DerivativeProcessor
from image_normalization import InvalidImageError
from spz_validation import MAX_SPZ_BYTES, validate_spz
from model_validation import (
    MAX_GLB_BYTES,
    ModelValidationError,
    ModelValidationUnavailable,
    validate_glb,
)
from media import (
    MODEL_MIME_TYPES,
    InvalidHeifError,
    InvalidPdfError,
    HEIF_EXTENSION_MIME_TYPES,
    MediaType,
    classify_upload,
    detect_heif_variant,
    probe_heif_page_count,
    probe_pdf_structure,
    validate_target_format,
)
from ingest_auth import (
    InvalidUploadCapability,
    UploadAuthenticationUnavailable,
    UploadCapabilityMismatch,
    decode_upload_capability,
)
from export_sources import (
    ExportSourceAuthenticationUnavailable,
    ExportSourceAuthorizationError,
    ExportSourceConflictError,
    ExportSourceNotFoundError,
    ExportSourceRequestError,
    authorize_export_source_token,
    parse_export_source_request,
    resolve_export_sources,
)
from export_artifacts import (
    ExportArtifactError,
    ExportArtifactStore,
    ExportDownloadAuthenticationUnavailable,
    ExportDownloadAuthorizationError,
    authorize_export_download,
    digest_header as export_digest_header,
)
from ingest_callback import (
    CallbackError,
    ImportApiNotifier,
    PeriodicCallbackReconciler,
    deliver_pending_receipt,
)
from import_records import (
    ImportRecordAuthorizationError,
    ImportRecordError,
    ImportRecordStore,
    authorize_record_token,
    digest_header,
)
from quarantine import (
    FinalizedUploadConflict,
    InvalidZipContent,
    QuarantineStore,
    UploadLengthMismatch,
    UploadTooLarge,
)
from storage_capacity import (
    PhysicalCapacityInsufficient,
    StorageCapacityGuard,
    potential_extracted_bytes,
)
from storage import (
    AssetAlreadyExistsError,
    StoragePathEscapeError,
    operation_workspace,
    reserve_asset_layout,
    safe_subpath,
    store_original_with_sha256,
    validate_asset_identifier,
    validate_asset_path_segment,
)
from mobile_staging import OldapMobileStagingVerifier
from mobile_media_assets import (
    MobileAssetSpec,
    MobileMediaAssetStore,
    MobileMediaAssetError,
)
from mobile_upload_domain import MobileAccessIdentity, MobileUploadError
from mobile_upload_registry import MobileUploadRegistry
from mobile_upload_routes import register_mobile_upload_routes

SETTINGS = MediahelperSettings.from_environment()
iiif_base_url = SETTINGS.iiif_base_url
media_base_url = SETTINGS.media_base_url
oldap_api_url = SETTINGS.oldap_api_url

IMAGE_ROOT = SETTINGS.media_root  # shared volume with Cantaloupe
IMAGE_ROOT.mkdir(parents=True, exist_ok=True)
INGEST_ROOT = SETTINGS.ingest_root  # private: never mounted into delivery services
CAPACITY_GUARD = StorageCapacityGuard(SETTINGS.storage_absolute_reserve_bytes)
QUARANTINE_STORE = QuarantineStore(INGEST_ROOT, capacity_guard=CAPACITY_GUARD)
IMPORT_RECORD_STORE = ImportRecordStore(SETTINGS.import_records_root)
EXPORT_ARTIFACT_STORE = ExportArtifactStore(
    SETTINGS.export_root,
    IMAGE_ROOT,
    capacity_guard=CAPACITY_GUARD,
)
MOBILE_UPLOAD_REGISTRY = MobileUploadRegistry(
    SETTINGS.mobile_upload_root,
    SETTINGS.mobile_upload_limits,
    capacity_guard=CAPACITY_GUARD,
)
MOBILE_ASSET_STORE = MobileMediaAssetStore(IMAGE_ROOT)

DERIVATIVE_PROCESSOR = DerivativeProcessor()


def deliver_import_receipt(receipt):
    """Deliver one retained callback and persist its acknowledgement."""
    notifier = ImportApiNotifier.from_environment()
    return deliver_pending_receipt(QUARANTINE_STORE, notifier, receipt)


def _read_version_file(version_path: Path) -> Optional[str]:
    """Return a non-empty component version from a plain text file.

    Args:
        version_path: Path to the component ``VERSION`` file.

    Returns:
        The stripped version string, or ``None`` when the file is unavailable
        or empty.
    """
    try:
        value = version_path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value or None


def detect_app_version() -> tuple[str, str]:
    """Resolve the runtime version from the image environment or VERSION file.

    Returns:
        A tuple containing the component version and a diagnostic source name.
        Container builds set ``MEDIAHELPER_VERSION`` explicitly; direct local
        runs fall back to the checked-in component ``VERSION`` file.
    """
    for env_name in ("MEDIAHELPER_VERSION", "MEDIASERVER_VERSION"):
        value = os.environ.get(env_name, "").strip()
        if value:
            return value, f"env:{env_name}"

    version_path = Path(__file__).resolve().parent / "VERSION"
    value = _read_version_file(version_path)
    if value:
        return value, f"file:{version_path}"

    return "unknown", "default"


def content_disposition_header(disposition: str, filename: str) -> str:
    """Build a safe Content-Disposition value for Caddy-served assets."""
    cleaned = str(filename).replace("\r", "").replace("\n", "")
    quoted_filename = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return f'{disposition}; filename="{quoted_filename}"'


def create_app() -> Flask:
    app = Flask(__name__)
    # CORS: for uploads from the Svelte dev server (and later from production hosts).
    # Note: if supports_credentials=True, you MUST NOT use origins="*".
    # We do not rely on cookies here (we use Authorization: Bearer ...), so keep credentials disabled.
    app = Flask(__name__)

    cors_origins = list(SETTINGS.cors_origins)
    allowed_headers = [
        "Authorization",
        "Content-Type",
        "Idempotency-Key",
        "Upload-Length",
        "Upload-Offset",
        "X-App-Version",
        "X-Device-Id",
        "X-Platform",
        "X-Upload-Request-Id",
    ]

    CORS(
        app,
        resources={
            r"/upload/*": {"origins": cors_origins},
            r"/delete/*": {"origins": cors_origins},
            r"/asset/*": {
                "origins": cors_origins,
                "methods": ["GET", "HEAD", "OPTIONS"],
            },
            r"/auth/asset/*": {
                "origins": cors_origins,
                "allow_headers": [*allowed_headers, "Range"],
                "methods": ["GET", "HEAD", "OPTIONS"],
            },
            r"/health": {"origins": cors_origins},
            r"/media/v1/*": {
                "origins": cors_origins,
                "methods": ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
            },
            r"/imports/*": {
                "origins": cors_origins,
                "methods": ["PUT", "OPTIONS"],
            },
            r"/auth/exports/*": {
                "origins": cors_origins,
                "methods": ["GET", "HEAD", "OPTIONS"],
            },
        },
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=allowed_headers,
        expose_headers=[
            "Content-Disposition",
            "Location",
            "Retry-After",
            "Upload-Offset",
        ],
        supports_credentials=False,
    )

    app.logger.setLevel("INFO")  # <— enable INFO

    logger = app.logger

    logger.info(f"Using image root: {IMAGE_ROOT}")
    logger.info(f"Using private ingest root: {INGEST_ROOT}")
    logger.info(f"Using retained import records root: {SETTINGS.import_records_root}")
    logger.info(f"Using private export root: {SETTINGS.export_root}")
    logger.info(f"Using private mobile upload root: {SETTINGS.mobile_upload_root}")
    logger.info(f"Using IIIF base URL: {iiif_base_url}")
    logger.info(f"Using Media base URL: {media_base_url}")
    logger.info(f"Using Oldap API URL: {oldap_api_url}")

    app_version, app_version_source = detect_app_version()
    app.config["APP_VERSION"] = app_version
    app.config["APP_VERSION_SOURCE"] = app_version_source
    logger.info(f"Using app version: {app_version} ({app_version_source})")

    token_codec = TokenCodec.from_environment()

    def allowed_cors_origin() -> Optional[str]:
        """Return the response origin for this request when CORS is allowed."""
        origin = request.headers.get("Origin", "").strip()
        if not origin:
            return None
        if "*" in cors_origins:
            return "*"
        if origin in cors_origins:
            return origin
        return None

    # ------------------------------------------------------------------
    # Access-token authentication for upload operations.
    # ------------------------------------------------------------------
    def require_access_token() -> tuple[str, AuthorizationContext]:
        """Validate a Bearer access token and return its authorization context."""
        auth = request.headers.get("Authorization", "")
        parts = auth.split()
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            abort(401, description="Missing or invalid Authorization header")
        token = parts[1]
        try:
            return token, token_codec.decode_access_token(token)
        except OldapErrorConfiguration as error:
            app.logger.error("Access-token verification is not configured: %s", error)
            abort(503, description="Authentication service unavailable")
        except OldapError:
            abort(401, description="Invalid or expired access token")

    def authenticate_mobile_access_token(token: str) -> MobileAccessIdentity:
        """Validate a mobile access token without exposing legacy HTML errors."""

        try:
            authorization = token_codec.decode_access_token(token)
        except OldapErrorConfiguration as error:
            app.logger.error(
                "Mobile access-token verification is not configured: %s", error
            )
            raise MobileUploadError(
                503,
                "authentication_unavailable",
                "Authentication service is temporarily unavailable",
                retryable=True,
            ) from error
        except OldapError as error:
            raise MobileUploadError(
                401,
                "authentication_invalid",
                "Access token is invalid or expired",
            ) from error
        return MobileAccessIdentity(
            user_id=str(authorization.userId), user_iri=str(authorization.userIri)
        )

    register_mobile_upload_routes(
        app,
        MOBILE_UPLOAD_REGISTRY,
        authenticate_mobile_access_token,
        OldapMobileStagingVerifier(oldap_api_url),
    )

    def decode_optional_query_token() -> Optional[dict]:
        """Decode a supplied capability; only absent tokens allow public lookup.

        Empty, duplicate, invalid and expired tokens fail closed, so a failed
        authenticated request cannot silently become an anonymous request.
        """
        if "token" not in request.args:
            return None
        tokens = request.args.getlist("token")
        if len(tokens) != 1 or not tokens[0]:
            abort(403, description="Invalid media capability")
        tok = tokens[0]
        try:
            return token_codec.decode_media_token(tok)
        except OldapErrorConfiguration as error:
            app.logger.error("Media-token verification is not configured: %s", error)
            abort(503, description="Media authorization unavailable")
        except OldapError:
            abort(403, description="Invalid or expired media capability")

    @app.get("/health")
    @app.get("/status")
    def health_status():
        return (
            jsonify(
                {
                    "status": "ok",
                    "service": "oldap-mediahelper",
                    "version": app.config.get("APP_VERSION", "unknown"),
                    "versionSource": app.config.get("APP_VERSION_SOURCE", "default"),
                }
            ),
            200,
        )

    def import_error(status: int, code: str, message: str):
        """Return the closed media-ingest error contract without sensitive data."""
        supplied = request.headers.get("X-Upload-Request-Id", "")
        try:
            request_id = str(UUID(supplied)) if supplied else str(uuid4())
        except ValueError:
            request_id = str(uuid4())
        response = jsonify(
            {"code": code, "message": message[:500], "requestId": request_id}
        )
        response.status_code = status
        response.headers["Cache-Control"] = "no-store"
        if status == 401:
            response.headers["WWW-Authenticate"] = "Bearer"
        return response

    @app.get("/internal/imports/<import_id>/records/<record_type>")
    def get_import_record(import_id: str, record_type: str):
        """Return exact immutable validation JSON to authenticated oldap-api."""

        try:
            authorize_record_token(request.headers.get("Authorization"), import_id)
        except (ImportRecordAuthorizationError, ValueError):
            response = jsonify({"message": "Import records authorization required."})
            response.status_code = 401
            response.headers["WWW-Authenticate"] = "Bearer"
            response.headers["Cache-Control"] = "no-store"
            return response
        try:
            content, digest = IMPORT_RECORD_STORE.read(import_id, record_type)
        except ValueError:
            return jsonify({"message": "Unknown import record type."}), 404
        except FileNotFoundError:
            return jsonify({"message": "Import record not found."}), 404
        except ImportRecordError:
            app.logger.error("import_record_inconsistent importId=%s", import_id)
            return jsonify({"message": "Import record unavailable."}), 409
        response = Response(content, status=200, content_type="application/json")
        response.headers["Cache-Control"] = "no-store"
        response.headers["Digest"] = digest_header(digest)
        return response

    @app.post("/internal/export-sources/resolve")
    def resolve_export_source_originals():
        """Resolve a bounded batch of API-authorized local media originals."""

        try:
            authorize_export_source_token(request.headers.get("Authorization"))
        except ExportSourceAuthenticationUnavailable:
            app.logger.error("Export source authentication is not safely configured.")
            response = jsonify({"message": "Export source service unavailable."})
            response.status_code = 503
            response.headers["Cache-Control"] = "no-store"
            return response
        except ExportSourceAuthorizationError:
            response = jsonify({"message": "Export source authorization required."})
            response.status_code = 401
            response.headers["WWW-Authenticate"] = "Bearer"
            response.headers["Cache-Control"] = "no-store"
            return response

        try:
            references = parse_export_source_request(request.get_json(silent=True))
            sources = resolve_export_sources(IMAGE_ROOT, references)
        except ExportSourceRequestError:
            response = jsonify({"message": "Invalid export source request."})
            response.status_code = 400
        except ExportSourceNotFoundError:
            response = jsonify({"message": "Export source original not found."})
            response.status_code = 404
        except ExportSourceConflictError:
            response = jsonify({"message": "Export source identity conflict."})
            response.status_code = 409
        else:
            app.logger.info("export_sources_resolved itemCount=%d", len(sources))
            response = jsonify({"items": [source.to_dict() for source in sources]})
            response.status_code = 200
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.route("/auth/exports/<export_id>/archive", methods=["GET", "HEAD"])
    def authorize_export_archive(export_id: str):
        """Authorize Caddy to serve one exact immutable finalized ZIP."""

        try:
            authorize_export_download(request.args.get("token"), export_id)
        except ExportDownloadAuthenticationUnavailable:
            app.logger.error("Export download authentication is not safely configured.")
            response = jsonify({"message": "Export download unavailable."})
            response.status_code = 503
            response.headers["Cache-Control"] = "no-store"
            return response
        except (ExportDownloadAuthorizationError, ValueError):
            response = jsonify({"message": "Export download authorization required."})
            response.status_code = 401
            response.headers["WWW-Authenticate"] = "Bearer"
            response.headers["Cache-Control"] = "no-store"
            return response
        try:
            artifact = EXPORT_ARTIFACT_STORE.resolve(export_id)
        except FileNotFoundError:
            response = jsonify({"message": "Export artifact not found."})
            response.status_code = 404
            response.headers["Cache-Control"] = "no-store"
            return response
        except ExportArtifactError:
            app.logger.error("export_artifact_inconsistent exportId=%s", export_id)
            response = jsonify({"message": "Export artifact unavailable."})
            response.status_code = 409
            response.headers["Cache-Control"] = "no-store"
            return response

        response = Response(status=200)
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Oldap-Internal-Path"] = str(
            artifact.archive_path.resolve(strict=True)
        )
        response.headers["X-Oldap-Content-Type"] = "application/zip"
        response.headers["X-Oldap-Content-Disposition"] = content_disposition_header(
            "attachment", f"oldap-export-{export_id}.zip"
        )
        response.headers["X-Oldap-Digest"] = export_digest_header(
            artifact.evidence.archive_sha256
        )
        response.headers["X-Oldap-Cors-Allow-Origin"] = allowed_cors_origin() or ""
        return response

    def upload_bearer_token() -> str | None:
        """Parse a strict Authorization Bearer header for SIP upload only."""
        parts = request.headers.get("Authorization", "").split()
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            return None
        return parts[1]

    @app.put("/imports/<import_id>/sip")
    def put_import_sip(import_id: str):
        """Stream one authorized ZIP into atomically finalized quarantine."""
        token = upload_bearer_token()
        if token is None:
            return import_error(
                401, "UPLOAD_AUTH_REQUIRED", "Upload authorization required."
            )
        try:
            capability = decode_upload_capability(token, import_id)
        except UploadAuthenticationUnavailable:
            app.logger.error("ZIP upload authentication is not safely configured.")
            return import_error(
                503, "UPLOAD_AUTH_UNAVAILABLE", "Upload service unavailable."
            )
        except InvalidUploadCapability:
            return import_error(
                401, "UPLOAD_AUTH_INVALID", "Invalid or expired upload authorization."
            )
        except UploadCapabilityMismatch:
            return import_error(
                403,
                "UPLOAD_AUTH_MISMATCH",
                "Upload authorization does not match this import.",
            )
        except ValueError:
            return import_error(
                400, "IMPORT_ID_INVALID", "importId must be a canonical UUID."
            )

        if request.mimetype != "application/zip":
            return import_error(
                415, "ZIP_MEDIA_TYPE_REQUIRED", "Content-Type must be application/zip."
            )
        raw_length = request.headers.get("Content-Length")
        raw_request_id = request.headers.get("X-Upload-Request-Id")
        try:
            declared_size = int(raw_length or "")
            if str(UUID(str(raw_request_id))) != str(raw_request_id).lower():
                raise ValueError
        except (TypeError, ValueError):
            return import_error(
                400,
                "UPLOAD_HEADERS_INVALID",
                "Valid Content-Length and X-Upload-Request-Id headers are required.",
            )
        if not 1 <= declared_size <= capability.max_bytes:
            return import_error(
                413, "UPLOAD_SIZE_LIMIT", "Upload exceeds its authorized byte limit."
            )

        try:
            validation_bytes = potential_extracted_bytes(
                declared_size,
                maximum_bytes=ZipImportLimits().max_extracted_bytes,
            )
            receipt, replay = QUARANTINE_STORE.store(
                import_id,
                str(raw_request_id).lower(),
                request.stream,
                declared_size_bytes=declared_size,
                max_bytes=capability.max_bytes,
                required_capacity_bytes=declared_size + validation_bytes,
            )
        except UploadTooLarge:
            return import_error(
                413, "UPLOAD_SIZE_LIMIT", "Upload exceeds its authorized byte limit."
            )
        except InvalidZipContent:
            return import_error(
                415, "ZIP_CONTENT_INVALID", "Uploaded content is not a supported ZIP."
            )
        except UploadLengthMismatch:
            return import_error(
                400,
                "UPLOAD_LENGTH_MISMATCH",
                "Uploaded bytes differ from Content-Length.",
            )
        except FinalizedUploadConflict:
            return import_error(
                409, "UPLOAD_ALREADY_FINALIZED", "Import SIP is already finalized."
            )
        except PhysicalCapacityInsufficient as error:
            facts = error.snapshot
            app.logger.warning(
                "import_capacity_rejected importId=%s phase=UPLOAD "
                "requiredBytes=%d freeBytes=%d reserveBytes=%d",
                import_id,
                facts.required_bytes,
                facts.free_bytes,
                facts.reserve_bytes,
            )
            return import_error(
                507,
                "IMPORT_PHYSICAL_CAPACITY_INSUFFICIENT",
                "The import cannot be stored while the required disk reserve is maintained.",
            )
        except OSError as error:
            app.logger.error(
                "Could not finalize import SIP importId=%s error=%s",
                import_id,
                type(error).__name__,
            )
            return import_error(
                500, "UPLOAD_STORAGE_FAILED", "SIP could not be durably stored."
            )

        if receipt.state_notification == "PENDING":
            try:
                receipt = deliver_import_receipt(receipt)
            except CallbackError as error:
                app.logger.warning(
                    "import_callback_pending importId=%s error=%s",
                    import_id,
                    type(error).__name__,
                )

        app.logger.info(
            "import_upload importId=%s sizeBytes=%d replay=%s requestId=%s",
            import_id,
            receipt.size_bytes,
            replay,
            receipt.upload_request_id,
        )
        response = jsonify(receipt.to_dict())
        response.status_code = 200 if replay else 201
        response.headers["Cache-Control"] = "no-store"
        if not replay:
            response.headers["Location"] = f"/imports/{import_id}/sip"
        return response

    @app.get("/auth/asset/<asset_id>")
    @app.get("/auth/asset/<asset_id>/<which>")
    def auth_asset(asset_id: str, which: str = "derived"):
        """
        Authorize + resolve an opaque asset URL to an internal on-disk path.

        Intended for Caddy `auth_request`. On success returns 204 with:
          - X-OLDAP-Internal-Path: absolute file path (URI-escaped for 3D models)
          - X-OLDAP-Content-Type: best-effort MIME type
          - X-OLDAP-Content-Disposition: inline; filename="..."

        Public URL shape (served by Caddy):
          /asset/<assetId>            -> derived
          /asset/<assetId>/derived     -> derived
          /asset/<assetId>/original    -> original
        """
        try:
            asset_id = validate_asset_path_segment(asset_id)
        except ValueError:
            abort(403, description="Invalid asset identifier")

        which = (which or "derived").lower().strip()
        if which == "":
            which = "derived"
        if which not in ("derived", "original"):
            abort(404, description="Invalid asset variant")

        claims = decode_optional_query_token()

        resolved_path = None
        derivative_name = None
        original_name = None
        protocol = None
        requested_derivative = request.args.get("derivative", "").strip()

        if claims:

            def _first_claim(v):
                return v[0] if isinstance(v, list) and v else v

            resolved_path = _first_claim(claims.get("path"))
            derivative_name = _first_claim(claims.get("derivativeName"))
            original_name = _first_claim(claims.get("originalName"))
            protocol = _first_claim(claims.get("protocol"))
            # Accept either established ID field, but never conflicting IDs.
            identifiers = [claims[key] for key in ("id", "assetId") if key in claims]
            if not identifiers or any(value != asset_id for value in identifiers):
                abort(403, description="Media capability does not match asset")

        if not claims:
            try:
                mo_client = OldapClient(
                    oldap_api_url=oldap_api_url, projectId=None, token=None
                )
                mo = mo_client.get_mediaobject_by_assetid_unknown(asset_id)
            except requests.exceptions.HTTPError as exc:
                if getattr(exc.response, "status_code", None) == 404:
                    abort(404, description="MediaObject not found")
                app.logger.error(
                    f"OLDAP lookup HTTP error for asset_id={asset_id}: {exc}"
                )
                abort(502, description="Upstream OLDAP API error")
            except Exception as exc:
                app.logger.error(f"OLDAP lookup failed for asset_id={asset_id}: {exc}")
                abort(502, description="Upstream OLDAP API error")

            if mo is None:
                abort(404, description="MediaObject not found")

            # Some OLDAP endpoints may return single values as 1-element lists; normalize.
            def _first(v):
                if isinstance(v, list):
                    return v[0] if v else None
                return v

            resolved_path = _first(mo.get("shared:path") or mo.get("path"))
            derivative_name = _first(
                mo.get("shared:derivativeName") or mo.get("derivativeName")
            )
            original_name = _first(
                mo.get("shared:originalName") or mo.get("originalName")
            )
            protocol = _first(mo.get("shared:protocol") or mo.get("protocol"))

        # Match the existing SIPI minimum (DATA_RESTRICTED=1). A signed
        # capability is not sufficient without a valid OLDAP permission value.
        # Apply the same check to anonymous API responses; never coerce booleans,
        # floats or strings into a grant. Future restricted representations need
        # a separate policy decision, not an implicit change to this threshold.
        permission = (claims if claims is not None else mo).get("permval")
        if type(permission) is not int or not 1 <= permission <= 6:
            abort(403, description="Insufficient media permission")

        # IIIF media may expose the uploaded original through /asset/.../original
        # for download, while derived IIIF delivery stays delegated to Cantaloupe.
        if protocol and str(protocol).lower() == "iiif" and which != "original":
            abort(403, description="IIIF derivatives are not served via /asset")
        if protocol and str(protocol).lower() not in ("http", "iiif"):
            abort(403, description="Asset not served via HTTP")

        if not resolved_path:
            abort(404, description="Missing path information")

        try:
            base_rel = safe_subpath(str(resolved_path))
        except ValueError:
            abort(403, description="Invalid stored path")

        if which == "derived":
            if requested_derivative:
                filename = Path(requested_derivative).name
                if filename != requested_derivative:
                    abort(403, description="Invalid derivative filename")
            else:
                if not derivative_name:
                    abort(404, description="Missing derivativeName")
                filename = Path(str(derivative_name)).name
            internal = (
                IMAGE_ROOT / base_rel / asset_id / "derived" / filename
            ).resolve()
        else:
            if not original_name:
                abort(404, description="Missing originalName")
            filename = Path(str(original_name)).name
            internal = (
                IMAGE_ROOT / base_rel / asset_id / "original" / filename
            ).resolve()

        # Ensure the resolved file is within IMAGE_ROOT (no traversal)
        try:
            internal.relative_to(IMAGE_ROOT.resolve())
        except Exception:
            abort(403, description="Resolved path escapes media root")

        app.logger.info(
            "auth_asset asset_id=%s which=%s requested_derivative=%s resolved=%s",
            asset_id,
            which,
            requested_derivative or "<default>",
            internal,
        )
        if not internal.exists() or not internal.is_file():
            abort(404, description="Asset file not found")

        # Use the resolved file so JPEG previews retain their own type and
        # prepared model responses do not depend on the host MIME database.
        model_mime = MODEL_MIME_TYPES.get(internal.suffix.casefold()[1:])
        mime = (
            model_mime
            or mimetypes.guess_type(str(internal))[0]
            or "application/octet-stream"
        )

        resp = app.response_class(status=204)
        disposition = "attachment" if request.args.get("download") == "1" else "inline"
        internal_path = str(internal)
        content_disposition = content_disposition_header(disposition, filename)
        if model_mime:
            # Escape URI delimiters in original names for Caddy rewrites.
            internal_path = quote(internal_path)
            if not filename.isascii():
                # WSGI headers cannot carry arbitrary Unicode. Preserve the
                # name using RFC 6266 with an ASCII fallback.
                fallback = "".join(c if c.isascii() else "_" for c in filename)
                content_disposition = content_disposition_header(disposition, fallback)
                content_disposition += f"; filename*=UTF-8''{quote(filename, safe='')}"
        resp.headers["X-OLDAP-Internal-Path"] = internal_path
        resp.headers["X-OLDAP-Content-Type"] = mime
        resp.headers["X-OLDAP-Content-Disposition"] = content_disposition
        if cors_origin := allowed_cors_origin():
            resp.headers["X-OLDAP-Cors-Allow-Origin"] = cors_origin
        return resp

    # ------------------------------------------------------------------
    # /upload endpoint
    # ------------------------------------------------------------------
    @app.post("/upload")
    def upload():
        """Store one media asset and create or enrich its OLDAP resource.

        The legacy/default mode creates a new resource and accepts arbitrary
        ontology metadata from the multipart form. When ``existingResourceIri``
        is supplied, the handler instead attaches the generated local asset to
        that existing MediaObject and changes only server-managed media facts.
        """
        required_form_fields = {
            "resourceClass",
            "projectId",
            "path",
            "identifier",
            "targetFormat",
            "attachedToRole",
            "existingResourceIri",
            "stagingAreaIri",
            "stagingFolderIri",
        }

        #
        # Validate the access token and use its minimal authorization context.
        #
        token, authorization = require_access_token()

        resource_class = request.form.get("resourceClass", "shared:MediaObject")
        is_staging_upload = resource_class in {
            "shared:StagingMediaObject",
            "http://oldap.org/shared#StagingMediaObject",
        }

        # get the projectID from the query parameters. It's needed for the OldapClient...
        if (projectId := request.form.get("projectId", None)) is None:
            return jsonify({"message": "Missing projectId field"}), 400

        # create the OldapClient which make the connection to the oldap server and reads the project data
        try:
            client = OldapClient(
                oldap_api_url=oldap_api_url, projectId=projectId, token=token
            )
        except Exception as exc:
            return jsonify({"message": f"Could not connect to oldap: {exc}"}), 400

        existing_resource_iri = (
            request.form.get("existingResourceIri", "").strip() or None
        )
        if is_staging_upload and existing_resource_iri:
            return (
                jsonify({"message": "A Staging upload must create a new resource"}),
                400,
            )
        existing_resource = None

        def existing_scalar(property_iri: str):
            """Normalize OLDAP's scalar-or-singleton-list media response."""
            if existing_resource is None:
                return None
            value = existing_resource.get(property_iri)
            if isinstance(value, list):
                if len(value) > 1:
                    raise ValueError(
                        f"Existing MediaObject has multiple {property_iri} values"
                    )
                return value[0] if value else None
            return value

        if existing_resource_iri:
            try:
                existing_resource = client.get_mediaobject_by_iri(existing_resource_iri)
            except Exception as exc:
                return (
                    jsonify({"message": f"Could not read existing MediaObject: {exc}"}),
                    400,
                )
            if existing_resource is None:
                return jsonify({"message": "Existing MediaObject not found"}), 404
            existing_delivery_fields = {
                "shared:assetId",
                "shared:serverUrl",
                "shared:path",
                "shared:derivativeName",
                "shared:mediaUrl",
            }
            populated_delivery_fields = sorted(
                field
                for field in existing_delivery_fields
                if existing_resource.get(field)
            )
            if populated_delivery_fields:
                return (
                    jsonify(
                        {
                            "message": (
                                "Existing MediaObject already has delivery metadata: "
                                + ", ".join(populated_delivery_fields)
                            )
                        }
                    ),
                    409,
                )
            try:
                existing_access_mode = existing_scalar("shared:mediaAccessMode")
                existing_protocol = existing_scalar("shared:protocol")
            except ValueError as exc:
                return jsonify({"message": str(exc)}), 409
            if existing_access_mode not in {None, "local"}:
                return (
                    jsonify(
                        {
                            "message": "Existing MediaObject is not an unbound local asset"
                        }
                    ),
                    409,
                )
            if existing_protocol not in {None, "custom"}:
                return (
                    jsonify(
                        {
                            "message": (
                                "Existing MediaObject already declares a non-placeholder "
                                "delivery protocol"
                            )
                        }
                    ),
                    409,
                )

        # get the projectIri and projectShortName from the project data
        if (projectIri := client.project.get("projectIri")) is None:
            return jsonify({"message": "Could not find project"}), 404
        if (projectShortName := client.project.get("projectShortName")) is None:
            return jsonify({"message": "Could not find projectShortName"}), 404

        # check if the user has the permission to upload images (ADMIN_CREATE permission)
        try:
            permissions = (
                authorization.inProject.get(Iri(projectIri, validate=True)) or set()
            )
        except OldapError:
            return jsonify({"message": f'problem with projectIri "{projectIri}"'}), 404
        if AdminPermission.ADMIN_CREATE not in permissions:
            return (
                jsonify({"message": "You don't have permission to upload images"}),
                403,
            )

        if "file" not in request.files:
            return jsonify({"message": "Missing file field"}), 400

        # Check if the post request has the file part
        upload_file = request.files["file"]
        if not upload_file.filename:
            return jsonify({"message": "No file selected for uploading"}), 400

        staging_target = None
        if is_staging_upload:
            staging_area_iri = request.form.get("stagingAreaIri", "").strip()
            staging_folder_iri = request.form.get("stagingFolderIri", "").strip()
            if not staging_area_iri or not staging_folder_iri:
                return (
                    jsonify(
                        {
                            "message": (
                                "stagingAreaIri and stagingFolderIri are required "
                                "for a Staging upload"
                            )
                        }
                    ),
                    400,
                )
            if request.form.get("path") or request.form.get("attachedToRole"):
                return (
                    jsonify(
                        {
                            "message": (
                                "path and attachedToRole are server-owned for a "
                                "Staging upload"
                            )
                        }
                    ),
                    400,
                )
            try:
                staging_target = client.authorize_staging_upload(
                    staging_area_iri, staging_folder_iri
                )
                fpath = str(staging_target["mediaPath"])
                roles = staging_target["attachedToRole"]
                quota_bytes = int(staging_target["quotaBytes"])
                if (
                    not fpath
                    or not isinstance(roles, dict)
                    or not roles
                    or quota_bytes <= 0
                ):
                    raise ValueError("Incomplete Staging upload configuration")
            except Exception as exc:
                status = getattr(exc, "status_code", None) or getattr(
                    getattr(exc, "response", None), "status_code", None
                )
                return (
                    jsonify({"message": f"Staging target authorization failed: {exc}"}),
                    status if status in {400, 403, 404, 409} else 502,
                )
        else:
            fpath = request.form.get("path", None)
            roles = {}
            roles_json = request.form.get("attachedToRole")
            if roles_json:
                try:
                    roles = json.loads(roles_json)
                except json.JSONDecodeError:
                    return (
                        jsonify({"message": "attachedToRole must be valid JSON"}),
                        400,
                    )

        # User-provided subpath (relative)
        try:
            _ = safe_subpath(fpath)  # validates; actual Path building happens later
        except ValueError as exc:
            return jsonify({"message": str(exc)}), 400

        # Preserve legacy request routing while representing it explicitly as
        # untrusted MIME/filename classification rather than content evidence.
        try:
            classification = classify_upload(
                upload_file.filename,
                upload_file.mimetype,
                request.form.get("targetFormat"),
            )
        except ValueError as exc:
            return jsonify({"message": str(exc)}), 400
        media_type = classification.media_type

        original_name = Path(upload_file.filename).name
        is_spz = classification.target_format == "spz"
        if is_spz:
            # This gate affects new single-file writes only, never asset reads.
            if os.environ.get("SPZ_UPLOADS_ENABLED", "").strip().lower() != "true":
                return jsonify({"message": "SPZ uploads are disabled."}), 403
            if (
                len(request.form.getlist("targetFormat")) != 1
                or sum(1 for _ in request.files.items(multi=True)) != 1
            ):
                return (
                    jsonify({"message": "Expected one SPZ file and one targetFormat."}),
                    400,
                )
        if media_type is MediaType.MODEL3D:
            model_label = classification.target_format.upper()
            # Browsers may supply a Windows or POSIX path. Use the same basename
            # for storage, OLDAP lookup, downloads and original export.
            original_name = Path(upload_file.filename.replace("\\", "/")).name
            if (
                Path(original_name).suffix.casefold()
                != f".{classification.target_format}"
                or len(original_name.encode("utf-8")) > 255
                or not original_name.isprintable()
            ):
                return jsonify({"message": f"Invalid {model_label} filename."}), 400
            # Werkzeug has already spooled this part. Bound the second copy and
            # the parser workload by actual bytes, not the client Content-Length.
            size = upload_file.stream.seek(0, os.SEEK_END)
            upload_file.stream.seek(0)
            if size > (MAX_SPZ_BYTES if is_spz else MAX_GLB_BYTES):
                return (
                    jsonify({"message": f"{model_label} file exceeds the size limit."}),
                    413,
                )
            if staging_target is not None and size > quota_bytes:
                return (
                    jsonify(
                        {"message": "The uploaded file exceeds the StagingArea quota."}
                    ),
                    413,
                )

        # Identifier to be used for IIIF
        identifier = request.form.get("identifier")
        if not identifier:
            # If none provided, just generate a UUID – you may want to use
            # an OLDAP resource ID instead.
            identifier = str(generate(size=12))
        try:
            identifier = validate_asset_identifier(identifier)
        except ValueError as exc:
            return jsonify({"message": str(exc)}), 400

        # Reserve a create-only asset directory before writing any bitstreams.
        try:
            layout = reserve_asset_layout(
                IMAGE_ROOT,
                projectShortName,
                media_type.value,
                fpath,
                identifier,
            )
        except StoragePathEscapeError as exc:
            return jsonify({"message": str(exc)}), 403
        except AssetAlreadyExistsError:
            return (
                jsonify({"message": f'Asset identifier "{identifier}" already exists'}),
                409,
            )
        except OSError as exc:
            return (
                jsonify({"error": f"Could not initialize asset directory: {exc}"}),
                500,
            )

        asset_base_rel = layout.base_relative
        asset_root = layout.root
        original_dir = layout.original
        derived_dir = layout.derived

        # Keep original extension for tmp and store original as received
        orig_ext = Path(upload_file.filename).suffix or ".dat"

        original_path = original_dir / original_name

        try:
            # Each operation gets an unpredictable directory. Concurrent jobs
            # can therefore never share a temporary filename.
            with operation_workspace(IMAGE_ROOT / "_tmp", identifier) as workspace:
                tmp_path = workspace / f"source{orig_ext}"

                # Save once, validate from quarantine-like work storage, then
                # copy the original while calculating its integrity metadata.
                try:
                    upload_file.save(tmp_path)
                    with tmp_path.open("rb") as source_handle:
                        header = source_handle.read(4096)
                    if (
                        header.startswith(b"glTF")
                        and media_type is not MediaType.MODEL3D
                    ):
                        raise ModelValidationError("GLB content requires a GLB upload.")
                    # No other single-file route accepts a gzip stream. In
                    # particular, a PDF marker in compressed data is not a PDF.
                    if header.startswith(b"\x1f\x8b") and not is_spz:
                        raise ModelValidationError("Unexpected gzip content.")
                    if is_spz:
                        validate_spz(tmp_path)
                    elif media_type is MediaType.MODEL3D:
                        validate_glb(tmp_path)

                    heif_variant = detect_heif_variant(header)
                    heif_claimed = Path(
                        upload_file.filename
                    ).suffix.casefold() in HEIF_EXTENSION_MIME_TYPES or upload_file.mimetype.lower() in {
                        "image/heic",
                        "image/heif",
                    }
                    if heif_claimed and heif_variant is None:
                        shutil.rmtree(asset_root, ignore_errors=True)
                        return (
                            jsonify(
                                {
                                    "message": (
                                        "The uploaded file is not a supported "
                                        "HEIF/HEIC still image."
                                    )
                                }
                            ),
                            400,
                        )
                    if heif_variant is not None:
                        if media_type is not MediaType.IMAGE:
                            shutil.rmtree(asset_root, ignore_errors=True)
                            return (
                                jsonify(
                                    {
                                        "message": "HEIF/HEIC content must be uploaded as an image."
                                    }
                                ),
                                400,
                            )
                        if (
                            probe_heif_page_count(
                                tmp_path,
                                image_loader=DERIVATIVE_PROCESSOR.vips_loader,
                            )
                            != 1
                        ):
                            raise InvalidHeifError(
                                "Multi-image HEIF files are not supported."
                            )
                        classification = replace(
                            classification, original_mime_type=heif_variant[0]
                        )
                    if media_type == MediaType.DOCUMENT:
                        probe_pdf_structure(tmp_path)
                    stored_original = store_original_with_sha256(
                        tmp_path, original_path
                    )
                    if (
                        staging_target is not None
                        and stored_original.size_bytes > quota_bytes
                    ):
                        shutil.rmtree(asset_root, ignore_errors=True)
                        return (
                            jsonify(
                                {
                                    "message": (
                                        "The uploaded file exceeds the StagingArea quota."
                                    )
                                }
                            ),
                            413,
                        )
                except ModelValidationUnavailable:
                    shutil.rmtree(asset_root, ignore_errors=True)
                    return (
                        jsonify({"message": f"{model_label} validation unavailable."}),
                        503,
                    )
                except (
                    InvalidPdfError,
                    InvalidImageError,
                    InvalidHeifError,
                    ModelValidationError,
                ) as exc:
                    shutil.rmtree(asset_root, ignore_errors=True)
                    return jsonify({"message": str(exc)}), 400
                except Exception as exc:
                    shutil.rmtree(asset_root, ignore_errors=True)
                    return (
                        jsonify({"error": f"Could not store uploaded file: {exc}"}),
                        500,
                    )

                try:
                    DERIVATIVE_PROCESSOR.logger = app.logger
                    derivative_result = DERIVATIVE_PROCESSOR.generate(
                        tmp_path,
                        derived_dir,
                        classification,
                    )
                except (InvalidPdfError, InvalidImageError) as exc:
                    shutil.rmtree(asset_root, ignore_errors=True)
                    return jsonify({"message": str(exc)}), 400
                except Exception as exc:
                    # The directory is owned exclusively by this upload, so a
                    # failed derivative can be removed without touching others.
                    shutil.rmtree(asset_root, ignore_errors=True)
                    return jsonify({"error": str(exc)}), 500
        except OSError as exc:
            shutil.rmtree(asset_root, ignore_errors=True)
            return (
                jsonify({"error": f"Could not initialize upload workspace: {exc}"}),
                500,
            )

        out_path = derivative_result.primary
        derivative_name = out_path.name
        thumbnail_by_name = {path.name: path for path in derivative_result.thumbnails}
        thumb128_path = thumbnail_by_name.get("thumb128.jpg")
        thumb256_path = thumbnail_by_name.get("thumb256.jpg")

        # Cantaloupe identifier is the relative path from IMAGE_ROOT
        iiif_id = identifier
        # iiif_base_url is expected to already end with /iiif/3/ (see env default)
        iiif_info_url = f"{iiif_base_url}{iiif_id}/info.json"
        asset_url = f"{media_base_url}asset/{identifier}"
        thumb128_url = f"{asset_url}?derivative=thumb128.jpg"
        thumb256_url = f"{asset_url}?derivative=thumb256.jpg"

        # Preserve legacy metadata conventions for existing media types.
        metadata_name = (
            original_name if media_type is MediaType.MODEL3D else upload_file.filename
        )
        resource_data: dict[str, str | list[str]] = {
            "dcterms:type": classification.dcterms_type,
            "shared:originalName": metadata_name,
            "shared:originalMimeType": classification.original_mime_type,
            # For images, serverUrl is the IIIF base; for other media, it is the Caddy base.
            "shared:serverUrl": (
                iiif_base_url if media_type == MediaType.IMAGE else media_base_url
            ),
            # New canonical key
            "shared:assetId": identifier,
            "shared:protocol": classification.protocol,
            "shared:derivativeName": derivative_name,
            # Store the logical folder (relative to IMAGE_ROOT) for later retrieval / housekeeping
            "shared:path": asset_base_rel.as_posix(),
            "shared:mediaAccessMode": "local",
            "shared:checksum": stored_original.sha256,
        }
        if existing_resource is None:
            if roles:
                resource_data["attachedToRole"] = roles
            # Clients may repeat calculated fields, but cannot relabel e.g. a
            # PDF as a validated model. Exclude both OLDAP property spellings.
            managed = set(resource_data)
            if media_type is MediaType.MODEL3D:
                # A local model and its optional preview share the same ACL.
                managed.update({"shared:mediaUrl", "shared:thumbnailUrl"})
            for key in request.form.keys():
                canonical = key.replace(
                    "http://oldap.org/shared#", "shared:", 1
                ).replace("http://purl.org/dc/terms/", "dcterms:", 1)
                if key not in required_form_fields and canonical not in managed:
                    resource_data[key] = request.form.getlist(key)
            if staging_target is not None:
                # These relations are authoritative results of the OLDAP target
                # check and are deliberately assigned after client metadata.
                resource_data["shared:inStagingArea"] = staging_target["stagingAreaIri"]
                resource_data["shared:inStagingFolder"] = staging_target[
                    "stagingFolderIri"
                ]
                resource_data["shared:stagingStatus"] = "shared:StagingStatusNew"

        if existing_resource is not None:
            try:
                conflicts = {
                    property_iri: {
                        "existing": existing_value,
                        "uploaded": uploaded_value,
                    }
                    for property_iri, uploaded_value in resource_data.items()
                    if (existing_value := existing_scalar(property_iri)) is not None
                    and str(existing_value) != str(uploaded_value)
                    and not (
                        property_iri == "shared:protocol"
                        and str(existing_value) == "custom"
                    )
                }
            except ValueError as exc:
                shutil.rmtree(asset_root, ignore_errors=True)
                return jsonify({"message": str(exc)}), 409
            if conflicts:
                shutil.rmtree(asset_root, ignore_errors=True)
                return (
                    jsonify(
                        {
                            "message": "Uploaded file conflicts with existing media metadata",
                            "conflicts": conflicts,
                        }
                    ),
                    409,
                )

            resource_data = {
                property_iri: value
                for property_iri, value in resource_data.items()
                if existing_scalar(property_iri) is None
                or (
                    property_iri == "shared:protocol"
                    and str(existing_scalar(property_iri)) == "custom"
                )
            }
        try:
            if existing_resource_iri:
                response = client.update_resource(existing_resource_iri, resource_data)
            else:
                response = client.create_resource(
                    resource=resource_class, resource_data=resource_data
                )
            if not isinstance(response, dict) or not response.get("iri"):
                raise RuntimeError("Missing OLDAP registration IRI.")
        except OldapApiError as exc:
            shutil.rmtree(asset_root, ignore_errors=True)
            operation = "update" if existing_resource_iri else "create"
            return (
                jsonify(
                    {
                        "message": exc.detail,
                        "error": f"Failed to {operation} OLDAP resource: {exc.detail}",
                    }
                ),
                exc.status_code if exc.status_code in {400, 403, 404, 409} else 502,
            )
        except Exception as exc:
            # The directory is exclusively owned by this upload, so failed
            # registration must not leave an unaddressable partial asset.
            shutil.rmtree(asset_root, ignore_errors=True)
            operation = "update" if existing_resource_iri else "create"
            return (
                jsonify({"error": f"Failed to {operation} OLDAP resource: {exc}"}),
                500,
            )

        return jsonify(
            {
                "identifier": identifier,
                "assetId": identifier,
                "imageId": identifier,  # backwards compatibility
                "iri": response["iri"],
                "attachedToExistingResource": existing_resource_iri is not None,
                "originalName": metadata_name,
                "originalMimeType": classification.original_mime_type,
                "checksum": stored_original.sha256,
                "derivativeName": derivative_name,
                "mediaType": media_type.value,
                "dctermsType": classification.dcterms_type,
                "protocol": classification.protocol,
                "iiifInfoUrl": (
                    None if media_type is MediaType.MODEL3D else iiif_info_url
                ),
                "assetUrl": asset_url,
                "storedPath": asset_base_rel.as_posix(),
                "thumb128Name": (
                    thumb128_path.name if thumb128_path is not None else None
                ),
                "thumb256Name": (
                    thumb256_path.name if thumb256_path is not None else None
                ),
                "thumb128Url": thumb128_url if thumb128_path is not None else None,
                "thumb256Url": thumb256_url if thumb256_path is not None else None,
                "stagingAreaIri": (
                    staging_target["stagingAreaIri"] if staging_target else None
                ),
                "stagingFolderIri": (
                    staging_target["stagingFolderIri"] if staging_target else None
                ),
            }
        )

    @app.delete("/upload/<asset_id>")
    @app.delete("/upload/<asset_id>/trash", defaults={"trash_only": True})
    def delete(asset_id, trash_only=False):
        """Delete an OLDAP media resource and its local asset files.

        A Staging discard supplies ``expectedResourceIri`` and
        ``stagingOnly=true``. The media lookup must then resolve that exact
        resource and expose Staging membership before any mutation occurs.
        The Trash route also binds the current system folder in the OLDAP delete
        transaction. The authoritative deletion must succeed before files are withdrawn.
        Conflicts and ambiguous responses leave originals continuously available;
        filesystem cleanup failures after logical deletion report cleanupPending.
        """
        # Deletion is a mutating upload operation and therefore accepts only a
        # strictly validated OLDAP access token, never a media capability.
        token, _ = require_access_token()
        try:
            asset_id = validate_asset_path_segment(asset_id)
        except ValueError:
            return jsonify({"error": "Invalid asset identifier"}), 400

        expected_resource_iri = request.args.get("expectedResourceIri", "").strip()
        expected_trash = request.args.get("expectedTrashFolderIri", "").strip()
        if trash_only and not expected_trash:
            return jsonify({"error": "expectedTrashFolderIri is required"}), 400
        staging_only = (
            trash_only or request.args.get("stagingOnly", "").lower() == "true"
        )
        if staging_only and not expected_resource_iri:
            return (
                jsonify(
                    {"error": "expectedResourceIri is required for Staging discard"}
                ),
                400,
            )

        lookup_value = expected_resource_iri or asset_id
        lookup_kind = "iri" if expected_resource_iri else "id"
        lookup_esc = quote(str(lookup_value), safe="")
        url = f"{oldap_api_url}/data/mediaobject/{lookup_kind}/{lookup_esc}"
        headers = {"Authorization": f"Bearer {token}"}
        try:
            response = requests.get(url, headers=headers, timeout=10)
        except requests.exceptions.Timeout as exc:
            return (
                jsonify({"error": f"Timeout: Failed to fetch OLDAP resource: {exc}"}),
                500,
            )
        except requests.exceptions.RequestException as exc:
            return jsonify({"error": f"Failed to fetch OLDAP resource: {exc}"}), 500
        if response.status_code < 200 or response.status_code >= 300:
            return (
                jsonify({"error": f"Failed to fetch OLDAP resource: {response.text}"}),
                (
                    response.status_code
                    if response.status_code in {400, 403, 404, 409}
                    else 502
                ),
            )
        try:
            res = response.json()
        except ValueError:
            return jsonify({"error": "OLDAP returned an invalid media response"}), 502

        iri = str(res.get("iri") or "")
        stored_asset_id = str(res.get("shared:assetId") or "")
        if not iri or stored_asset_id != asset_id:
            return (
                jsonify(
                    {"error": "The media resource does not match the requested asset"}
                ),
                409,
            )
        if expected_resource_iri and iri != expected_resource_iri:
            return (
                jsonify(
                    {"error": "The media resource identity changed during discard"}
                ),
                409,
            )
        if staging_only and not (
            res.get("shared:inStagingArea")
            and res.get("shared:inStagingFolder")
            and res.get("shared:stagingStatus")
        ):
            return (
                jsonify({"error": "Only a Staging media object may be discarded here"}),
                409,
            )

        #
        # we need the project id (aka projectShortName) which is the prefix of the graph
        #
        graph = res.get("graph", "")
        try:
            graph_qname = Xsd_QName(graph)
        except OldapError:
            return jsonify({"error": f"Invalid graph: {graph}"}), 400
        project_id = (
            graph_qname.prefix
        )  # The graph QName for data is "<projectid>:data"

        #
        # now let's check if the user has the permission to delete the asset
        #
        try:
            permval = int(res.get("permval"))
        except (TypeError, ValueError):
            return jsonify({"error": "OLDAP returned no usable delete permission"}), 502
        if permval < int(DataPermission.DATA_DELETE.numeric):
            return jsonify({"error": f"Insufficient permissions: {permval}"}), 403

        raw_asset_basepath = res.get("shared:path", "")
        if isinstance(raw_asset_basepath, list):
            asset_basepath = raw_asset_basepath[0] if raw_asset_basepath else ""
        else:
            asset_basepath = raw_asset_basepath or ""

        try:
            safe_basepath = safe_subpath(str(asset_basepath))
            unresolved_asset_root = IMAGE_ROOT / safe_basepath / asset_id
            if unresolved_asset_root.is_symlink():
                return jsonify({"error": "Asset root must not be a symbolic link"}), 409
            asset_root = unresolved_asset_root.resolve()
            asset_root.relative_to(IMAGE_ROOT.resolve())
        except ValueError as exc:
            return jsonify({"error": f"Invalid stored path: {exc}"}), 400
        except Exception:
            return jsonify({"error": "Resolved path escapes media root"}), 403

        if not asset_root.is_dir():
            return jsonify({"error": "The asset files are missing"}), 409

        iri_esc = quote(iri, safe="")
        url = f"{oldap_api_url}/data/{project_id}/{iri_esc}"
        try:
            if trash_only:
                url = f"{oldap_api_url}/staging/{project_id}/trash-media/{iri_esc}"
                response = requests.delete(
                    url,
                    allow_redirects=False,
                    params={
                        "expectedTrashFolderIri": expected_trash,
                        "expectedAssetId": asset_id,
                    },
                    headers=headers,
                    timeout=10,
                )
            else:
                response = requests.delete(url, headers=headers, timeout=10)
        except requests.exceptions.RequestException as exc:
            return jsonify({"error": f"Failed to delete OLDAP resource: {exc}"}), 502
        if response.status_code < 200 or response.status_code >= 300:
            return (
                jsonify({"error": f"Failed to delete OLDAP resource: {response.text}"}),
                (
                    response.status_code
                    if response.status_code in {400, 403, 404, 409}
                    else 502
                ),
            )

        if trash_only:
            try:
                receipt = response.json()
            except ValueError:
                receipt = None
            if (
                response.status_code != 200
                or not isinstance(receipt, dict)
                or receipt.get("iri") != iri
                or receipt.get("assetId") != asset_id
            ):
                return (
                    jsonify({"error": "OLDAP did not confirm this Trash deletion"}),
                    502,
                )

        # OLDAP serializes the authoritative incoming-reference/archive checks.
        # Never withdraw an original based on the earlier, potentially stale GET.
        withdrawn_root = asset_root.with_name(f".discard-{asset_id}-{uuid4().hex}")
        cleanup_pending = False
        try:
            # Mobile cleanup must use the same ownership checks and lock as its worker.
            mobile_asset = MOBILE_UPLOAD_REGISTRY.committed_asset_for_legacy_delete(
                asset_id, str(iri), str(safe_basepath)
            )
            if mobile_asset is None:
                asset_root.rename(withdrawn_root)
                shutil.rmtree(withdrawn_root)
            else:
                mobile_spec = MobileAssetSpec(
                    upload_id=mobile_asset.upload_id,
                    client_asset_id=mobile_asset.client_asset_id,
                    original_name=mobile_asset.original_name,
                    original_mime_type=mobile_asset.original_mime_type,
                    byte_length=mobile_asset.byte_length,
                    checksum=mobile_asset.checksum,
                    storage_path=mobile_asset.storage_path,
                    upload_directory=mobile_asset.upload_directory,
                )
                with MOBILE_UPLOAD_REGISTRY.upload_operation_lock(
                    mobile_asset.upload_id
                ):
                    MOBILE_ASSET_STORE.delete_committed(mobile_spec)
        except (OSError, MobileMediaAssetError):
            cleanup_pending = True
            app.logger.exception(
                "Discarded asset cleanup remains pending for %s", asset_id
            )

        return (
            jsonify(
                {
                    "message": f"Discarded asset {asset_id}",
                    "iri": iri,
                    "assetId": asset_id,
                    "cleanupPending": cleanup_pending,
                }
            ),
            200,
        )

    try:
        reconcile_seconds = int(
            os.getenv("OLDAP_IMPORT_CALLBACK_RECONCILE_SECONDS", "0")
        )
    except ValueError:
        reconcile_seconds = 0
        app.logger.error("Import callback reconciliation interval is invalid.")
    if reconcile_seconds > 0:
        try:
            notifier = ImportApiNotifier.from_environment()
            notifier.validate_configuration()
            reconciler = PeriodicCallbackReconciler(
                QUARANTINE_STORE,
                notifier,
                app.logger,
                interval_seconds=reconcile_seconds,
                part_max_age_seconds=int(
                    os.getenv("OLDAP_INGEST_PART_MAX_AGE_SECONDS", "86400")
                ),
            )
            reconciler.start()
            app.extensions["import_callback_reconciler"] = reconciler
            app.logger.info(
                "Import callback reconciliation enabled intervalSeconds=%d",
                reconcile_seconds,
            )
        except (CallbackError, ValueError) as error:
            app.logger.error(
                "Import callback reconciliation unavailable error=%s",
                type(error).__name__,
            )

    return app


# For gunicorn: `gunicorn -b 0.0.0.0:8000 app:app`
app = create_app()
