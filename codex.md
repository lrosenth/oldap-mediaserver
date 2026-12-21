# oldap-mediaserver Codex Context

- [Offline SPZ preparation](docs/spz-preparation.md) builds a pinned converter outside the service and produces private upload candidates. Keep PLY sources, SPZ files and provenance outside Git. The [SPZ v3 upload validator](docs/spz-validation.md) runs in an isolated worker. Enable SPZ_UPLOADS_ENABLED only after verifying compatible readers. SPZ posters, authorized HTTP delivery and original exports are verified on the disposable Fasnacht stack.

- Production serves GLB and SPZ with SPZ uploads enabled on the helper. Preserve the [Production AMD64 pin and gate](docs/spz-validation.md#production-installation-2026-12-21) and the [Caddy asset matcher](docs/glb-validation.md#production-installation-2026-12-21).

- Home serves GLB and SPZ with range-aware Caddy headers and SPZ uploads enabled. Preserve the [Home AMD64 bundle, gate and rollback selections](docs/spz-validation.md#home-installation-2026-12-21) until a published release supersedes them.

- Single-file GLB uploads use separate constrained validation and preview processes. The model3d asset keeps a byte-identical web.glb, optional JPEG thumbnails and standard HTTP asset permissions. See [delivery and local test dependencies](docs/glb-validation.md).

- Mediahelper build/publication (2026-11-10): root and component docker-build/docker-image now only snapshot, build/load and verify AMD64/ARM64; docker-publish/docker-push promote accepted IDs without rebuild or latest updates. Explicit allowlisted contexts and receipts live in ignored build/mediahelper/<version> or IMAGE_BUNDLE. Existing tags fail closed; deployment remains separate. See docs/mediahelper-image-workflow.md. Legacy Cantaloupe Make behavior is unchanged.

- Checkout consolidation (2026-11-10): OLDAP/oldap-mediaserver main is primary and includes the accepted Jena-era authorization, HE-AAC and graceful mobile shutdown changes. Old local edits were identical/superseded and are retained in a named stash plus Git safety archive. Full suite and isolated Docker signal checks pass; only a nondeterministic test and local Poetry workflow were corrected. No deployment/version change. Build/publish separation and local image refresh remain next steps. See docs/consolidation-20261110.md.

- Jena mainline integration (2026-11-09): the accepted migration is integrated into `main` with its complete ancestry. Core runtime/package versions remain the tested RC versions; this Git integration does not publish final 1.0.0 packages or change deployed images. Prior primary ref is retained by `pre-jena-merge-20261109`; this tag records Git history, not the deployed GraphDB baseline. Migration branches and old GraphDB checkouts are retained. Coordinated evidence: ../oldap-setup/docs/jena-mainline-merge-20261109.md. Older pending-merge notes below are historical.

- Graceful mobile shutdown (2026-11-05): SIGTERM/SIGINT finish the owned processing/cleanup/lifecycle unit with leases intact, then stop before another claim; idle waits are interruptible. Ordinary Compose grace is 15 minutes; coordinated home maintenance waits without forced kill and keeps the API available through mobile completion. Home runs candidate `jena-0.2.17-rc1-a7b5d97ba17b-amd64` at `sha256:a1f9b384929050910e13db74bacc876add2f7cb750f1f6531e10fd341bac3ecf`. Public contracts are unchanged; see `docs/mobile-worker-shutdown.md` for behavior, compatibility, migration and acceptance.

- Home activation (2026-11-04): helper and ingest/export/mobile workers now use `lrosenth/oldap-mediahelper:jena-0.2.17-rc1-04c2fd90eb1d-amd64` pinned at `sha256:8078872fa5a366fabed13734994bfee04e4223a85e9ea008de8ef1df7e8e6957`. HE-AAC and strict asset authorization are active; packaged codec and live auth/delivery checks pass. SIPI-2 0.1.0 and Caddy unchanged. Source/rollback evidence: sibling oldap-setup/docs/jena-apps-home.md. Earlier pending-deployment statements below are historical.

- Jena migration checkout: this sibling retains the reviewed HE-AAC and asset-authorization work independently of the GraphDB checkout. `ansible/update-jena-home.yml` performs a home-only, digest-pinned helper/three-worker replacement from installed configuration with rollback. It accepts digest-pinned release tags and the original migration candidates. See ansible/README.md. It preserves SIPI, Caddy, volumes and access keys; legacy mobile SIGINT requires an empty registry. Release provenance is in sibling oldap-setup/docs/jena-apps-home.md.

- Asset authorization correction (2026-10-31): Invalid supplied capabilities fail closed; matching IDs and integer permissions 1..6 required for signed/public resolution. Tokenless public delivery preserved. 374 mediahelper tests plus four subtests pass (20 skipped); owned real HTTP verifies nine asset, 23 API and ten image checks. Source-overlay container verified; rebuilt release/deployment still pending. See docs/asset-authorization.md.

## Optional HTJ2K upload (2026-10-12)

Ordinary `/upload` accepts `targetFormat=htj2k` and registers `master.jph`;
omitted format still means pyramidal TIFF. Both use the same orientation,
8-bit/color normalization. HT output is lossless gray/RGB, with alpha rejected
explicitly; originals remain byte-identical. ZIP/mobile retain their TIFF contract.
`DerivativeProcessor` hands a private normalized TIFF to pinned Grok 20.4.15 CLI
(two threads, 300 s encode deadline, 1024 px tiles, up to six resolutions).
The Docker multistage build installs only tools/libraries/licenses; source hashes
are in `mediaserver/grok/fetch_sources.py`. See `docs/htj2k-upload.md` for requests,
limits and verification. Requires a new mediahelper release; SIPI's existing Grok
reader needs no rebuild. Legacy Cantaloupe is unsuitable for the new masters.

## One-off legacy derivative repair (2026-10-11)

`scripts/repair_image_derivatives.py` audits existing `derived/master.tif` headers;
explicit `--apply --backup-dir` regenerates failures from unambiguous originals
using the shared converter, validates, backs up outside the media tree and atomically
replaces each TIFF. JSONL records include hashes; compatible entries are skipped.
No GraphDB/API changes or automatic migration. Run one instance with repository
writers paused; see docs/repair-image-derivatives.md. Compression remains unchanged.
The real orientation-8 JPEG exposed sequential-decoder failure: shared conversion
now requests random access with revalidation. The script overrides the loader for
compatibility with existing mediahelper images. The upload fix needs the next
mediahelper image release; SIPI needs no changes. Tests use disposable copies only.

## Normalized image derivatives (2026-10-09)

The shared DerivativeProcessor now normalizes originals into SIPI-compatible
upright gray/RGB/RGBA8 pyramidal TIFFs before publication. Embedded profiles are
validated and converted to sRGB; untagged RGB assumes sRGB, gray Gamma 2.2, and
untagged CMYK is rejected. Originals stay bit-identical. Header pixel limits and
post-write IFD validation enforce the contract; native conversion tests run in the
mediahelper runtime. See docs/image-normalization.md and image_normalization.py.
Existing derivatives are not migrated. Locally active since 2026-10-10 as
`lrosenth/oldap-mediahelper:normalization-local-20261010` (runtime version
0.2.14-normalization-local); only mediahelper was recreated. Packaged native and
isolated multipart tests pass; public health/auth checks pass. A normal published
release is still required for VM rollout. No SIPI rebuild.

## SIPI-2 default deployment (2026-10-09)

Local docker-compose.yml and the Ansible Compose template now select SIPI-2 by
default. The root Makefile passes explicit SIPI_IMAGE (lrosenth/sipi-2:0.1.0)
and IIIF_BACKEND=sipi; deploy-vm/home alias production/test with existing inventory
limits. Legacy imageserver/VERSION applies only to IIIF_BACKEND=cantaloupe fallback.
Upload/helper/mobile/ZIP contracts are unchanged. The bundled OLDAP Lua adapter
uses the existing media JWT key and optional anonymous API lookup (enabled here,
fixed positive-grant TTL 600s). Invalid supplied tokens never fall back. Caddy
preserves /iiif/3; SIPI public URL is origin-only. Media mounts are read-only,
UID 10001; sipi_cache is a separate persistent named volume, 1 GiB default.
Default JPEG stays 90/4:4:4; CORS is * without credentialed cookies, configurable.

Ansible backs up the preceding Compose file, replaces changed services without
full-stack shutdown, checks SIPI health internally and an invalid-token 403 through
Caddy (401 for legacy). An optional controller-side sipi_preflight_source is copied,
mounted read-only and triggers image-service recreation on changes. Local fallback
uses docker-compose.cantaloupe.yml; VM fallback uses IIIF_BACKEND=cantaloupe with
the previous IMAGESERVER_TAG. Historical rollback=true stops the whole stack and
must not be confused with image fallback. See docs/sipi-deployment.md.

Local activation uses the tested turbo ARM64 tag in ignored .env. Only imageserver
was recreated; helper/Caddy/MinIO IDs are unchanged. An isolated real-image smoke
passed signed/anonymous JPEG/PNG/WebP, CORS, HEAD, warm-cache denials, restart and
source hash preservation. Public Caddy probes pass. Python suite: 331 passed,
one skipped; Black/Poetry/Ansible syntax and backend/template tests pass. No remote
deployment/publication. Registry lookup returned HTTP 500; a second query stalled,
so release availability remains unverified. Legacy v0.2.1 is not locally installed;
fallback configuration is verified, its runtime must be available before VM rollout.
Next: publish/verify the SIPI multi-architecture release, then deploy-home and
accept real viewer/auth/upload/non-image flows before production.


- Publication local activation (2026-09-13): native API now enables the project-configured publication command with oldaplib 0.7.19. API-only media services run v0.2.12; no duplicate policy on those workers. Shared local API also serves SALSAH-2. Production remains unchanged; user UI acceptance is next. See FasnachtsPage/docs/permissions/archive-roles.md for evidence and backups.

## Purpose
`oldap-mediaserver` provides the media infrastructure around OLDAP. It combines a Flask upload/auth helper, Caddy for public asset delivery, and SIPI-2 for IIIF delivery of pyramidal TIFF images (Cantaloupe retained as fallback).

## Merge integration (2026-09-11)
- Combined mobile lifecycle/reconciliation with archive-safe legacy deletion. Files
  remain available until OLDAP confirms deletion. Mobile assets then use the
  lifecycle worker's exact-owner cleanup and upload lock; cleanup failure is
  reported separately from the committed database deletion. Both regression
  histories are retained. Runtime version remains upstream 0.2.10; deployment
  and coordinated dependency/version selection are separate operator steps.

## Current Architecture
- `mediaserver/app.py` contains the Flask app. It validates uploads, stores originals and derivatives, registers `shared:MediaObject` resources through `oldap-api`, and resolves `/asset/...` requests for Caddy.
- The single-file `/upload` route remains create-oriented by default and also
  accepts an optional `existingResourceIri`. That additive mode attaches a new
  asset only to an authorized MediaObject without delivery metadata, verifies
  existing file identity facts, and updates only missing server-managed media
  properties; it never forwards descriptive fields or changes permissions. An
  unbound `local`/`custom` catalogue placeholder may transition to its generated
  IIIF or HTTP protocol, while any real delivery binding remains immutable.
- The same `/upload` route has a strict `shared:StagingMediaObject` mode for
  one-file preparation workflows. The browser supplies only project, selected
  StagingArea/folder, and file; oldap-api authorizes the target and supplies the
  media path, quota, default role permission, and area/folder relations. Client
  path/role overrides are rejected, the initial status is always
  `shared:StagingStatusNew`, and registration failure removes the new asset.
  OLDAP HTTP validation failures retain their safe response detail and status at
  this boundary, so a browser sees the actionable model error rather than an
  opaque media-server 500 while rollback still removes unpublished files.
- `DELETE /upload/{assetId}` supports an identity-bound Staging discard. The
  caller supplies the expected OLDAP resource IRI and Staging-only flag; the
  media helper verifies resource/asset identity, Staging membership, and delete
  permission, waits for authoritative OLDAP deletion before withdrawing any
  files, and reports `cleanupPending` if subsequent filesystem cleanup fails.
  Rejections/timeouts leave originals continuously available. AS-05 mixed ZIP
  manifests use the existing v1 worker and an additional CSV entry-kind column;
  see `docs/zip-export/v1/README.md`.
- `mediaserver/config.py` parses environment-backed mediahelper settings without
  filesystem or network side effects and freezes the approved ZIP/worker
  security limits. `mediaserver/storage.py` provides the Flask-independent
  storage boundary shared with future ZIP ingest: path validation, exclusive
  asset reservation, isolated operation workspaces, and bit-identical original
  copying with SHA-256 generation.
- `mediaserver/media.py` separates untrusted legacy MIME/filename routing hints
  from typed content-derived audio/PDF probe facts. `mediaserver/derivatives.py`
  owns reusable libvips, FFmpeg, and Poppler processing and returns a typed
  inventory of created delivery files. Neither module imports Flask or an OLDAP
  client; `app.py` composes them and remains responsible for rollback.
- `mediaserver/zip_validation.py` is the network-free Phase 4 structure
  boundary. It parses conventional ZIP central/local metadata before
  decompression, rejects unsafe paths, entry types, optional features and
  portable/NFC collisions, and performs individual streamed all-or-nothing
  extraction with CRC, SHA-256, actual-size and compression-ratio evidence.
- `mediaserver/content_validation.py` sequentially classifies extracted files
  from signatures and enforces the frozen image/audio/video/PDF-A/UTF-8 matrix.
  Pillow, libvips/libheif, FFprobe, pdfinfo, qpdf, and veraPDF produce bounded
  evidence. HEIF/HEIC is restricted to content-identified single still images;
  AVIF and multi-image HEIF collections remain outside the accepted matrix;
  external tools receive a sanitized environment, deadlines, and kernel-limited
  output files. `validation_documents.py` projects complete READY and INVALID
  v1 records from structural and content evidence.
- `mediaserver/ingest_service.py` and `ingest_worker.py` implement the strict
  import-service claim/heartbeat/result boundary and the sequential private
  process. `import_records.py` owns immutable RFC 8785/checksum-bound retained
  records outside temporary ingest; Flask serves them only through the
  import-records JWT boundary. Caddy exposes only the exact read-only retained
  report path required by oldap-api; every other `/internal` route remains
  unrouted.
- `mediaserver/export_service.py`, `export_worker.py`, and
  `export_artifacts.py` implement the ontology-blind ZIP export runtime. The
  sequential worker claims BUILD/CLEANUP tasks, verifies canonical manifests
  and immutable originals, streams Zip64 archives with root-level support
  CSVs, and atomically promotes evidence-bound artifacts in a dedicated
  private export root. Flask validates exact short-lived download capabilities;
  Caddy alone serves the resolved archive from a read-only mount.
  Archive manifests additionally carry a closed `archiveUnits` inventory
  exactly bound to their directory and media containers. The worker does not
  interpret ontology properties; it flattens common fields and opaque profile
  metadata into UTF-8 BOM RFC-4180 `archive-units.csv`.
  The manifest's deployment-selected archive limit is enforced during every
  streamed source/support-file write while the immutable media-side v1 ceiling
  remains 50 GB. Lease/cancellation checkpoints run between copy chunks;
  failures remove the active workspace, and a successful retry removes
  UUID-scoped leftovers from hard process interruptions.
- `mediaserver/parser_sandbox.py` separates hostile parser code from the
  API-aware parent. Production parser children receive no client/claim/secret,
  clear inherited environment, drop to UID/GID 65532 with zero capabilities,
  deny network syscalls through inherited libseccomp, and access only their
  current SIP/workspace until the parent revokes access after exit.
- `mediaserver/oldap_client.py` wraps the OLDAP API calls used by upload and asset resolution.
- `mediaserver/mobile_upload_domain.py`, `mobile_upload_registry.py`,
  `mobile_staging.py`, `mobile_upload_routes.py`, `mobile_media_assets.py`,
  `mobile_media_commit.py`, `mobile_media_lifecycle.py`, and
  `mobile_upload_worker.py` implement the additive,
  deployment-configured `/media/v1` resumable transport. A private SQLite registry
  and upload root bind each permanent `clientAssetId` to its account's immutable
  user IRI and StagingArea, persist exact offsets and idempotency receipts, and
  retain immutable server-resolved `top/Mobile` facts. The mutable login user ID
  remains audit context and is not an ownership key. Current OLDAP permission
  and inbox protection are revalidated before initialization, each accepted
  chunk, and commit acceptance. Bytes are flushed before SQLite advances;
  no-follow recovery truncates only an upload-owned unconfirmed suffix, and
  cancellation first persists its terminal state and pending cleanup, and
  temporary-byte quota remains held until leased physical cleanup succeeds.
  Exact-content reservations are released as soon as cancellation is
  authoritative and safe. Worker
  startup reconciles only canonical UUID upload directories that have no
  durable registry row while holding the same per-upload lock as initialization;
  the running worker repeats that reconciliation every five minutes.
  Registry schema v4 atomically reserves `(StagingArea, SHA-256)` for active
  generations and replaces that claim with a permanent content receipt at
  commit. A new client identity for identical same-area bytes receives a
  privacy-preserving `content-duplicate` result, never an alias to the existing
  asset; another StagingArea remains independent. Receipts survive upload-root
  cleanup. A purpose-authenticated worker consumes immutable OLDAP lifecycle
  events: movement keeps a receipt active, archive makes it permanently
  archived, and intentional staging deletion releases only the checksum after
  exact owner-marked file deletion. Client/upload and duplicate tombstones are
  never removed. The legacy delete route coordinates mobile-owned file removal
  through the same per-upload lock while retaining its existing contract and
  unchanged path for non-mobile assets. Schema-v1/v2 migration backfills
  receipts and deterministic reservations and quarantines conflicting legacy
  work. A dedicated process lock serializes registry creation, migration, and
  startup validation between the Flask service and mobile worker.
  The Step-13C cross-user race regression proves that two authorized owners in
  one StagingArea still create one upload and one private non-alias duplicate
  outcome, including after registry restart.
  Commit replay is state-aware: the same stable key may restart an unleased
  retryable failure from its last durable phase, but cannot revive cancelled or
  non-retryable work. If a cancelled or safely expired generation is explicitly
  replaced for the same owner, StagingArea, client asset, byte length, and
  checksum, the permanent commit key follows only that newer current generation
  in the same transaction and only while no committed receipt exists. This keeps
  the client-level commit identity stable without allowing cross-asset or
  cross-scope replay. The separately runnable mobile worker verifies exact bytes
  and image signatures, reuses the existing HEIF probe and derivative processor,
  prepares and fsyncs upload-owned assets, copies them into an owner-marked
  hidden staging path on the final-media mount, installs ownership evidence
  atomically with crash recovery, publishes there with a same-mount no-replace
  rename, and calls only the Step-11A internal OLDAP commit with a fresh
  purpose-specific service JWT. The capacity guard includes both temporary
  complete copies. Renewable leases cap processing at two jobs, processing and
  cleanup alternate under mixed load to prevent quota starvation, and every phase
  reclaimable. Per-upload file locks plus synchronous pre/post-effect lease
  fencing prevent stale workers from racing replacement processing or cleanup.
  Definitive OLDAP rejection uses a durable exact-ownership
  compensation phase that atomically withdraws the final to a hidden path on
  the same final-media mount before marker-last recoverable deletion; ambiguous responses retain published
  files for identical replay. Only the closed expected OLDAP domain errors are
  definitive; unknown transport, routing, or service-authentication responses
  remain retryable. Retryable failures before publication expire safely after
  inactivity, while ambiguous published work is retained for reconciliation.
  Committed cleanup removes only the private upload directory. The registry
  schema is version 3 and migrates queued Step-11C work to an explicit retryable
  context-refresh state without deleting transport records or poisoning the
  worker queue. Fully compensated uncommitted assets may be explicitly
  cancelled and reinitialized, but are never reopened implicitly.
- `Caddyfile` and `ansible/templates/Caddyfile.j2` route `/iiif/*` to the selected IIIF backend (SIPI-2 by default),
  `/asset/*` through Flask `forward_auth`, direct ZIP ingress to its bounded PUT
  handler, the exact additive `/media/v1` methods to mediahelper, and only the
  JWT-protected retained-report GET from the internal import surface. The
  private mobile upload root is never mounted into Caddy.
- Export archive delivery uses an exclusive Caddy `handle` with an inner
  ordered `route`: the UUID is captured from the untouched public path,
  authenticated through the explicit internal mediahelper endpoint, and only
  then rewritten to the private archive. The outer handle keeps the route ahead
  of the final catch-all; the inner route prevents Caddy from sorting `rewrite`
  or header operations ahead of `forward_auth`.
- `imageserver/` contains the Cantaloupe image server configuration and bundled runtime assets. It uses the built-in Java2D processor and has no proprietary image-codec dependency. Its whitelist-based `.dockerignore` sends only the Cantaloupe JAR plus OLDAP configuration/delegate files to the builder.
- `imageserver/VERSION` is the single source for the independently released
  OLDAP imageserver version. `imageserver/Makefile` derives the `v<version>`
  Docker tag, passes both imageserver and Cantaloupe versions into the build,
  and records the component version as OCI image metadata.
- `mediaserver/Dockerfile` builds the upload helper runtime and installs `ffmpeg` for audio/video derivatives, `libvips` for image derivatives, and Poppler for first-page PDF previews.
- `mediaserver/VERSION` independently versions the Flask mediahelper component.
  `mediaserver/Makefile` derives its `v<version>` Docker tag, while the
  Dockerfile records the raw semantic version in OCI metadata and exports it to
  the runtime status endpoints. This version is distinct from `pyproject.toml`.
- `mediaserver/Dockerfile.dockerignore` keeps media-helper builds small even though the Dockerfile uses the repository root context for `pyproject.toml` and `poetry.lock`; only the dependency manifests and helper source files should enter that build context.
- Media delivery and upload authentication are separate trust domains. Asset
  and IIIF query capabilities use `typ=media`, audience `oldap-api-media`, and
  `OLDAP_MEDIA_JWT_SECRET`; upload Bearer credentials use `typ=access`, audience
  `oldap-api`, and `OLDAP_ACCESS_JWT_SECRET`. The values must match the
  corresponding API deployment keys but must be distinct from one another.
- Deployment renders the media key into `mediaserver.env` for the Flask helper
  and Cantaloupe, and the access key into `mediahelper-access.env` for the Flask
  helper only. Secrets come from ignored Ansible vars or Vault and are never
  stored in `group_vars/all.yml`.
- The repository-root `Makefile` obtains the imageserver and mediahelper tags
  from their component `VERSION` files and passes them explicitly as
  `oldap_imageserver_tag` and `oldap_mediahelper_tag` to production or test
  Ansible deployments. Ansible has no independent defaults for these tags,
  preventing build/deployment version drift.
- Both media deployment targets default to the shared encrypted
  `$HOME/ProgDev/OLDAP/auth/auth.vault.yml` and prompt for its Vault password;
  `AUTH_SECRETS_FILE` and `ANSIBLE_VAULT_ARGS` remain overridable.
- Production and home media targets are separate hosts. Production serves
  `media.oldap.org` with public ACME TLS and calls `https://api.oldap.org`;
  the home target serves `media.home.org` with Caddy's internal CA and calls
  the separate API VM at `http://api.home.org`. Home containers rely on local
  DNS rather than fixed `extra_hosts` addresses. The Make targets apply both
  explicit play host expressions and inventory limits. Production and home
  host variables both enable one ZIP export worker after their purpose-specific
  secrets and active export-service accounts have been provisioned; the shared
  default remains disabled for unprepared future hosts.
- Ansible waits for Compose to report running services, flushes pending Caddy
  handlers, and then verifies the public media `/health` response including the
  requested mediahelper version. SIPI internal health and a public invalid-token
  IIIF probe must also pass (403 for SIPI, 401 for Cantaloupe). The historical
  rollback=true stop option suppresses Caddy handlers because the
  stack has intentionally been removed.
- Normal Ansible deployments enable the `zip-import-validation` profile and
  verify exactly one running ingest worker. `zip_import_worker_enabled=false`
  is the explicit maintenance/incident switch. Deployment also refuses to
  create media/ingest paths unless `/data` is an active mountpoint.
- Local `make run-local` validates the ignored media environment, merges the
  optional root `.env` with `mediahelper-access.env` for Compose interpolation,
  and starts the ZIP profile with the import-service key. The worker still
  receives only its explicitly declared variables, not the helper's complete
  credential file.
- Mobile media remains disabled in shared Ansible defaults. Both reviewed hosts
  opt in for their next explicit deployment, which fails before changing the
  host unless the distinct mobile-media JWT secret is present and unlike every
  other token-purpose key. The dedicated worker receives only that secret and
  mounts final media plus the private persistent mobile-upload root; Caddy,
  Cantaloupe, and ZIP workers cannot access the latter. No Step-11 deployment or
  secret access has occurred. Canonical path and non-symlink preflight checks
  enforce storage separation, while explicit rollback does not depend on an
  unprovisioned mobile-only secret.

## Storage Model
Assets are stored below the media root as:

```text
<projectShortName>/<media_type>/<optional/sub/path>/<assetId>/
    original/
        <uploaded filename>
    derived/
        <delivery derivative>
```

Images are served through the canonical pyramidal TIFF IIIF derivative `master.tif`; TIFF is the default and only accepted image target format. Video, audio, and PDF documents use HTTP delivery through Caddy and keep originals under `original/` with access copies under `derived/`. Video uses `web.mp4`; audio defaults to `web.mp3` and may use `web.m4a` when `targetFormat=m4a` is explicitly requested. Documents are currently PDF-only, use the stable derivative name `document.pdf`, and provide square `thumb128.jpg` and `thumb256.jpg` previews rendered from the first page.

## Development Conventions
- Keep originals bit-identical to the uploaded file where possible.
- Store the lower-case SHA-256 digest of each newly uploaded original in
  `shared:checksum`; expose the same digest as the additive `checksum` response
  field. Integrity metadata is server-managed and multipart metadata must never
  override it.
- Treat asset identifiers as bounded URL-safe path segments, reject storage paths that resolve outside the media root, and claim new asset directories atomically; uploads must never overwrite an existing asset directory, and failed storage/conversion/registration must release its reserved directory.
- Store delivery files in `derived/` and record the selected filename in `shared:derivativeName`.
- Normalize all image uploads to a tiled pyramidal BigTIFF named `master.tif`; reject other image target formats explicitly.
- Accept JPEG, PNG, single-page TIFF, and single-image HEIF/HEIC originals.
  Preserve them bit-identically, detect HEIF from ISO BMFF brands before the
  generic MP4 route, and require the production libvips HEIF loader.
- Use `shared:protocol = "iiif"` for images and `"http"` for media served by Caddy.
- PDF document uploads are stored as `mediaType=document`, `dcterms:type = dcmitype:Text`, `shared:protocol = "http"`, and `shared:derivativeName = "document.pdf"`; frontends should render them via `assetUrl` rather than IIIF.
- PDF rendering uses Poetry-managed `pdf2image`/Pillow with native `poppler-utils` supplied by the Docker runtime; Docker hosts do not need a separate Poppler installation.
- `/asset/<assetId>/original` may serve authorized originals for both HTTP and IIIF media. IIIF derived delivery remains blocked on `/asset/<assetId>` and `/asset/<assetId>/derived`; those derivatives are served through the IIIF backend.
- Use `download=1` on original asset URLs when callers need `Content-Disposition: attachment`; otherwise originals remain inline.
- For audio delivery, prefer MP3 as the default derivative because it is the broadest browser-compatible serving format.
- Prefer explicit helpers for conversion logic and keep public functions/classes documented with concise docstrings.
- Update `CODEX_LOG.md` after relevant code changes.
- Treat published component image tags as immutable and deploy pinned versions,
  not `latest`. Use component-specific Git tags such as
  `imageserver-v<version>` or `mediahelper-v<version>` if release commits are
  tagged.

## Roadmap / Next Steps
- Mobile backend Step 11 and the Step-13A/13D server reconciliation contracts are
  complete in code and deployment templates. Existing idempotent initialization
  remains the sole public reconciliation operation; no parallel lookup endpoint
  was added. Fasnacht Capture Steps 13B and 13C now consume the typed
  same-StagingArea content-duplicate result and close the isolated cross-system
  recovery matrix. Step 13D adds lifecycle-aware checksum release without a new
  public route. The worker checks the remote lifecycle outbox at a bounded
  20-second idle/error cadence while continuing to service local upload and
  cleanup work on its existing fast loop; a finite event backlog alternates with
  ready local work and drains without an added timer delay. The additive route,
  private persistent state, hardened worker, reviewed limits, fail-closed secret
  checks, and known-host opt-in are
  configured but have not been deployed. A later operator-controlled rollout
  must provision the same distinct mobile-media JWT secret in oldap-mediaserver
  and oldap-api plus the API-owned service identity, then run the documented
  Ansible and public authentication-boundary checks.
- Project-neutral ZIP export Phase 1 is implemented and locally accepted; its
  contracts live in `docs/zip-export/v1`.
  oldap-api will own jobs, authorization, projected manifests, leases,
  notification, and capabilities; a separate ontology-blind worker will run
  beside the media volume with read-only originals and a dedicated read-write
  export root. The media contract reserves a single project-neutral
  `export-download` capability purpose and exact GET/HEAD route. Normal media
  upload, derivatives, IIIF, and asset delivery remain unchanged. The contract
  also defines a bounded internal `/internal/export-sources/resolve` batch
  operation: it treats API-provided RDF path facts as untrusted and confirms
  the exact original path, MIME, byte size, and SHA-256 below the media root
  under a dedicated service JWT. This resolver route, its safe streaming
  filesystem boundary, narrowly scoped Caddy POST route, container packaging,
  and deployment secret wiring are implemented. The private atomic artifact
  store, sequential BUILD/CLEANUP worker, exact capability verifier, Caddy
  GET/HEAD delivery path, isolated container mounts, and opt-in production
  profile are also implemented. The 2026-08-15 acceptance exercised the actual
  containerized mediahelper/Caddy path for both Staging fixtures and a live
  ArchiveUnit and the live whole archive: unauthorized access, GET, HEAD,
  Range, method guard, checksum, Archive CSV inventory, and post-cleanup denial
  all pass. The whole archive retained 20 directory entries plus one original
  and all four support files. The worker's strict
  manifest envelope accepts `archiveUnits` only for Archive kinds and rejects
  that field for Staging kinds. Small, 32 MiB, failure, expiry, and
  manual-cleanup worker paths also pass. Archive export Phase 2 is locally
  complete. Production deployment configuration now activates the worker after
  its purpose-specific secrets and export-service account were provisioned;
  representative real-inventory capacity measurement remains.
- Use `ZIP_IMPORT_PLAN.md` as the living cross-repository plan and progress
  record for the secure, project-neutral ZIP-to-staging import. Its seven phases (0–6) cover contract
  definition, Mediahelper foundations, API-owned jobs and quotas, quarantined
  upload, isolated validation, confirmed `shared:StagingFolder` batch import,
  and lifecycle operations. The MVP deliberately uses one sequential ingest
  worker, existing GraphDB state, the existing ext4 data volume, and no new
  database, broker, resumable protocol, or administration UI. Import email is
  sent only by `api.oldap.org` through its proven SMTP path; polling remains
  authoritative and mail-delivery state never controls ImportJob state. Every
  ZIP upload starts from an existing selected `shared:StagingFolder`, which is
  the import root: root-level files attach directly to it, root-level ZIP
  directories become new children, and no ZIP-name wrapper is created. This
  makes large hierarchies incrementally buildable through independent small
  imports without implicit folder merging or overwrites. Canonical-equivalent
  existing child folders block an import, while same-named existing media are
  allowed with a report warning because technical asset IDs are independent.
  Phases 0 and 1 are complete. The mediahelper now has reusable configuration,
  frozen policy limits, storage, typed probe, and derivative boundaries plus
  per-operation temporary directories and SHA-256 original storage. Phase 2 is
  complete in `oldap-api`/`oldaplib`: API-owned jobs, authorization, quota,
  scoped capabilities, the sequential lease protocol, validation outcomes,
  reports, notifications, cursor pagination, and redacted audit events are in
  place. Phase 3 is complete: mediahelper verifies the dedicated upload
  capability, streams into a random partial directory under a separately
  mounted private ingest root, enforces the 500 MB limit independently of
  Content-Length, calculates SHA-256, and atomically finalizes an immutable SIP
  plus receipt. Caddy exposes only the bounded PUT route and neither Caddy nor
  Cantaloupe mounts quarantine storage. The persisted SIP event is delivered
  with a purpose-specific import-service JWT; only an API acknowledgement marks
  it DELIVERED, while exact PUT replay and a bounded periodic loop retry the
  same retained event. The stale partial/UPLOADING ownership boundary is now
  fixed: Mediahelper removes only recognizable, non-symlink
  `.part-<importId>-*` directories after 24 hours, at most 100 per 60-second
  pass, and never age-deletes finalized UUID directories. Stale UPLOADING state,
  quota release, and finalized payload cleanup remain API-claim-owned Phase 6
  work. FasnachtsPage creates the API-owned job from the
  currently selected StagingFolder IRI, uploads the ZIP directly with the
  short-lived media capability, and shows progress without offering premature
  confirmation. Phase 4 is complete: the bounded structural ZIP
  inspection and safe extraction core, leased single worker, structural INVALID
  records, deletion-before-publication, crash replay, and restricted container
  are implemented. Content probes and READY/content-INVALID projection are now
  complete. API-owned claim-bound preflight now compares explicit and implicit
  ZIP-root children with current direct staging children using NFC/portable
  keys. Parser-heavy analysis now runs in a spawned Unix process group under a
  parent-enforced fixed six-hour deadline. Timeout kills the group, retains a
  bounded `VALIDATION_TIMEOUT` FAILED report without inventing a manifest, and
  deletes quarantine before API publication; exact report/result replay is
  crash-safe. Parser credential, UID, capability, network, and job-workspace
  isolation are now implemented and verified in the Linux image. The worker
  remains behind an explicit Compose profile while Phase 6 lifecycle operations
  and pilot-readiness work remain open; this is an activation choice, not a missing
  parser safety control.
  Phase 5 is complete. The commit boundary loads the exact retained
  READY manifest against the API claim digest, derives deterministic UUIDv5
  technical asset IDs, prepares originals and derivatives in a job-owned
  same-filesystem workspace, and promotes complete asset directories with
  Linux `renameat2(RENAME_NOREPLACE)`. Original checksums and closed delivery
  facts are reverified, exact interrupted attempts are replayable, unrelated
  assets are never replaced, and compensation removes only directories carrying
  the matching import/manifest/entry owner marker. The API transactional
  hierarchy commit is now complete: it atomically reauthorizes, rechecks target
  and collisions, creates every staging resource with the default role, and
  records IMPORTED plus a relative-path replay mapping. The sequential worker
  now claims IMPORT as well as VALIDATE, synthesizes omitted parent folders,
  prepares/promotes complete assets, and invokes that batch. Definitive commit
  rejection is compensated before payload deletion and persisted as a
  replayable terminal-failure receipt; ambiguous API outcomes retain marked
  assets for deterministic retry. FasnachtsPage presents a two-step,
  state-version-bound READY confirmation, reloads authoritative state after a
  conflict, prevents duplicate submission, and polls IMPORTING through IMPORTED
  or compensated FAILED. Phase 6 is in progress: the same sequential worker now
  consumes API-selected CLEANUP claims for stale UPLOADING, expired READY,
  CANCELLED, and IMPORTED jobs. It deletes only canonical temporary ingest data,
  retains immutable records/final assets, and posts idempotent proof before the
  API finalizes EXPIRED or clears cleanupPending; IMPORTING is never eligible.
  Recovery now also covers durable SIP callback replay, expired task leases,
  deterministic owner-marked import replay/compensation, incomplete cleanup,
  and bounded API-owned email retry. Failed/PENDING mail receives at most three
  API submissions at five-minute spacing during idle worker polls; media never
  receives SMTP configuration. Physical disk admission now protects UPLOAD,
  VALIDATE extraction, and IMPORT asset preparation with a mandatory 20%
  filesystem reserve plus an optional higher absolute reserve. Upload pressure
  returns stable HTTP 507; later worker pressure is retryable and emits only
  non-sensitive structured capacity facts. The Phase 6 automated matrix covers
  the complete API lifecycle, quota/claim/confirmation races, and retained
  validation/import/cleanup recovery boundaries, with production-scale and
  destructive checks reserved for pilots. The cross-service operations runbook
  now defines immutable deployment/rollback, critical-versus-temporary backup
  scope, restore order, implemented retention, incident playbooks, and pilot
  gates. API-owned 30-/90-day record pruning, durable feature activation, and
  pilot rollout remain.
  The confirmed lean envelope accepts only conventional single-disk
  stored/deflated ZIPs, caps the archive at 500,000,000 bytes and extracted
  originals at 3,000,000,000 bytes, and permits at most two audio channels.
  Accepted audio is WAV integer PCM 8/16/24/32-bit at 8–192 kHz, FLAC
  8/16/24-bit at 8–192 kHz, or MP3 at 8–48 kHz. Accepted video is MP4 with one
  H.264 8-bit 4:2:0 Baseline/Main/High stream through level 5.2 and optional
  mono/stereo AAC-LC. Text must be detected specifically as `text/plain` and
  decode as strict UTF-8; detected structured or script formats remain
  unsupported. Empty and packaging-artifacts-only archives are invalid.
  Authorization requires user `ADMIN_CREATE` plus effective role `DATA_UPDATE`
  on the containing `shared:StagingArea`. PDF acceptance is limited to validated
  PDF/A-1 or PDF/A-2 with independent rejection of active content and every
  embedded file. Strict Draft 2020-12 manifest/report contracts live in
  `docs/zip-import/v1/`; they use stable issue codes, bounded inventories, and
  immutable validation evidence, leaving import-time mappings to a later
  separate receipt. The same directory contains separate validated OpenAPI 3.1
  contracts for API-owned job/state operations and direct media ingress, plus a
  documented state machine with optimistic public actions, idempotent internal
  events, leased worker tasks, and purpose-specific credentials. The v1 threat
  model and fixture catalogue in the same directory use a four-tier safe testing
  strategy: small deterministic hostile archives by default, real capacity,
  antivirus, backup, and destructive failure tests only in disposable
  operator-controlled environments. The single worker handles archive entries
  sequentially under hard cgroup ceilings of 4 vCPUs, 6 GiB RAM, and 128 PIDs.
  The exact staging-area quota ontology property is deliberately assigned to
  Phase 2. The lean MVP has no application-integrated malware scanner; the VM
  owner has asked university IT whether Defender covers Linux `/data`, and the
  operational answer must be recorded before a pilot.
- Add focused automated tests for media type detection, target format validation, and asset path resolution.
- Verify audio/video conversion behavior in the Docker runtime where `ffmpeg` and `ffprobe` are installed.
- Keep README and OpenAPI aligned with media derivative naming and delivery behavior.

## MacBook archive rollout (2026-09-09)

Local archive policy/model/ACL activation is applied. The API uses a dedicated
AOF/fsync-always writer Redis on localhost:6380/1 and matching local source;
FasnachtsPage and SALSAH-2 share the activated backend. Production deployment
remains separate. Native Capture acceptance was waived only for this test rollout.
See `../FasnachtsPage/docs/as-09/local-rollout.md` for runtime, backup, recovery, verification and production steps.

## Earlier local SIPI-2 trial (2026-10-07; superseded by default deployment above)

An explicitly selected docker-compose.sipi-test.yml replaces only imageserver with
sipi-2:local-test built from ../../sipi-2. Existing Caddy forwards /iiif/3 unchanged
to port 8182, so the SIPI public base is origin-only. Images are mounted read-only;
rendered cache uses its own named volume. The image's OLDAP entrypoint maps existing
media-key/issuer/audience settings and explicitly preserves permission threshold 1.
Anonymous lookup is explicitly enabled in the local .env; OLDAP unknown is passwordless, while other accounts require credentials. At that time base Compose and Ansible remained Cantaloupe. This is superseded:
use the explicit fallback documented above, not ordinary base Compose.
See docs/sipi-test.md; runtime validation is recorded in CODEX_LOG.md.

Anonymous login-token reuse is implemented through sipi-2's generic bounded Lua
cache (process memory, TTL, concurrent miss sharing, revision-safe invalidation).
OLDAP expiry and one-time 401 renewal remain in its Lua policy. Successful anonymous
image decisions also have a fixed600s TTL (generic config anonymous_permission_ttl,
0 disables, max3600). Permission changes may take that long to apply. Denials and
errors are not retained; expired grants never survive API failure. Supplied JWTs
remain independently validated. Restart clears login tokens and permissions; no
admin purge endpoint exists. The current local image includes this policy.

## IIIF upscaling (2026-10-11)

OLDAP deployments enable SIPI_SIZE_UPSCALING by default to support Stories requests
using the IIIF ^ size prefix. Local Compose can override SIPI_SIZE_UPSCALING; VM
deployments use sipi_size_upscaling. Authorization and output limits remain active.

## HE-AAC upload policy (2026-11-03)

ZIP MP4 validation accepts mono/stereo AAC-LC and HE-AAC. The shared video
processor preserves HE-AAC audio packets in web derivatives for both individual
uploads and ZIP imports; originals remain unchanged. Video encoding is unchanged.
Historical LC-only manifest snapshots remain schema-valid. See
`docs/zip-import/v1/README.md`. Requires the next mediahelper deployment.

## Local backend updates

The sibling API's `make services-plan` / `make services-update` workflow selects
verified local media images alongside native API/Jena updates. Generated
`.local-services-images.json` and `.local-services-policy.lua` are ignored local
selectors; tracked Compose defaults remain unchanged. See
`../oldap-api/doc/jena-local-development.md` for selection and recovery.
