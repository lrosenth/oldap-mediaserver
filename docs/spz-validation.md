# Prepared SPZ upload

Step 11 adds one encoding to the authenticated single-file `POST /upload` route. It accepts [offline-prepared SPZ v3](spz-preparation.md). The existing [GLB profile](glb-validation.md), ZIP imports and mobile capture retain their own policies.

## Upload contract

Leave `SPZ_UPLOADS_ENABLED` unset or false until the selected environment has compatible readers. Only the value `true` (trimmed, case-insensitive) in the mediahelper process enables new SPZ writes. The setting has no effect on asset authorization or GLB. Changing an environment file requires recreating the affected worker or container.

- Use exactly one multipart file named `file` with a printable `.spz` basename up to 255 UTF-8 bytes and exactly one explicit `targetFormat=SPZ`. Format and extension are case-insensitive. Accept an empty MIME hint, `application/octet-stream` or `model/x.oldap.spz`. The latter is an OLDAP-specific agreement. No implicit conversion occurs.
- Retain existing access-token, project permission, path and create-only asset checks. Staging requires the authorized area and folder. OLDAP supplies storage, grants and quota. The size check uses the actual spooled part before copying into the operation workspace. Preserve proxy request limits.
- The helper supplies `dcterms:type=dcmitype:Dataset`, `shared:originalMimeType=model/x.oldap.spz`, `shared:mediaAccessMode=local`, `shared:protocol=http`, `shared:derivativeName=web.spz`, checksum and asset identity. Preserve the original and an identical web copy under `<project>/model3d/<storage>/<assetId>/{original/<basename>,derived/web.spz}`. The checksum covers the uploaded compressed bytes.
- Registration follows validation and both writes. HTTP 200 includes the resource IRI, checksum and asset metadata. The IIIF info URL is null. Thumbnail fields are present only after successful rendering.

## Validation limits

The disposable Python worker reads stdin with an empty inherited environment and no external resource resolver. It uses the image's existing Python, zlib and Linux parser sandbox. The upload path requires no SPZ conversion library, model renderer or runtime download.

| Check | Accepted profile |
|---|---|
| Container | At most 32 MiB. One gzip member with zero flags, valid CRC and exact exhaustion. No optional fields, sidecars, extra members or trailing bytes. |
| SPZ header | 16 bytes, NGSP v3, 1–1,000,000 points, degree 3, 12 fractional bits, zero flags and reserved byte. |
| Expansion | Exactly one 16-byte header and 65 bytes per point, up to 65,000,016 bytes total. Streamed in chunks of at most 64 KiB without point-sized arrays. |
| Attributes | Signed fixed-point positions, normalized unsigned opacity, byte DC colour and log scales in [−10, 5.9375]. These representations cannot encode NaN, infinity or resource references. |
| Rotation and colour | Require a feasible omitted largest quaternion component allowing for rounding. The first nine directional coefficients use eight-step buckets and the remaining 36 use sixteen-step buckets. Both allow saturation at 255. |
| Resources | 12 CPU seconds, 15 seconds wall time, no core dumps. Linux uses a 256 MiB address-space ceiling, seccomp network blocking and privilege drop from root to UID/GID 65532. macOS development checks peak RSS at inflation steps against 256 MiB, without Linux kernel isolation. |

## Errors and recovery

Conflicting labels, unsupported bytes, malformed streams and wall timeouts return 400. A disabled upload gate returns 403. Exceeding compressed size or authorized staging quota returns 413. A failed worker without a validation result returns 503. Storage and registration errors use the existing upload responses. A failed request cleans its own workspace and newly reserved asset. Registration is never attempted for rejected bytes. A lost response after a remote commit is ambiguous across services. Reconcile that asset ID with OLDAP before retrying.

## Isolated acceptance

Run from the repository root. Set `SPZ_TEST_FILE` to a private prepared file outside the repository for both empty-MIME direct and staging cases. Tests enable uploads only in their own fixtures. Omit the variable for generated data.

```sh
poetry run pytest -q tests/test_spz_validation.py tests/test_spz_upload.py tests/test_asset_auth.py
poetry run pytest -q
poetry run black --check mediaserver/{app,media,derivatives,spz_validation}.py tests/test_{asset_auth,spz_upload,spz_validation}.py
poetry check
git diff --check
```

On 2026-12-21 Piccolo C (799,999 points, 21,864,836 bytes) passed both paths with unchanged SHA-256 for both copies. A loopback HTTP test used the real mediahelper and OLDAP client against a temporary registration service. Both valid requests returned 200, a rejected registration returned 409 with cleanup, and the closed gate returned 403. No live OLDAP records were created. A separate ARM64 mediahelper run with networking disabled accepted the exact expanded limit and rejected one extra byte.


## Poster and delivery

After validation the separate preview worker projects centres and constant spherical harmonic colours onto a 512 × 512 RGB frame. It samples the silhouette at three angles, trims extreme bounds, tilts slender subjects, rejects nearly transparent centres and keeps the nearest depth per pixel. Bounded discs and smoothing fill small gaps. This approximation omits view-dependent reflections and full Gaussian footprints. It does not alter the model or imply a physical scale.

The worker reads the bounded position, opacity and colour prefix from stdin. It has no credentials, uses the Linux parser sandbox, a 256 MiB Linux address-space ceiling, eight CPU seconds, a ten-second deadline and a fixed output size. The helper requires a complete frame before producing `thumb128.jpg` and `thumb256.jpg`. A renderer failure leaves null thumbnail fields for an icon fallback. A storage failure rolls back the upload.

| Authorized request | Response type |
|---|---|
| `/asset/<id>` or `/asset/<id>/derived` | `model/x.oldap.spz` |
| `/asset/<id>/original?download=1` | Same SPZ bytes with the original download name |
| `/asset/<id>?derivative=thumb128.jpg` or `thumb256.jpg` | `image/jpeg` |

Use the same [asset authorization](asset-authorization.md) for every variant. Caddy serves GET, HEAD and byte ranges after authorization. Allowed browser origins can read the responses. An unrelated origin receives no CORS grant. CORS does not replace access control. After withdrawal, fresh anonymous requests must fail. Previously issued capabilities can remain valid until expiry.

The export resolver requires the .spz extension plus a bounded gzip signature check for NGSP v3. Both staging and archive ZIP exports use the original. The sibling oldap-api probe `tools/migration/probe_api_jena.py --spz` exercises the full disposable stack. See its `doc/archive_publication.md` for setup and arguments.

On 2026-12-21 the isolated OLDAP API, Jena, Redis, export worker and Caddy
passed the full workflow with Piccolo C and two synthetic models. Both
exports matched the input bytes. Anonymous access to the model, original
and both posters failed before publication and after return. A previously
issued grant worked briefly and failed after expiry. Guarded disposal
removed the staging records and files. The ARM64 image also passed 187
isolated checks with Piccolo C mounted read-only.

## Home installation, 2026-12-21

Home uses `lrosenth/oldap-mediahelper:home-spz-20261221-amd64@sha256:897f05183eb8fcdb8ce69b04228ab843582f7dff08f0d356607f65877e5ec7ab`.
The scoped build adds six Python files and version metadata to the retained
[Home GLB image](glb-validation.md#home-installation-2026-12-21). The image
was preloaded directly and verified by digest. Retain the private controller
bundle, snapshots and workflow under
`~/Library/Application Support/OLDAP/releases/20261221-home-spz-media/`.

A native AMD64 check validated a synthetic SPZ and rendered a 512 × 512
preview before activation. Under the installed Home recovery lock the helper,
ingest, export and mobile workers drained and restarted. Compose comparison
allowed only four image updates. Caddy and SIPI kept running unchanged.
The new helper initially rejected SPZ writes with 403. Home had no existing
SPZ records. A second locked change enabled `SPZ_UPLOADS_ENABLED=true` on
the helper alone. A rollback rehearsal disabled writes with a synthetic
SPZ present. The coordinator verified continued reads before re-enabling the
gate. HTTPS health passed at both transitions. The corresponding backups
are `spz-gate-3jum0lm6` and `spz-gate-hgvowuci` under the Compose directory. Asset preflight
granted Authorization and Range to https://fasnacht.home.org and withheld
the grant from a lookalike origin. Production was unchanged.

To stop new SPZ writes, disable the frontend SPZ switch and use the retained
controller workflow in the bundle directory. Check for intervening changes,
verify API health, run `./run media -m script -a 'gate.py disable executable=/usr/bin/python3'`
to plan and `./apply gate disable` to activate. Verify HTTPS health and
existing reads. Keep the SPZ-capable image while stored records need it.
The previous gate and image selections are preserved under
`/opt/oldap-mediaserver/compose/spz-gate-srarugyp/docker-compose.yml` and
`/opt/oldap-mediaserver/compose/spz-update-lba4p0_2/docker-compose.yml`
respectively. Never restore an older selection over subsequent changes.

## Production installation 2026-12-21

The helper, ingest, export and mobile workers use
`lrosenth/oldap-mediahelper@sha256:28935fec9c77eb72cf33ff2a2f1bc176e2bf26f9ff93c87fa2c8ad2b2bc9c482`
(tag `production-spz-20261221-amd64`, version `0.2.18-production-spz-20261221`).
The build adds the same six Python files tested on Home to the
[Production GLB image](glb-validation.md#production-installation-2026-12-21).
Retain the private controller bundle and receipts under
`~/Library/Application Support/OLDAP/releases/20261221-production-spz-media/`.

The native AMD64 image validated a synthetic SPZ and rendered a 512 × 512
preview. With both application maintenance and recovery locks held and API
health confirmed, the four services drained without forced termination.
The first deployment left uploads off. A separate change enabled
`SPZ_UPLOADS_ENABLED` only on the helper. HTTPS health passed after both
changes. SIPI, Caddy and job schedules remained untouched.

For write rollback, keep readers available and disable the helper gate
under the same locks after checking for subsequent changes. The latest gate-off
snapshot is `/opt/oldap-mediaserver/compose/spz-gate-twb13qda/docker-compose.yml`.
Drain and recreate only the helper, verify health and existing reads.
Reverting all four image selections to the GLB-only snapshot
`/opt/oldap-mediaserver/compose/spz-update-uss3x2cm/docker-compose.yml`
requires ensuring no stored SPZ depends on these readers, draining all
four services and checking health before releasing both locks.

During the write rollback rehearsal, the uploaded synthetic model remained
readable with uploads disabled. Original and web SPZ bytes matched. The
coordinator confirmed private and public reads, browser activation and CORS
preflight before final reactivation. The earlier gate snapshots in the same
Compose directory are `spz-gate-w49zt9xt` (off) and `spz-gate-w3kjza9o` (on).
