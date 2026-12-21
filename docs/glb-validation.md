# Static GLB upload and delivery

The single-file `POST /upload` path validates a prepared GLB before preservation or OLDAP registration. Successful uploads return HTTP 200 after OLDAP registration. ZIP ingestion and mobile capture retain their existing policies.

See [prepared SPZ uploads](spz-validation.md) for the independently gated Gaussian splat format.

## Contract

Use a `.glb` filename with `model/gltf-binary`, an empty MIME hint or `application/octet-stream`. The optional `targetFormat` defaults to `GLB` (case-insensitive). The helper derives `model3d`, `dcmitype:Dataset`, `model/gltf-binary` and `http`. Multipart metadata cannot override calculated fields, including the asset path and checksum.

Invalid content, conflicting hints or a wall timeout return 400. A file exceeding the size limit or staging quota returns 413. A missing runtime or unexpected parser exit returns 503. Errors use a JSON `message`. The file limit applies to the actual multipart part after Werkzeug spooling. Keep the separate request-size controls at the proxy.

## Accepted profile

- One GLB 2.0 file up to 32 MiB, exactly one JSON chunk up to 1 MiB and one embedded BIN chunk. No URI keys (including data URIs), duplicate JSON keys or additional buffers.
- One scene, at most 1,024 reachable nodes, maximum depth 32 counting roots as level one. Static triangle primitives only. No skinning, animations, morph targets or sparse accessors. Each accessor requires a buffer view and at most 3,000,000 elements.
- Up to 1,000,000 vertices and 1,000,000 triangles per mesh and across rendered instances. Shared positions count once per primitive per instance.
- Only `KHR_mesh_quantization` and `KHR_texture_transform` extensions. Embedded single-frame JPEG or PNG images only. Maximum 4,096 pixels per side and 33,554,432 pixels total (128 MiB at four bytes per pixel). Pillow verifies the indicated format and fully decodes each image.
- The locked Khronos glTF Validator checks structure, references, accessor ranges and binary values including mesh indices. Reject any error or truncated report (64 issues). No external resource resolver is provided.

## Storage and access

The helper preserves the sanitized basename, original bytes and SHA-256 under the existing asset layout. It copies the verified upload to `derived/web.glb` without transcoding. `shared:checksum` and the original export refer to the unchanged uploaded GLB. A failed write or failed OLDAP registration removes the newly reserved asset. The response includes `assetId`, `storedPath`, `derivativeName`, `checksum`, `assetUrl` and optional thumbnail names and URLs. `iiifInfoUrl` is null.

| HTTP request | Content |
| --- | --- |
| `/asset/<id>` or `/asset/<id>/derived` | `model/gltf-binary` |
| `/asset/<id>/original?download=1` | Original GLB with download filename |
| `/asset/<id>?derivative=thumb128.jpg` | 128 × 128 JPEG when available |
| `/asset/<id>?derivative=thumb256.jpg` | 256 × 256 JPEG when available |

All variants use the same [asset authorization](asset-authorization.md). Only upload files suitable for the intended audience, including embedded credits and metadata. Keep raw capture packages separately in restricted preservation storage. Maintain the source hashes, conversion tools and settings, rights evidence, resulting GLB hash and assigned asset ID in the private preservation inventory outside the served tree. The helper only receives the prepared GLB.

Deploy the corresponding Caddyfile with the helper for range header exposure. Caddy handles GET, HEAD and byte ranges. Configured browser origins may request Range and read Content-Disposition, Content-Range and Accept-Ranges. No media access bypass is added for thumbnails.

## Poster generation

After validation, `model_preview.py` starts a separate offline CPU renderer. `render_glb.cjs` uses glTF Transform for scene data, gl-matrix for projection and sharp for bounded texture decoding. It fits an orthographic camera to world bounds, samples base color and transformed UVs, and depth-tests triangles against a neutral background. This is a simplified opaque preview. Transparency, vertex colors and physically based material effects may differ from the interactive view.

The renderer uses the same Linux user and network isolation as validation, a 1,536 MiB address-space limit, a 256 MiB Node old-space limit, 8 CPU seconds and a 10-second wall deadline. Only a complete 512 × 512 RGB frame (786,432 bytes) is accepted. The helper downsamples it to both JPEG sizes. An unavailable renderer, timeout or empty render leaves both thumbnail names and URLs null. Clients should display a 3D icon. JPEG storage errors fail the upload.

## Runtime and testing

The parent opens the temporary file read-only and supplies it on stdin with an empty environment. Python checks the profile and then replaces itself with Node, reusing the same descriptor. Both phases share a 15-second wall deadline and a 12-second CPU limit. On Linux the worker limits virtual address space to 1,536 MiB, denies network socket calls via seccomp and drops root to the existing parser identity. Node runs without JIT and limits old space to 256 MiB. macOS host tests lack the Linux address-space, identity and seccomp boundary.

The mediahelper image installs Node 22 and the lockfile dependencies. For a host checkout with Node and npm, run from the repository root:

```sh
npm ci --prefix mediaserver --ignore-scripts
poetry run pytest -q tests/test_media.py tests/test_model_validation.py tests/test_model_preview.py tests/test_model_upload.py
```

The generated triangle fixture includes both supported extensions. No third-party scan is needed.

## Home installation, 2026-12-21

Home runs the helper and three workers on
`lrosenth/oldap-mediahelper:home-glb-20261221-amd64@sha256:eb1fc14de98bafa0458107156911d864d97259f8e8d06786a8285a777b45ac5b`.
The Home-only image layers the changed sources and locked Node runtime dependencies
on the accepted v0.2.18 AMD64 image. It was transferred directly, without registry
publication. The image archive, checksum, input snapshot and Home workflow with
preloaded digest verification in place of pull are under
`~/Library/Application Support/OLDAP/releases/20261221-home-glb-media/` on the controller.
Preserve this bundle for offline reinstallation until a published release supersedes it.

The Home Caddyfile received the asset range headers and origin matcher from
the Ansible template. Caddy 2.8 can copy an absent forward-auth response
header as a literal placeholder. Only HTTP(S) origins or an explicit wildcard
returned by the helper enable asset CORS headers. Home uses an explicit
allowlist. Signed and public GET, HEAD and range requests returned the
expected headers across four origin cases. Validation and hot reload passed without replacing SIPI or
Caddy. Native validation and preview of a generated triangle passed. HTTPS
preflight allowed Authorization and Range from https://fasnacht.home.org
and returned no CORS grant for an unlisted origin.

For rollback, disable new frontend GLB uploads first. Retain a compatible
reader for stored models. If no GLB reads are required, use the Home image
update playbook with the previous v0.2.18 digest recorded in
`/opt/oldap-mediaserver/compose/docker-compose.yml.before-jena-20261221T005921`.
The adjacent `Caddyfile.before-home-glb-20261221` preserves previous headers.
Validate before restoring the bind-mounted file in place and reloading Caddy.

## Production installation, 2026-12-21

The helper, ingest, export and mobile workers on dhlab-iii use
`lrosenth/oldap-mediahelper@sha256:6de25ba703f7670fc81d2b172215ced59cb74aa42dbe70a7815fd5fb0a1c12bb`
(registry tag `production-glb-20261221-amd64`). This scoped AMD64 build
preserves every filesystem layer of the Home image above. Only the OCI
version label and runtime version changed to `0.2.18-glb-20261221`.
The controller retains the release scripts and receipts in
`~/Library/Application Support/OLDAP/releases/20261221-production-glb-media/`.

Resolved Compose comparison allowed only four image changes. The application
host held the maintenance and recovery locks while the API stayed available
for worker drain. No forced stops, schedule changes or SIPI/Caddy recreation.
Caddy configuration validation and in-place reload added the same Range headers
and asset origin matcher as Home. HTTPS health passed. Asset preflight granted
Authorization and Range to https://fasnacht.digital and omitted the grant
for a lookalike origin.

For rollback, stop new GLB uploads and confirm that stored models will retain
compatible readers. With both application locks held and a healthy API, check
for intervening edits, drain the helper and workers and restore only their
previous image selection from
`/opt/oldap-mediaserver/compose/glb-update-njc_z9rn/docker-compose.yml`
(v0.2.18, digest `5ab58530634c5baa53d90157080041ec44ad195348cd352b0e9ca2bad725f569`).
Recreate just those four services and verify health before releasing locks.
The sibling `/opt/oldap-mediaserver/compose/Caddyfile.before-prod-glb-20261221`
is an independent backup. Keep the corrected matcher unless the proxy
itself must be reverted. Validate any restoration before updating the
bind-mounted file in place and reloading Caddy.
