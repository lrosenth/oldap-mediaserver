# Offline Gaussian PLY preparation

Step 10 produces one SPZ v3 original for a future upload. It does not add a server endpoint or activate a viewer. Keep source packages, SPZ files, inventory and visual checks outside Git and serving roots.

## Operation

Use a trusted local machine with Python 3.14, CMake, a C++17 compiler, zlib development files and private local directories supporting hard links. Obtain [Niantic SPZ v2.1.0](https://github.com/nianticlabs/spz/tree/v2.1.0) once. The command itself needs no network, active services or credentials. It checks the SHA-256 digest of the ordered build inputs for commit `2cf0be04d86b5f9632d9073ccbbe3b1e6a609f31` and builds a fresh Release CLI from those files. Other checkout files and cached binaries are excluded.

Set PRIVATE to a private workspace, SOURCE to one original PLY, CREDIT to the creator attribution and NOTES to capture limitations. Choose a new filename per capture. From the media repository run the following commands, omitting the clone if already available.

```sh
umask 077
git clone --depth 1 --branch v2.1.0 https://github.com/nianticlabs/spz.git "$PRIVATE/spz"
poetry run python scripts/prepare_spz.py "$SOURCE" "$PRIVATE/ready/capture.spz" \
  --checkout "$PRIVATE/spz" --inventory "$PRIVATE/inventory" \
  --credit "$CREDIT" --limitations "$NOTES"
```

Only the SPZ belongs in the upload selection. The separate mode-0700 inventory contains a private JSON file per name with the source path, SHA-256 digests, settings, bounds, attribution and limitations. Record the resulting asset ID after a verified future upload. Keep rights decisions separate. A repeated run requires new destinations for both artifacts. Compare with `cmp` on the same toolchain. Different compilers and zlib versions can change compressed bytes. Recheck decoded data and appearance if hashes differ.

## Profile and safeguards

- Use a regular, non-symlink binary little-endian 1.0 PLY with LF lines, one vertex element, 1 to 1,000,000 points and exactly 59 ordered float32 fields. See FIELDS in the script. Supported headers are bare or Brush Y-vertical SH3 with the known optional silver-grade note. No normals, faces, point-only data, custom axis declarations or extra properties. Bare files must already follow the same Gaussian semantics. Numeric layout cannot establish a capture's true orientation.
- The script scans a size-bounded private snapshot before native point allocation. It checks every float, exact length, signed fixed-point range, rotation norm and extreme coefficients. It rechecks the original digest before publication.
- Keep the source frame and units for all attributes. The codec reorders WXYZ to XYZW, normalizes rotations and packs the three smaller components. It interleaves channel-major SH coefficients as RGB. No camera fit, axis flip, physical calibration, grade or recolouring is applied. The comparison viewer's registration remains a separate display transform.
- Compression is lossy. Log scales saturate outside −10 to 5.9375. DC colour and higher SH values can clip. The codec quantizes opacity after sigmoid activation and preserves degree three with 5/4/4 bits for the directional bands. Record unusual source grades and inspect edge detail before reuse.
- The CLI exit code alone is insufficient. Require at most 32 MiB, one complete gzip member with valid CRC, NGSP v3, SH3, 12 fractional bits, zero flags and exactly 65 bytes per point after the 16-byte header. Every decoded centre must stay within 1/8192 source unit per axis. Only verified files are linked into place without replacement. If interrupted between the two links, check an orphaned inventory entry before retrying.

## Verification on 2026-12-21

Two fresh conversions per capture matched each other and the private Step 8 comparison files byte for byte. Original SHA-256 digests still matched the pilot inventory. All decoded centre bounds were stable across runs. Peak per-axis drift was 0.0001220703125 source unit for all three.

| Capture | Points | PLY bytes | SPZ bytes | Decoded minimum XYZ | Decoded maximum XYZ |
|---|---:|---:|---:|---|---|
| Piccolo B, collection | 418,744 | 98,825,061 | 10,970,549 | −0.01245, −0.05371, −0.00317 | 0.02563, 0.26611, 0.02881 |
| Piccolo C, separate | 799,999 | 188,801,374 | 21,864,836 | −0.39111, −1.16675, −6.60156 | −0.13135, 1.03979, −5.80957 |
| Clown mask | 449,785 | 106,150,737 | 12,139,730 | −0.09131, −0.11450, −0.09863 | 0.16113, 0.11768, 0.11035 |

Byte identity preserves the reviewed pilot inputs, including C's baked silver finish. The pilot's largest per-view mean absolute RGB differences versus rendered PLY were 3.32, 3.88 and 3.01 out of 255 respectively. Those observations apply to that renderer and framing. They do not imply a universal perceptual threshold or physical accuracy. C was preferred and reported smooth on an iPhone. No new phone timing was inferred.

Run `poetry run pytest -q tests/test_prepare_spz.py` for synthetic preflight, damaged output, provenance, build pin and collision checks. The real conversion above is a separate local acceptance exercise. No captures are test dependencies.
