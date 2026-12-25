# Preparing curated boot inputs

Run from the repository root on a Linux host with the
[curated boot prerequisites](README.md#prerequisites). Use the Python
environment whose `sys.prefix/bin` contains the paired host release binaries
`frico-rs` and `system-volume` from this checkout. They must be executable
regular files owned by you or root and not writable by group or others.
To build them locally, see the offline recipes for
[`frico-rs`](../rust/README.md#userspace-workspace--builds) and
[`system-volume`](README.md#synthetic-effective-session-binding), then copy the
host release binaries into that environment's `bin/`.
`FRICO_*_BIN` overrides do not apply. The user-service collector also needs
`/usr/bin/zstd`.

## Base, target, and kernel

Set `SCRATCH` to an existing absolute directory outside the checkout with
space for the inputs and disposable boot files. Use paths without symlinks.
Keep a separate, caller-owned mode-`0700` work directory:

```bash
ROOT=$(mktemp -d "$SCRATCH/frico-curated.XXXXXXXX")
INPUTS="$ROOT/packages"
WORK="$ROOT/work"
mkdir -m 700 "$WORK"

python3 -B tools/frico_dev.py fetch-inputs --dest "$INPUTS" \
  --steamframe --native --include pico4-runtime --dry-run --format json
```

The preview does not create `INPUTS` or contact the network. Remove
`--dry-run` to fetch into that fresh directory, or stage verified local copies
using the reported `relative_path` names. This plan places the `pico4-runtime`
archives, all 12 `default` target archives, Overpressure `SHA256SUMS`, and
`phoenix-7.2-15-Image.gz` directly under `INPUTS`. The pinned Phoenix release
asset is named `Image.gz` upstream; see the
[VM manifest](manifests/holo_core_aarch64_preview.json).

Follow the [offline DSP build recipe](../target/docs/pico4-dsp-runtime.md#offline-build-and-staging).
Copy the pinned static ARM64 ELF from `$FRICO_DSP_RUNTIME_BIN` to
`$INPUTS/dsp-runtime` as a readable regular file. The curated driver opens
that exact basename; setting the build recipe's environment variable alone
does not stage it.

## Five user-service archives

For `boot-user-services`, create a separate directory at an absolute path.
It must be owned by your effective user and group and must not be writable
by group or others; use mode `0700` and correct the group if inherited from
the parent. Copy the archives as regular files
under their exact basenames, without symlinks or unpacking. The
[`ARCHIVE_PINS` policy](../rust/artifact-integrity/src/user_service_inputs_policy.rs)
records the exact sizes and SHA-256 digests checked by the driver.

```bash
USER_ARCHIVES="$ROOT/user-service-packages"
mkdir -m 700 "$USER_ARCHIVES"
cp -- "$INPUTS/systemd-257.7-2.2-aarch64.pkg.tar.zst" \
  "$INPUTS/pam-1.7.1-1-aarch64.pkg.tar.zst" "$USER_ARCHIVES/"
```

The [Steam Frame manifest](../steamframe/manifests/steamframe_systemd_257_foss.json)
records the upstream URLs for those two archives. Obtain the remaining three
from the pinned Holo Core `mash-20251118.3` core repository:

- [`pambase-20250719-1-any.pkg.tar.zst`](https://holo-packages.steamos.cloud/holo-core-aarch64-preview/mash-20251118.3/core/os/aarch64/pambase-20250719-1-any.pkg.tar.zst)
- [`libnsl-2.0.1-1-aarch64.pkg.tar.zst`](https://holo-packages.steamos.cloud/holo-core-aarch64-preview/mash-20251118.3/core/os/aarch64/libnsl-2.0.1-1-aarch64.pkg.tar.zst)
- `libtirpc-1.3.7-1-aarch64.pkg.tar.zst`, whose exact URL is in the
  [PICO 4 Gamescope delta manifest](../system/gamescope/manifests/pico4_gamescope_delta.json)

With all five files in `USER_ARCHIVES`, run the proof offline:

```bash
PYTHONPATH=vm python3 -B -m frico_vm.curated_boot_driver boot-user-services \
  --packages "$INPUTS" --user-service-packages "$USER_ARCHIVES" \
  --kernel-gzip "$INPUTS/phoenix-7.2-15-Image.gz" --work-dir "$WORK"
```

## Separate Gamescope smoke inputs

The standalone Gamescope software smoke has its own
[95-archive manifest](manifests/gamescope_software_smoke.json), distinct from
the native fetcher's `--include gamescope` plan. Follow the
[Gamescope smoke local staging instructions](GUEST_GAMESCOPE.md#local-inputs):
preserve exact filenames, including epochs, and verify against the manifest.
If the rolling Arch Linux ARM mirror no longer serves a pinned archive such as
[`systemd-libs-262.3-1-aarch64.pkg.tar.xz`](https://pkgmirror.sametimetomorrow.net/aarch64/packages/s/systemd-libs/systemd-libs-262.3-1-aarch64.pkg.tar.xz),
use a previously held local copy or that third-party package archive fallback.
Third-party mirrors have no permanence guarantee, and pin checks verify file
bytes only, not publisher identity; use only copies matching the existing pins.
