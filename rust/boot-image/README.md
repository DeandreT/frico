# Offline Rust diagnostics image engine

`boot-image` is a Linux host package for Frico's deterministic Android v2
diagnostics container. It is a separate workspace member, outside the
default device-tool build. The production entry point remains the Python
packer until its wrapper is deliberately switched over.

```sh
boot-image pack --kernel-bundle "$bundle" --kernel-audit "$receipt" \
  --init "$init" --init-sha256 "$init_sha256" --output "$private/boot.img"

boot-image verify --kernel-bundle "$bundle" --kernel-audit "$receipt" \
  --init "$init" --init-sha256 "$init_sha256" --boot-image "$private/boot.img"
```

The caller must establish trust in the receipt from the independently run
kernel audit. `verified: true` and four SHA-256s bind the receipt to the exact
bounded reads of `Image`, `Image.gz`, `sm8250-pico4-phoenix.dtb`, and `config`.
`artifacts.json` is a required bundle member and cannot replace the audit
receipt. The `--init-sha256` pin must come from the separate production init
handoff. Matching inputs do not authenticate their provenance by themselves.

Both commands default to raw `Image`. Select `--kernel-format gzip` on both
commands for the gzip-kernel container. The initramfs is always deterministic
gzip over the exact six-entry root-owned newc archive. The host system zlib
backend is intentional: the compressed bytes must match Python's reference.

Use `--phoenix-stock-header` on both commands for the [experimental A8110
Fastboot header](../../bringup/image/README.md#temporary-boot-on-the-standard-pico-4).
The header values describe the file; the loader selects runtime addresses.
`--layout` selects an arithmetic-only numeric reference instead. With neither
option the report uses the synthetic layout. `verify` can optionally read
`--handoff-evidence` for a separate comparison of submitted RAM ranges, and
optionally pair `--handoff-dtb` with `--handoff-evidence` to cross-check a
bounded regular final v17 FDT against those ranges and the verified payloads.
Neither option can combine with `--extract-to`, and `--handoff-dtb` requires
`--handoff-evidence`. Passing either check establishes consistency of supplied
files only—not provenance, loader behavior, dynamic reservation placement,
hardware safety, or boot authorization. `physical_handoff_verified` remains
`false`.

An output or extraction parent must already be private (`0700`), caller
owned, absolute, and outside Git worktrees. Destinations are created fresh;
inputs and parent traversal reject symlinks. Extraction writes only
verified section files and never expands a filesystem archive.

The host `boot-image` tests compare raw and gzip images and JSON reports
against the unchanged Python test fixtures. They also use installed AOSP
tools when available to independently unpack and reproduce the image. The
reference fixture's audit double is synthetic and is never an approval for
production inputs.
