# Contributing to Frico

Public GitHub issues and focused pull requests are the normal workflow for changes to Frico. No physical PICO 4 headset is required to develop or run the offline test suites.

## Workflow

1. **Open a GitHub issue** to report bugs, share sourced technical findings, or propose changes before large edits.
2. **Work on a focused branch** scoped to one logical change.
3. **Run the relevant local checks** before opening a pull request.
4. **Open a focused pull request** linking the issue, summarizing what was tested, and stating emulation or hardware limits plainly.

## Local Checks & Execution Boundaries

- **Offline test suites (default):** Default builds and tests run offline without staged inputs, live sandboxes, or touching a headset.
  ```bash
  # All isolated offline Python suites (root, board, native, steamframe,
  # system + base/gamescope/audio/power/network, target, vm, xr/driver, xr/session, xr/controllers)
  make test

  # Optional offline C/C++ suites when touching xr/ or graphics/
  make test-xr
  make test-graphics
  ```
  Run `python3 tools/frico_dev.py test --list` (or `--suite NAME`) to inspect or filter individual suites. Opt-in live ARM64 QEMU boots and staged `bwrap`/`qemu-aarch64` sandbox checks remain separate and are documented in each component's README.
- **Optional online staging:** `make fetch-inputs` explicitly downloads pinned public FOSS archives over HTTPS into a new private directory outside the repository (use `--dry-run` to inspect plans offline).
- **Optional owner-authorized device probing:** Read-only local USB probing (`frico probe --usb`; see [docs/first-device-procedure.md](docs/first-device-procedure.md)) requires explicit owner invocation and is never run by default tests.

### First-party source size

Keep first-party source and configuration files, including tests and templates,
at or below **1,200 physical lines** per file. Blank lines and a final line
without a newline count. `make test` and `make test-root` check this limit
before starting their suites. To run only the check:

```bash
make check-source-size
```

In a Git checkout this checks tracked and non-ignored untracked files. For a
clean source export, such as an unpacked `git archive`, explicitly select
export mode:

```bash
make check-source-size SOURCE_EXPORT=1
```

Use the same `SOURCE_EXPORT=1` setting with `make test` or `make test-root`
in a clean export. A Git listing failure is an error.

## Licensing & Rust Kernel Policy

- **Original Frico work:** Original code and documentation are contributed under the **MIT License** ([LICENSE](LICENSE)).
- **Newly written kernel modules:** Any newly authored Frico Linux kernel module must be written in **Rust** (`CONFIG_RUST=y`, ARM64 little-endian, Linux ≥ 6.1) under Linux-compatible kernel licensing; see [docs/kernel-rust-policy.md](docs/kernel-rust-policy.md). Using existing upstream mainline or community C drivers does not require Rust.
- **Third-party pins & notices:** Upstream packages and fixtures retain their own licenses (see [xr/tests/fixtures/overpressure-2026.12.6/NOTICE.md](xr/tests/fixtures/overpressure-2026.12.6/NOTICE.md)). Do not add unpinned URLs, arbitrary manifest flags, proprietary software, or blanket `"custom"` license exceptions.

## Privacy, Safety & Scope Rules

- **Never upload private or restricted material:** Do not commit or paste device serial numbers, raw ADB outputs, private backups, vendor firmware, `/mnt/vendor/persist` calibration blobs, proprietary Valve/PICO/Qualcomm binaries, or credentials/tokens into issues, pull requests, or commits.
- **No security bypasses:** Do not submit bootloader exploits, Verified Boot bypasses, or instructions for defeating device security controls.
- **Honest boundaries:** Frico has no physical headset installer or verified stock OS rollback path. Do not add unverified hardware claims or promises of automated installation.
