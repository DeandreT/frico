# Contributing to Frico

Frico targets the standard consumer **PICO 4** (`A8110` / `phoenix`) and an open-source subset of ARM64 SteamOS packages. No physical headset is required to develop or run the offline test suites.

## Workflow

1. **Find or open a [GitHub issue](https://github.com/DeandreT/frico/issues)** to report bugs, share sourced technical findings, or propose changes before large edits.
2. **Work on a focused branch** scoped to one logical change.
3. **Run the relevant local checks** before opening a pull request.
4. **Link the issue in your pull request.** Use `Fixes #N` if merging resolves the issue or `Part of #N` if more work remains.

## What to include for independent review

Keep the [pull request](.github/PULL_REQUEST_TEMPLATE.md) short. Explain what
went wrong or was missing, what changes for the user and why. Name anything
deliberately left out. Identify the affected host tool, ARM64 guest or PICO 4
component and any change to input formats, image layout or persistent state.

- Summarize the relevant checks and outcomes for the current revision. For
  docs alone, check links and examples against their sources and run
  `git diff --check`. Describe known problems, refusals and untested paths.
- For each live result you claim, give the environment, action and observation.
  Distinguish generated fixtures, sandbox runs, QEMU guests, simulated XR and
  physical hardware. A virtual disk test establishes only guest behavior.
- For device work, report **temporary boot** (including any `userdata` staging
  or reuse), **permanent `boot` installation**, **normal startup** and
  **stock recovery** separately where relevant. Say what changed and what
  you verified at each step. Restoring `boot` alone does not prove data
  recovery. Never perform another device operation just to fill in a PR.
- For UI changes, attach native before/after screenshots from the running
  target or a short recording for motion and interaction. Label simulated
  views. For performance claims, compare measurements under the same workload
  and setup. Refresh affected evidence after changes. Share only safe,
  redacted evidence in the PR description and keep captures out of Git.

Keep independent review separate from author checks. Evaluate advisory
findings against the change; maintainers decide how to proceed. Review
does not authorize device operations, publication or release.

## Local Checks & Execution Boundaries

- **Offline test suites (default):** Default builds and tests run offline without staged inputs, live sandboxes, or touching a headset.
  ```bash
  # Default isolated offline Python suites
  make test

  # Optional offline C/C++ suites when touching xr/ or graphics/
  make test-xr
  make test-graphics
  ```
  Run `python3 tools/frico_dev.py test --list` (or `--suite NAME`) to inspect or filter individual suites. The root suite uses a trusted `FRICO_RS_BIN` or builds a temporary host CLI with nightly Rust and cached dependencies. See [offline Rust pairing](docs/python-tooling.md#offline-rust-pairing-for-developer-suites) and [bring-up checks](bringup/README.md#offline-checks). Opt-in live ARM64 QEMU boots and staged `bwrap`/`qemu-aarch64` sandbox checks remain separate and are documented in each component's README.
- **Optional online staging:** `make fetch-inputs` explicitly downloads pinned public FOSS archives over HTTPS into a new private directory outside the repository (use `--dry-run` to inspect plans offline).
- **Hardware experiments:** Keep default tests offline. Run physical tests separately, manually or through automation, on a device you control. Coordinate access to a shared connection. Describe which operations queried the device, rebooted it or changed persistent state. Report the observed outcome, including refusals and unknowns. See [first probe](docs/first-device-procedure.md) and [boot and recovery choices](docs/pico4-stock-restore.md).

### Portable CI

[Portable CI](.github/workflows/ci.yml) runs on pull requests and pushes to
`main`. To reproduce it on x86-64 Linux with GNU Make, mold, libbz2-dev,
`bzip2`, `brotli`, Rust nightly, cargo-nextest and the `uv` version in
`pyproject.toml`, start with the pinned Python environment:

```bash
uv sync --locked --only-group quality  # Python from .python-version
source .venv/bin/activate
```

For the independent boot image comparison, run the workflow's **Prepare AOSP
boot image reference tools** shell block in an empty directory outside the
checkout with `set -eo pipefail`. Replace the final `echo` with
`export PATH="$PWD:$PATH"` in the same shell. The block verifies all three
Android 15 r1 files, then runs `./mkbootimg --help` and
`./unpack_bootimg --help` under the active Python before exposing the tools.
Return to the checkout and run:

```bash
cargo +nightly fetch --locked --manifest-path rust/Cargo.toml
cargo +nightly fetch --locked --manifest-path bringup/init/Cargo.toml
make python-quality
export RUSTFLAGS="-Zthreads=4 -C link-arg=-fuse-ld=mold"
export RUST_TARGET_DIR="$(mktemp -d)"
cargo +nightly nextest run --workspace --locked --offline \
  --manifest-path rust/Cargo.toml --target host-tuple --target-dir "$RUST_TARGET_DIR" \
  -E 'not (package(=firmware-image) and test(=ota::tests::component_inventory_and_publication_use_only_the_three_pins))'
make test-bringup-rust
cargo +nightly test --doc --workspace --locked --offline \
  --manifest-path rust/Cargo.toml --target host-tuple --target-dir "$RUST_TARGET_DIR"
FRICO_RS_BIN="$RUST_TARGET_DIR/x86_64-unknown-linux-gnu/debug/frico-rs" \
  python3 tools/frico_dev.py test --suite root --suite bringup-init
```

CI checks the whole Python registry, lock and all Ruff and ty groups
independently of the host tests.
The host tests use generated inputs and reuse the workspace CLI. The full
`make test-rust` also runs the OTA publication integration, which requires
`mkfs.ext4` and a live bubblewrap sandbox with `debugfs`. Run the wider
offline suites separately for changes involving pinned ARM64 helpers, emulation
or sandboxes. CI needs no staged vendor files or hardware.

### First-party source size

When writing and reviewing changes, keep first-party source files, including
tests, at or below **1,200 lines** per file. Split longer files by responsibility.

## Licensing & Rust Kernel Policy

- **Original Frico work:** Original code and documentation are contributed under the **MIT License** ([LICENSE](LICENSE)).
- **Newly written kernel modules:** Any newly authored Frico Linux kernel module must be written in **Rust** (`CONFIG_RUST=y`, ARM64 little-endian, Linux ≥ 6.1) under Linux-compatible kernel licensing; see [docs/kernel-rust-policy.md](docs/kernel-rust-policy.md). Using existing upstream mainline or community C drivers does not require Rust.
- **Third-party pins & notices:** Upstream packages and fixtures retain their own licenses (see [xr/tests/fixtures/overpressure-2026.12.6/NOTICE.md](xr/tests/fixtures/overpressure-2026.12.6/NOTICE.md)). Do not add unpinned URLs, arbitrary manifest flags, proprietary software, or blanket `"custom"` license exceptions.

## Privacy, Safety & Scope Rules

- **Never upload private or restricted material:** Do not commit or paste device serial numbers, raw ADB outputs, private backups, vendor firmware, `/mnt/vendor/persist` calibration blobs, proprietary Valve/PICO/Qualcomm binaries, or credentials/tokens into issues, pull requests, or commits.
- **No security bypasses:** Do not submit bootloader exploits, Verified Boot bypasses, or instructions for defeating device security controls.
- **Honest boundaries:** Label [installation and recovery](bringup/README.md#installation-and-recovery) results from virtual disks as guest tests. Report physical `userdata` staging and reuse under temporary launch separately from permanent `boot` installation, normal startup and verified stock recovery. Do not add unverified hardware claims or promises of automated installation.
