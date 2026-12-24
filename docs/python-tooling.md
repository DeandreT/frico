# Python tooling

Frico's opt-in quality environment uses CPython 3.15.3 (`.python-version`),
uv 0.14.0 (`tool.uv.required-version`), Ruff 0.17.8, and ty 1.5.0 (the
`quality` dependency group and `uv.lock`). These are development pins.
The package still requires Python 3.10+ with no runtime dependencies, and
the integrated offline workflow still requires Python 3.11+. Guest and
component-specific requirements are unchanged.

With the pinned interpreter and the three pinned tools already available on
`PATH`, run:

```bash
make python-quality PYTHON=python3.15
```

This checks the installed versions and lock, runs Ruff lint and formatting
checks, then runs `ty check --error-on-warning` once per Python floor. The
command does not install, sync, fetch dependencies, or apply fixes. A missing
or mismatched tool fails the check. The regular `make test` and other offline
commands do not need uv.

The enforced files are the keys of `[tool.ruff.per-file-target-version]` in
`pyproject.toml`, and each value is that file's Python floor.

The installed CLI package (`src/frico/`) and the overlay bridge
(`system/src/frico_system/native_boundary.py`) use Python 3.10.
`tools/frico_dev.py` and its implementation under
`tools/_frico_dev_parts/` use Python 3.11; `tools/python_quality.py` uses 3.15.
All enforced files must pass Ruff formatting and annotation lint. ty checks
each file against its floor's standard library with selected stricter rules
and treats warnings as failures.
Add each new installed CLI module to the table by its full `src/frico/` path
with the `py310` target. For a component with a different layout, add an
explicit source root before registering its modules.

The developer entry point owns CLI dispatch. Its implementation modules
separate manifest planning and policy, verified transfers, VM and bundle
handoffs, and isolated suite discovery. The original developer tests still
run together with `python3 -m unittest tests.test_dev_entrypoints`.

### Offline Rust pairing for developer suites

Any real developer test invocation that selects `root`, `system`,
`system-audio`, `system-base`, `system-gamescope`, `system-network`,
`system-power`, `native`, `target`, or `vm` uses the host `frico-rs`
executable. The opt-in `bringup-firmware` suite, selected by
`make test-bringup-firmware`, also needs it for its native bundle checks.
The opt-in `bringup-image` suite, included in `make test-bringup`, uses the
host `boot-image` executable. To reuse prebuilt executables, set
`FRICO_RS_BIN` or `FRICO_BOOT_IMAGE_BIN` to an absolute path to the matching,
trusted executable. An explicit but invalid pairing fails the affected tests
without a fallback build for that executable.

The runner builds any missing host executables together in one
`cargo +nightly build --offline --locked` invocation, using installed nightly
Rust and cached dependencies. It passes automatic pairings only to the suites
that need them. The build uses a disposable target under `TMPDIR` outside the
checkout (default `/tmp`); the runner removes it even when tests fail. Listing
suites and injected test runners do not build anything.

Direct `unittest` invocations that include assessment, recovery, backup
verification or export, image inspection, verified overlays, or file and
lockfile verification need `FRICO_RS_BIN` or the installed pairing. Direct
bring-up image tests need the equivalent `boot-image` pairing. Application
commands remain prebuilt-only; see the [recovery guide](pico4-recovery-evidence.md)
for discovery and trust rules.

`uv.lock` resolves the development packages, not uv or CPython. After an
intentional pin update, regenerate it with the pinned `uv lock` and verify it
with `uv lock --check`. The Make target performs the freshness check offline.
