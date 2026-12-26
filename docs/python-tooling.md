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

This verifies the installed versions and offline lock, validates the maintained
file registry, runs Ruff lint and formatting checks, then runs
`ty check --error-on-warning` per component group and Python floor. The command
never installs, syncs, fetches dependencies, or applies fixes. A missing tool,
mismatched version, unregistered `.py` file, or overlapping group fails the
check. The regular `make test` and other offline commands do not need uv.

To inspect or check a single component group locally:

```bash
python3.15 -I -B tools/python_quality.py --list-groups
python3.15 -I -B tools/python_quality.py --group board
```

### Floors, groups, and direct Ruff / ty invocations

`pyproject.toml` keeps one source of truth for Python floors:

- `[tool.ruff] target-version = "py310"` sets the default floor for maintained
  Python across packages, tools, and tests.
- `[tool.ruff.per-file-target-version]` lists every floor above `py310` using
  disjoint exact `.py` paths or recursive `<dir>/**/*.py` subtrees (`native` and
  `steamframe` at `py311`; `bringup/image` and `bringup/kernel` at `py312`;
  `tools/frico_dev.py`, `tools/_frico_dev_parts/`, `tests/dev_entrypoint_cases/`,
  selected 3.11 root tests, and `xr/tests/run_monado_offline_tests.py` at
  `py311`; `tools/python_quality.py` at `py315`), plus an explicit `py310` entry
  for every installed `src/frico/` module.

`[tool.frico.python-quality.groups.<name>]` assigns every maintained `.py` file
to exactly one component group with its ordered `ty` import roots (`roots`).
Running `ty` per group with `-c 'environment.root = [...]'` keeps sibling
`tests/` packages and `fixtures.py` modules in different components from
shadowing each other. The checker scans source exports without `.git` and
includes Python under hidden tool directories. It skips Git metadata, caches,
virtual environments and build outputs, including Cargo `target/` directories,
and checks Frico's top-level `target/` Python package.

All maintained Python files must pass Ruff lint (`ANN`, `I`, `PYI`, existing
`[tool.ruff] src`), Ruff formatting, and `ty check --error-on-warning` against
their declared floor's standard library. Run Ruff from the repository root so
it reads the floor and import settings from `pyproject.toml`. When you run ty
directly, pass the ordered roots and check each floor separately. Use
`--list-groups` to see a group's roots and floors:

```bash
ruff check --no-fix --no-cache <files...>
ruff format --check --no-cache <files...>
ty check --error-on-warning --python "$(which python3.15)" \
  --python-version <floor> -c 'environment.root = [<roots...>]' <files...>
```

Add each new installed CLI module explicitly to
`[tool.ruff.per-file-target-version]` by its full `src/frico/` path with
`"py310"`. Files added inside an existing component group join automatically
with that group's floor and roots; add a new `[tool.frico.python-quality.groups.<name>]`
table before introducing a new top-level Python tree.

The developer entry point owns CLI dispatch. Its implementation modules
separate manifest planning and policy, verified transfers, VM and bundle
handoffs, and isolated suite discovery. The original developer tests still
run together with `python3 -m unittest tests.test_dev_entrypoints`.

### Offline Rust pairing for developer suites

Any real developer test invocation that selects `root`, `system`,
`system-audio`, `system-base`, `system-gamescope`, `system-network`,
`system-power`, `native`, `steamframe`, `xr-session`, `xr-controllers`, `target`,
or `vm` uses the host `frico-rs` executable. The opt-in `bringup-firmware` suite,
selected by `make test-bringup-firmware`, needs `frico-rs` for its native bundle checks
and `firmware-image` for its synthetic staging and MDT fixtures. It also uses
the existing offline DSP fixture pairing.
The opt-in `bringup-image` suite, included in `make test-bringup`, uses the
host `boot-image` executable. To reuse prebuilt executables, set
`FRICO_RS_BIN`, `FRICO_BOOT_IMAGE_BIN`, or `FRICO_FIRMWARE_IMAGE_BIN` to an
absolute path to the matching trusted executable. An explicit but invalid
pairing fails the affected tests without a fallback build for that executable.

The runner builds any missing host executables together in one
`cargo +nightly build --offline --locked` invocation, using installed nightly
Rust and cached dependencies. It passes automatic pairings only to the suites
that need them, and forwards `FRICO_FIRMWARE_IMAGE_BIN` only to
`bringup-firmware`. The build uses a disposable target under `TMPDIR` outside
the checkout (default `/tmp`); the runner removes it even when tests fail.
Listing suites and injected test runners do not build anything.

Direct `unittest` invocations that include assessment, recovery, backup
verification or export, image inspection, verified overlays, or file and
lockfile verification need `FRICO_RS_BIN` or the installed pairing. Direct
bring-up image and firmware tests need the equivalent `boot-image` and
`firmware-image` pairings, respectively. Application commands remain
prebuilt-only; see the [recovery guide](pico4-recovery-evidence.md) for
discovery and trust rules.

### Offline AArch64 fixtures

For the target and native synthetic fixtures, use the maintained runner:

```bash
make test EXTRA_ARGS='--suite target --suite native'
```

Target discovery of `test_standalone_session.py` or
`test_staging_and_system_handoff.py`, and native discovery of
`test_optin_integrations.py`, use the pinned DSP, standalone and XR identity ELFs.
The standalone session tests alone also use a freshly compiled ARM64 Rust
libtest in private scratch, and require Bubblewrap for the installed CLI
fixture. Target DSP CLI, target safety, and firmware handoff tests use the
DSP ELF. On x86-64 the ARM64 execution fixtures use the installed
`/usr/bin/qemu-aarch64`; ARM64 runs the binaries natively.

Set `FRICO_DSP_RUNTIME_BIN`, `FRICO_STANDALONE_SESSION_BIN` or `FRICO_XR_IDENTITY_BIN`
to reuse exact pinned ELFs. The runner verifies explicit files and builds
the missing static release ELFs together once with the
[pinned nightly and cached AArch64 musl toolchain](../target/docs/pico4-standalone-rust.md#offline-asset),
builds the missing GNU client with `make -C xr standalone-identity` when needed,
then compiles the standalone libtest separately only when selected. Standard
suite runs ignore inherited `DSP_RUNTIME_BIN`, `DSP_RUNTIME_RUNNER`, and
`STANDALONE_SESSION_TEST_BIN`. The test runner removes its verified copies and
build target on exit. List-only, mock, and unrelated runs need no ARM64 assets.

`uv.lock` resolves the development packages, not uv or CPython. After an
intentional pin update, regenerate it with the pinned `uv lock` and verify it
with `uv lock --check`. The Make target performs the freshness check offline.
