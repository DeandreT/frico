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
`pyproject.toml`, and each value is that file's Python floor:

`tools/frico_dev.py` and its implementation under `tools/_frico_dev_parts/`
use Python 3.11; `tools/python_quality.py` uses 3.15. All enforced files must
pass Ruff formatting and annotation lint. ty checks each file against its
floor's standard library with selected stricter rules and treats warnings as
failures. The default Ruff target remains Python 3.10 for package code.
To extend coverage, add a fully annotated tool to the per-file target table;
add an explicit source root first for a component with a different layout.

The developer entry point owns CLI dispatch. Its implementation modules
separate manifest planning and policy, verified transfers, VM and bundle
handoffs, and isolated suite discovery. The original developer tests still
run together with `python3 -m unittest tests.test_dev_entrypoints`.

`uv.lock` resolves the development packages, not uv or CPython. After an
intentional pin update, regenerate it with the pinned `uv lock` and verify it
with `uv lock --check`. The Make target performs the freshness check offline.
