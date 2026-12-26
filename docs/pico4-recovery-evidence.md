# PICO 4 offline recovery evidence

Both commands use the same Rust assessor to verify an owner-maintained manifest against local files:

```sh
frico assess probe.sanitized.json --recovery-manifest ./private/recovery.json --format json
frico-rs --format json device assess probe.sanitized.json --recovery-manifest ./private/recovery.json
```

The Python `frico assess` and `frico probe` commands require the matching `frico-rs`
executable. Pair it at `<Python installation prefix>/bin/frico-rs`, or set
`FRICO_RS_BIN` to the absolute path of a trusted, already built `frico-rs`
for an out-of-tree build (`PYTHONPATH=src` for a source checkout). The path
cannot use symlinks, and the executable and path must be controlled by the
current user or the system administrator. No `PATH` lookup, implicit build,
download, or Python assessment fallback occurs. The Python report still uses
`frico.assessment.v1`; a completed incompatible assessment exits 0 in Python
and 2 in the direct Rust CLI. An input or engine failure exits 2 in both.

Python tools can reuse `frico._engine` from an installed package or by adding
the fixed checkout `src` directory to their import path. Use
`run_engine(arguments, payload=bytes_on_stdin, timeout=seconds, output_limit=bytes)`
to get an `EngineResult` with `returncode` and `stdout`. Callers own the subcommand's
request and response validation; keep private data off the argument list.
`require_engine()` checks the pairing without launching anything. Both functions
raise `EngineUnavailable` with a fixed diagnostic on transport failure.

`observed_boot_state` describes a sanitized probe, not the state of a connected device. A standard PICO 4 candidate with exactly `ro.boot.flash.locked=0`, `ro.boot.vbmeta.device_state=unlocked`, and `ro.boot.verifiedbootstate=orange` reports `unlocked` and `already_unlocked: true`. A coherent locked triple reports `locked`. Incomplete, invalid, contradictory, or wrong-target evidence reports `unknown`; the Bootloader & Verified Boot gate distinguishes the reasons. `oem_unlock_allowed` displays the separately reported OEM eligibility flag (`"0"`, `"1"`, or `null`).

The assessment accepts `A8110` / `PICOA8110` / `Phoenix_ovs` as candidate signals alongside its existing vendor, platform, architecture, and sibling checks. Those names alone do not establish consumer edition, DDR type, or the authenticity of a build such as PICO OS 5.13.8. A factory reset provides no evidence of a stock reinstall or rollback.

## Build a manifest

Use local reference files. Record the length and SHA-256 you expect for each role. An independent reference helps detect a wrong input. A digest made only from the current copy has no independent baseline. Keep the manifest and all listed files in a private directory that you own (`0700` directories, `0600` files are suitable). All files must have a single hard link. Use neutral names without serials or other personal information; paths are relative to the manifest's directory.

### Fixed checklist (v1)

This **synthetic partial v1 manifest** uses the length and SHA-256 of the fictitious bytes `abc` for its layout fixture:

```json
{
  "schema_version": "frico.recovery.manifest.v1",
  "files": [
    {
      "role": "gpt_layout",
      "path": "reference/layout.txt",
      "size": 3,
      "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }
  ]
}
```

- Reference roles: `stock_archive`, `gpt_layout`, and `abl` (an ABL reference with no independently identified slot).
- Partition checklist roles: `abl_a`, `abl_b`, `boot_a`, `boot_b`, `devinfo`, `dtbo_a`, `dtbo_b`, `modemst1`, `modemst2`, `persist`, `vbmeta_a`, and `vbmeta_b`. Use a slot-specific role only when your independent record identifies that slot. A GPT listing cannot fill a partition-copy role.
- The UTF-8 JSON is limited to 16 KiB, with one to 15 entries and no unknown or duplicate keys, roles, or paths. `size` is a positive integer; the sum of listed sizes is capped at 32 GiB. Digests are exactly 64 lowercase hex characters.
- A listed path is at most 192 characters and four components. Each component is 1–64 characters, starts with a lowercase ASCII letter or digit, and uses only lowercase ASCII letters, digits, dots, underscores, or hyphens. The verifiers refuse absolute paths, traversal, symlinks, non-regular files, aliases to the same file, and inputs accessible by a group or other users. The manifest itself cannot be a reference entry. Only the listed files are checked. Keep the directory stable while checking.

### Requested partition scope (v2)

With either assessor, select `frico.recovery.manifest.v2` and declare the exact roles you want compared in `requested_partition_roles`. For example, the synthetic bytes `abc` below cover only the first of two requested roles:

```json
{
  "schema_version": "frico.recovery.manifest.v2",
  "requested_partition_roles": ["recovery", "dtbo_a"],
  "files": [
    {
      "role": "recovery",
      "path": "reference/recovery.fixture",
      "size": 3,
      "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }
  ]
}
```

- For each of `abl`, `boot`, `dtbo`, `vbmeta`, and `recovery`, choose the unsuffixed role or the exact `_a` / `_b` roles independently recorded for that partition. The two slot roles may be requested together. An unsuffixed role is a separate role, not a fallback for an unknown slot. Mixing it with either slot role for the same partition is an error.
- `devinfo`, `persist`, `modemst1`, and `modemst2` are also valid partition roles. Frico never selects a scope based on filenames, device properties, or a GPT listing.
- The requested list must be nonempty and unique. Every listed partition file must match an exact role in that list. `stock_archive` and `gpt_layout` may be listed as separate references, but cannot be requested or counted as partition copies. A requested role without a listed file is missing. An empty `files` list is valid in v2 and reports every requested role missing; an invalid listed file still fails the entire assessment.
- The same 16 KiB manifest, 15-file, 32 GiB byte, path, and privacy limits apply. JSON reports give `requested_partition_roles`, `matched_partition_roles`, and `missing_partition_roles` in request order. `scope_complete` means only that every requested partition role has matching reference bytes; it does not imply the v1 checklist is complete.

## Interpret the outcome

In v1, `checklist_complete` requires matching `stock_archive`, `gpt_layout`, and every partition checklist role; `abl` by itself does not fill either `abl_a` or `abl_b`. A listed file that is missing, unsafe, wrongly sized, or mismatched, or an invalid manifest, exits with status 2 and a static error. Recovery reports do not include filenames, paths, digest values, or payload contents.

A match is evidence about bytes under a supplied role. The recovery manifest verifier does not inspect ZIP contents, identify an OTA as full or incremental, authenticate the publisher, prove slot/source provenance or complete partition capture, or verify that these files can restore the device. For `stock_archive`, supply the size and SHA-256 of the whole archive. Component hashes from [private firmware staging](../bringup/README.md#read-only-evidence-and-private-firmware) cover only selected parts. The checklist cannot establish coverage of every partition, app save, setting or calibration file.

## Reading an assessment

`frico assess` and `frico-rs device assess` evaluate the saved snapshot. `BLOCKED` identifies a specific problem, such as a conflicting boot state, a locked loader for a custom image or an incompatible target. Missing or partial lock signals yield `UNKNOWN`. A coherent unlocked triple yields `WARN`: it does not establish Fastboot command support. The installed Android kernel version does not constrain a different kernel supplied by a boot image.

Backup coverage is `UNKNOWN` without a recognized verified shared backup or matched reference files. With either, `WARN` highlights residual risk, even for a complete requested scope. Missing roles remain visible. The v1 `unsatisfied_prerequisites` list is empty because the tool prescribes no backup scope.

`BLOCKED_ON_PREREQUISITES` summarizes the blocked checks. `PROCEED_WITH_CAUTIONS` means none of those checks reported a blocker. Neither decides which experiment to run. The legacy `ram_boot_ready`, `native_boot_ready` and `device_installation_allowed` flags stay false: this offline command cannot demonstrate a boot or grant permission. See [boot experiments and recovery choices](pico4-stock-restore.md) for ways to investigate unknowns and assess the consequences of a write.
