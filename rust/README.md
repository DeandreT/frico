# Frico Offline Rust CLI (`rust/`)

MIT-licensed native Rust verification and read-only inspection tooling (`device-tools` package, `device_tools` library, `frico-rs` binary) coexisting alongside the Python `frico` CLI with no changes to Python APIs.

## Scope & Limits

- **No OS installer or unlock tooling:** `frico-rs` does not change a bootloader, bypass Verified Boot, extract firmware, flash partitions, write to a headset, or download packages. [Owner-run private firmware staging](../bringup/README.md#read-only-evidence-and-private-firmware) is separate.
- **Validity of trust reference:** `firmware verify` and `firmware verify-manifest` check only that local non-empty regular files match the SHA-256 digest or checksum manifest you supply. Even when your digest reference comes from a trusted source, a SHA-256 match cannot prove cryptographic publisher signatures or hardware compatibility.
- **Partial backups and snapshots vs. boot/restore readiness:** Both `frico.backup.manifest.v1` (allowlisted shared folders) and `frico.owner_shared_snapshot.v1` (owner shared-storage snapshots) cover user-accessible shared files only. Neither backs up app-private `/data/data`, keys, factory calibration, or stock PICO OS, and verifying a backup, snapshot, or restored copy never implies boot or OS installation readiness or provides stock OS rollback.
- **Read-only hardware commands:** The following commands **may access real, explicitly selected Linux interfaces**:
  - `hardware inspect --root ...` accepts offline fixture trees as well as an explicitly chosen `/` for read-only Linux sysfs/procfs inspection.
  - `hardware video --device ...` probes read-only V4L2 driver capabilities, formats, and frame sizes only (no buffer allocation, control writes, or frame streaming); capability reporting alone does not prove camera/decoder operation on physical hardware.
  - `hardware observe-usb --port ...` passively observes one explicitly selected host USB connector; see [USB observation](#passive-linux-usb-observation).
  - Automated tests run solely against synthetic temporary fixtures and never access real hardware.
- **Offline hardware registration:** `hardware registration --root <snapshot>` correlates the Phoenix device tree, Linux driver bindings, and sysfs class ancestry for the four OV7251 slots, IMX471, ALSA playback/capture, and QCA6390 Wi-Fi/Bluetooth. It accepts only a caller-supplied offline tree, refuses `/` and linked or mounted `sys` trees, and opens no `/dev` nodes. See [registration evidence](#registration-evidence).
- **Static kernel checks only:** `kernel check` inspects static `.config` text and optional `.ko` ELF/`.modinfo` metadata only. It performs **no cryptographic module signature trust verification and never loads kernel modules**.
- **Privacy defaults:** Error responses and reports use static codes and aggregate counts without echoing raw host paths, personal filenames, device serials, untrusted JSON snippets, or invalid CLI argument values.
- **Safety lints:** `#![deny(unsafe_code)]` on `device_tools` (narrowly audited UAPI calls only in `hardware::video`); `#![forbid(unsafe_code)]` on the `frico-rs` binary and `common`.

## Required Input Schemas

- `device assess`: sanitized `frico.probe.v1` JSON (produced by Python `frico probe --format json`), with optional allowlist backup verification JSON (`frico.backup.v1` from Python `frico backup verify --format json`, or `frico.rs.backup.verify.v1` from `frico-rs --format json backup verify`; shared-storage snapshots and failed/contradictory reports are never accepted as allowlist backups). See [offline recovery evidence](../docs/pico4-recovery-evidence.md) for the separate `--recovery-manifest` input and boot-state interpretation.
- `backup verify`: private owner-only (`0700`/`0600`) directory containing either `backup-manifest.json` (`frico.backup.manifest.v1`) or `snapshot-manifest.json` (`frico.owner_shared_snapshot.v1`) plus `files/`, with optional `--restored` directory containing exported files.
- `firmware verify`: non-empty regular local file and a 64-character lowercase hexadecimal SHA-256 digest (empty zero-byte files are rejected by design).
- `firmware verify-manifest`: explicit directory of non-empty regular files and a GNU `SHA256SUMS` file (64 lowercase hex digits, two spaces or ` *`, clean relative POSIX path; no leading `/` or `..`). Example matching `printf 'hello world\n'` and `printf 'frico-sample\n'`:

```text
a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447  hello.txt
0c531c61b5fa0e1649d7d6fdc100f20753376dc236303c492b64b3fcdac1a2a9  notes/manifest-note.txt
```

- `hardware inspect`: explicit root directory (`--root`), either an offline sysfs/procfs fixture directory or an explicitly chosen `/`.
- `hardware video`: explicit canonical Linux V4L2 character device path (`--device`, e.g., `/dev/video0`).
- `kernel check`: Kbuild-resolved Linux `.config` file (`--config`), plus optional uncompressed `.ko` module (`--module`) and expected target release (`--release`). Linux 7.2's `CONFIG_BINDGEN_VERSION_TEXT` (for example, `"bindgen 0.71.1"`) is reported as `config_bindgen_version: 7101` when no numeric bindgen version is set. This reads recorded metadata without running bindgen.

## Userspace Workspace & Builds

`rust/Cargo.toml` is the userspace workspace root (Cargo resolver 3), and `rust/Cargo.lock` stays here. `device-tools` is the default package and `cargo run` selects the `frico-rs` CLI. Select any additional binary in this package with `--bin NAME`. Add a workspace member only when a real shared userspace crate is needed. The `diag-init` package in `bringup/init/` keeps its own manifest and lockfile; Linux kernel builds remain under Kbuild.

Requires Rust `>= 1.88` (edition 2024) and an out-of-tree `--target-dir`. The repository's top-level `target/` is the Python `frico_target` package, not a Cargo output directory. `--offline --locked` requires the workspace's locked dependencies to be available in the local Cargo cache.

```bash
WORK_DIR=$(mktemp -d -t frico-work.XXXXXX)
TARGET_DIR=$(mktemp -d -t frico-rust-target.XXXXXX)
chmod 700 "$WORK_DIR" "$TARGET_DIR"

# Offline build (when local Cargo cache already holds rust/Cargo.lock crates)
cargo build --manifest-path rust/Cargo.toml --bin frico-rs --offline --locked --release \
  --target-dir "$TARGET_DIR"

# Static ARM64 build (requires `rustup target add aarch64-unknown-linux-musl`; uses bundled `rust-lld`)
cargo build --manifest-path rust/Cargo.toml --bin frico-rs --offline --locked --release \
  --target aarch64-unknown-linux-musl --target-dir "$TARGET_DIR" \
  --config 'target.aarch64-unknown-linux-musl.rustflags=["-C","linker=rust-lld","-C","linker-flavor=ld.lld","-C","target-feature=+crt-static"]'
```

## CLI Examples

Global option: `--format text` (default) or `--format json`.

```bash
BIN="$TARGET_DIR/release/frico-rs"

# Offline PICO 4 vs. Steam Frame OS compatibility matrix
"$BIN" device matrix

# Offline compatibility assessment from a sanitized probe report (optional backup verify JSON)
"$BIN" --format json device assess "$WORK_DIR/probe.json" \
  --backup-verify-json "$WORK_DIR/backup-verify.json"

# Offline verification of a private backup or shared snapshot (and optional restored copy)
"$BIN" --format json backup verify "$WORK_DIR/pico4-backup" \
  --restored "$WORK_DIR/restored-copy"

# Offline SHA-256 verification using verified non-empty sample files
mkdir -p "$WORK_DIR/artifacts/notes"
printf 'hello world\n' > "$WORK_DIR/artifacts/hello.txt"
printf 'frico-sample\n' > "$WORK_DIR/artifacts/notes/manifest-note.txt"
cat > "$WORK_DIR/SHA256SUMS" <<'EOF'
a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447  hello.txt
0c531c61b5fa0e1649d7d6fdc100f20753376dc236303c492b64b3fcdac1a2a9  notes/manifest-note.txt
EOF

"$BIN" firmware verify "$WORK_DIR/artifacts/hello.txt" \
  --sha256 a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447
"$BIN" firmware verify-manifest --dir "$WORK_DIR/artifacts" \
  --checksums "$WORK_DIR/SHA256SUMS"

# Read-only hardware telemetry (offline fixture tree, or explicit `/` on Linux) and V4L2 capabilities
"$BIN" hardware inspect --root "$WORK_DIR/sysfs-fixture"
"$BIN" hardware inspect --root /
"$BIN" hardware video --device /dev/video0

# Static Linux .config and optional .ko module metadata check (no signature trust or loading)
"$BIN" kernel check --config "$WORK_DIR/kernel.config" \
  --module "$WORK_DIR/sample.ko" --release 7.2.0-pico4
```

### Packaged Steam Frame Session Check

`frico-rs --format json steam-packaged-session --root /absolute/isolated/root`
checks the compiled-in MIT `deckard-steamvr-session` `1.6.1-8` (`aarch64`) pins
inside an already-prepared, isolated offline OS root without QEMU or synthetic
assumptions. It uses the shared `system_observation::packaged` verifier over one
confined root descriptor (`openat2`, no symlinks, no mount or nested Btrfs
subvolume crossings), refuses the live root (`/` and aliases), relative paths,
symlink components, private home directories, and kernel virtual trees, and
never executes inputs or prints raw paths, contents, commands, or usernames.

The report separates the seven packaged session members (`packaged_files` and
`members`), the three directly referenced `0755` support helpers
(`required_helpers` and `helpers`: `mesavars.sh`, `gamescope-cleanup`,
`gamescope-env-list`), and five independent system-wide conflict checks
(`conflicts`: vendor/etc SDDM configs, duplicate desktop entries, systemd user
unit overrides/masks, and broad prefix/type-wide drop-ins). Exit `0`
(`status: "exact_match_clear"`, `passed: true`) requires all 7 + 3 exact pins to
match with every conflict check `"none"`; matched pins with competing overrides
exit `2` as `"matched_with_conflicts"` while preserving member and helper match
statuses. Every report leaves `inputs_executed`, `effective_startup_verified`,
`client_or_runtime_verified`, and `physical_hardware_verified` false. See
[`native/steam-session.md`](../native/steam-session.md).

### Synthetic Steam Session Loader Preflight

`frico-rs steam-loader-preflight --policy synthetic-arm64-v1 --root <synthetic-tree> --format json`
checks the fixed synthetic Gamescope, SteamVR launcher/server/compositor, and
Steam Client roles. `--client-entry usr-bin-steam` accepts the fixed
`/usr/bin/steam` alias when it resolves to the synthetic direct client main.
Wrapper refusal and bootstrap archive presence are reported separately. Only
the Zstandard magic is checked; archive members are not opened.

The policy checks the native ELF entry, the declared GNU ARM64 interpreter and
the bounded transitive `DT_NEEDED` closure. For each needing object it searches
supported `DT_RUNPATH` entries in order, then `/lib` and `/usr/lib`. Accepted
runpaths are literal `$ORIGIN` at a declared library directory, or the absolute
directories `/lib`, `/usr/lib`, `/usr/lib/steam/steamrtarm64`,
`/opt/steamvr/bin/linuxarm64` and `/opt/steamvr/lib/linuxarm64`. A symlink alias
to the same resolved file is allowed; distinct candidates are ambiguous.
Legacy `RPATH`, other tokens, relative directories, and environment- and
cache-dependent search are outside this model.

Exit `0` (`passed: true`) means the synthetic static prerequisites passed;
exit `2` means the preflight or invocation was refused. Every inspection
report leaves `installed_system_verified`, `symbol_binding_verified`,
`inputs_executed`, and `runtime_verified` false. The preflight does not
establish real client or translation readiness, runtime-loaded plugins,
systemd activation, or selected Btrfs volume identity.

### Registration evidence

Run `frico-rs --format json hardware registration --root "$SNAPSHOT_ROOT"` with an offline root that has a `sys/` subtree and relative Linux-style links. An exact `pico,phoenix` / `qcom,sm8250` compatible list is required. The observer checks:

- Four platform OV7251 sensors by their DT slots, and the IMX471 on the pinned CCI I²C controller. The registered subdevice must point to the same sensor device as its driver binding; a generic CAMSS `video*` node does not count.
- The board's `snd-sm8250` binding and `PICO4` ALSA card, with separate evidence for PCM 0 playback and PCM 1 capture on that card.
- The board's `17cb:1101` PCI device with `ath11k_pci` and its registered wiphy. A network interface counts only when its `device` link points to that PCI device and its `phy80211` link points to that wiphy. Bluetooth checks the pinned UART6 serdev with `hci_uart_qca` and its registered HCI controller.

The [pinned Phoenix DTS](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts) defines the board routes; the [pinned V4L2 core](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/media/v4l2-core/v4l2-device.c#L191-L230) parents registered subdevices to their sensor devices. Evidence states distinguish missing declarations, disabled nodes (including disabled ancestors), declared-only, bound, registered, mismatched, ambiguous, and unavailable observations. Exit `0` means the snapshot produced a report even if evidence is incomplete; exit `2` means the root or board identity was refused. Output contains no input paths, addresses, or interface names. Registration does not establish frame capture, audio playback, link traffic, pairing, or hardware readiness.

### Passive Linux USB observation

`frico-rs --format json hardware observe-usb --port <PORT> --seconds 60`
requires a privately known Linux USB device port name (format `1-2.3`, no
`usb:` prefix) with a complete active ADB configuration at startup. The
window is 1–120 seconds (default 60). Wait for `USB observer: ready.` on
stderr. This manual command only observes: it never opens USB device nodes,
calls clients, or performs a transition.

The report retains a bounded sequence from the baseline through the end of
the window. It separates no observed transition, departure without observed
reattachment, incomplete or unreadable evidence, and attachments with other,
ADB (`ff/42/01`), Fastboot (`ff/42/03`), or both standard interfaces. It scopes
observations to the supplied port and a reciprocal kernel `peer` link if
verified at startup. Missing, unverified or later-lost peer evidence is
reported without inferring a second port.

The observer uses [Linux sysfs device paths](https://docs.kernel.org/admin-guide/sysfs-rules.html),
the [USB ABI](https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-bus-usb),
and the kernel's [USB port link implementation](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/drivers/usb/core/port.c?h=v7.1.1).
It reports categories only and stores no host paths or raw events. Exit `0`
means the window completed with a classified result, which can be no return;
exit `2` means the baseline was refused or evidence is incomplete. An
attachment too brief for complete descriptor reads can remain incomplete in
the sequence. These are host observations, not proof of unique identity,
protocol control, a bootloader versus fastbootd, OS boot, or recovery.

### Exit Codes

- `0`: Verification passed, or a compatible target produced an offline assessment. [Assessment results](../docs/pico4-recovery-evidence.md#reading-an-assessment) describe evidence and risk. The v1 readiness flags stay false because the command cannot test boot or decide whether to install.
- `2`: Safety stop, invalid CLI options, refused path/permissions, unverified/mismatched artifact or backup, or incompatible target.

The installed `frico matrix` and `frico assess` use the paired Rust executable.
Without a trusted pair, `matrix` renders the same bundled
[`frico.matrix.v1` resource](data/compatibility-matrix-v1.json). A failure from a
paired executable is reported as a refusal.
`frico assess` exits `0` for a completed assessment of an incompatible target;
the direct `frico-rs device assess` reports the incompatibility with exit `2`.

## Offline Tests & Python Interoperability

Automated suites use synthetic temporary fixtures only and never touch real hardware or owner data:

```bash
# Rust unit and integration tests via cargo-nextest (requires pre-populated cache for --offline)
make test-rust RUST_TARGET_DIR="$TARGET_DIR"

# Standalone offline Python <-> Rust interoperability check against an already-built binary
PYTHONDONTWRITEBYTECODE=1 python3 rust/tests/interop.py \
  --bin "$TARGET_DIR/release/frico-rs"

# Optional experimental ARM64 user-mode QEMU check (private local runs only)
PYTHONDONTWRITEBYTECODE=1 python3 rust/tests/interop.py \
  --bin "$TARGET_DIR/aarch64-unknown-linux-musl/release/frico-rs" \
  --qemu-wrapper qemu-aarch64
```

## Licensing

Original code, tests, and documentation under `rust/` are **MIT-licensed** ([LICENSE](../LICENSE)). Newly written Linux kernel modules remain governed separately by [docs/kernel-rust-policy.md](../docs/kernel-rust-policy.md).
