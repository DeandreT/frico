<!-- SPDX-License-Identifier: MIT -->
# ARM64 Gamescope OpenVR rejection diagnostic

This separate opt-in checks how the pinned Gamescope executable locates its
OpenVR client and reports a refusal. It cannot start a runtime. No client
interface object, server, game, overlay, Steam session or driver is supplied.
It makes no claim about proprietary software or devices.

Use the 97 local inputs and paired host verifier from
[the Gamescope guest](../GUEST_GAMESCOPE.md). The same Phoenix guest PID 1
checks its platform, sets up the RAM filesystem and drops privileges. The
supervisor verifies the pinned members and helpers before launching six
separate `/usr/bin/gamescope --backend openvr` processes. The launcher uses
the exact checked-in SHA-256 references; these establish byte identity.
Any required upstream signature checks must precede this diagnostic. Some
sources publish no signatures. Never substitute a different version or a
digest computed from the file under evaluation.

The supervisor creates the registry under the empty guest user's default
configuration directory after PID 1 mounts `/run`. Only the runtime array
varies from the public Overpressure template. No override, preload, deferred
backend or app argument is passed. The expected failures, in order, are:

1. No registry, despite an available rejecting library: 110.
2. Nonexistent first root followed by `/opt/steamvr`: 100.
3. Only `bin/linux64/vrclient.so` exists under the selected root: 101.
4. `bin/linuxarm64` exists but has no client: 102. Other load failures in
   later cases cannot satisfy this control.
5. The ARM64 library loads without a factory export: 104.
6. The unmodified registry selects `/opt/steamvr/bin/linuxarm64/vrclient.so`:
   105 and exactly one `IVRClientCore_003` request from that Gamescope PID.

Every case requires normal exit 1 and the matching OpenVR message followed
by the backend failure. Each process gets a fresh anonymous pipe on fd 198
for the factory, independent of stderr. The rejecting library copies the
caller PID and bounded interface bytes, sets an error and returns null. The
protocol rejects missing, partial, duplicate, unexpected and stale evidence.
The supervisor caps each stderr at 128 KiB, each pipe at 24 bytes and each
launch at 25 seconds. It requires EOF, reaps children and emits only bounded
receipts. PID 1 limits the supervisor to 260 seconds. The host requires
ordered receipts for a fresh challenge, unchanged inputs, guest poweroff
and QEMU exit 0 within the shared 290-second guest limit.

## Offline helpers

Use a private output tree outside the source and inputs. The launcher
accepts only the pinned helper bytes; changing compiler or build flags
requires independent review. Use nightly `87e5904f5`, its matching vendored
rust-src, cached `libc` from the lockfile, the installed ARM64 musl target
and `rust-lld`. Disable inherited compiler wrappers and flags. Build both
manifests with `--release --offline --locked -j 4` and separate private
target directories. Use `-Zthreads=4 -Clinker-flavor=ld.lld` and remap
the VM source, Rust sysroot and Cargo registry home to `/src`, `/rust`
and `/cargo` respectively. Set the target-specific linker to `rust-lld`.

- Build this manifest for `aarch64-unknown-linux-musl` with
  `-Ctarget-feature=+crt-static -Crelocation-model=static`. Copy the static
  executable as `guest-openvr-reject`.
- Build `client/Cargo.toml` for `aarch64-unknown-linux-gnu` with
  `-Crelocation-model=pic -Zbuild-std=core` (pass `-Zbuild-std` to Cargo).
  Use the toolchain's `lib/rustlib/src/rust/library/vendor` as Cargo's
  offline directory source for crates.io. Copy `libreject_client.so` as
  `empty.so` before building with `--features factory` and copying that
  result as `factory.so`. Use regular files, never symlinks or hard links.

The dedicated module `frico_vm.guest_openvr_reject` takes `--inputs-dir`,
`--helpers-dir` and `--work-dir`. The last must be an existing private
mode-0700 directory with at least 2 GiB available. The guest runs with
four TCG CPUs and 2304 MiB. It needs no disk, host display, GPU or network.
The ordinary Gamescope screenshot diagnostic has its own supervisor and
receipt format and does not opt into this path.
