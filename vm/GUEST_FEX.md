# Optional Linux x86-64 translation proof

From `vm/` in a trusted checkout:

```sh
python3 -B -m frico_vm.guest_fex --inputs-dir "$INPUTS" --work-dir "$WORK"
```

Use separate absolute paths without symlinks and an existing, owner-only `0700`
work directory. Requires Python 3.10+, a merged `/usr` x86-64 Linux host,
unprivileged bubblewrap, QEMU system AArch64, GnuPG (`gpg`, `gpgv`), GNU
binutils, zstd, mold and a preinstalled default-location rustup nightly with
`aarch64-unknown-linux-musl` and rust-lld. No installer or online fetch runs.
The only builds are the fixed Rust guest PID 1 and static guest assembly.
Neither guest program runs on the host.

## Offline inputs

Use regular single-link files. [The runner](frico_vm/guest_fex.py) pins their
names, lengths and SHA-256 values. Provide these seven files:

* `phoenix-7.2-15-Image.gz` from the [Phoenix kernel profile](manifests/holo_core_aarch64_preview.json)
  (GPL-2.0-only), and the `glibc` and `gcc-libs` archives in the
  [FOSS library manifest](../steamframe/manifests/steamframe_systemd_257_foss.json).
  Only the ARM64 loader, libc, libm, libgcc_s and libstdc++ are selected.
  Preserve glibc's LGPL/GPL terms and GCC's GPL runtime exception and notices.
* `key.asc`: [Ubuntu public certificate](https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xEDB98BFE8A2310DC9C4A376E76DBFEBEA206F5AC)
  for the [FEX Launchpad PPA](https://api.launchpad.net/1.0/~fex-emu/+archive/ubuntu/fex),
  fingerprint `EDB98BFE8A2310DC9C4A376E76DBFEBEA206F5AC`.
* The 2026-12-11 Noble [InRelease](https://ppa.launchpadcontent.net/fex-emu/fex/ubuntu/dists/noble/InRelease)
  and [Packages.gz](https://ppa.launchpadcontent.net/fex-emu/fex/ubuntu/dists/noble/main/binary-arm64/Packages.gz).
  Live indexes rotate. Later snapshots fail closed and need a reviewed pin update.
* [fex-emu-armv8.2_2612.1-1~n_arm64.deb](https://ppa.launchpadcontent.net/fex-emu/fex/ubuntu/pool/main/f/fex-emu-armv8.2/fex-emu-armv8.2_2612.1-1~n_arm64.deb)
  ([upstream release source](https://github.com/FEX-Emu/FEX/tree/89de358992ff7d14a789010f320d067866d9697d),
  MIT, Ryan Houdek). The runner checks the release signature against the
  pinned key, verifies the signed index entry and package record, and copies
  only the separately hashed `FEX` and `FEXServer` executables and package
  copyright notice. No maintainer scripts, GUI, binfmt or rootfs tool runs.
  Keep original packages and their applicable third-party notices separate
  from the repository; the temporary initramfs is for local testing only.

## Meaning of a pass

The disposable `virt` machine uses two TCG Cortex-A76 CPUs and 1 GiB RAM,
without a disk, NIC, guest file shares, host hardware passthrough or KVM.
Cortex-A76 models ARMv8.2 with ASIMD and LSE atomics. This homogeneous model
does not reproduce the PICO 4's mixed cores, Adreno 650 or performance.
PID 1 checks `uname`, `AT_PAGESZ` and `AT_HWCAP`, requires `ENOEXEC` for
direct x86-64 execution and `ENOENT` for FEX with its ARM64 loader removed.
After restoring the loader it runs FEX as UID/GID 1000 with a directory
rootfs and the static workload. No x86 libraries are needed.

The guest reads 16 fresh bytes and runs 31 rounds of scalar integer and
SSE2 packed arithmetic. The host independently checks all four output lanes
and the derived exit code (64–95), ordered controls, kernel poweroff and
zero QEMU status. The runner caps console output at 256 KiB, limits QEMU
to 90 seconds, reaps the subprocess and removes temporary files.

This exercises [Linux FEX](https://github.com/FEX-Emu/FEX/blob/89de358992ff7d14a789010f320d067866d9697d/Source/Steam/emulator.json)
by explicit invocation. It does not test Steam selection, dynamic x86
libraries, [Proton's ARM64EC or WOW64 FEX builds](https://github.com/ValveSoftware/Proton/blob/e78e12322b45bb31e95420a98d41e9aa13c2c07f/Makefile.in),
DXVK, Vulkan, SteamVR, a game or a physical headset.
