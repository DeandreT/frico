# Guarded offscreen Windows Vulkan fixture

This optional Linux AMD64 harness checks a fixed Rust AMD64 PE in an ARM64
Phoenix VM. Wine loads `vulkan-1`, `winevulkan` and `win32u`; the x86 FEX
thunk talks to a separately built ARM64 host thunk, the native loader
and Lavapipe. The fixture never accepts a user program or guest arguments.
Stock FEX and Wine workflows are unchanged.

The corrected host publishes a converted instance only on success. The
missing-host control instead exercises the shared pre-exec guard in this
fixture. Direct unguarded FEX may still trap. These checks cover neither
Steam, display surfaces, physical hardware nor general compatibility.

## Supply the inputs offline

Use a disposable, unprivileged Linux AMD64 build environment with no network,
no credentials or shared services, read-only source and inputs, and one
writable private work directory outside the checkout. Use trusted system
Python 3.11+, GnuPG with the Arch keyring, `ar`, `readelf`, `llvm-readelf`,
`llvm-readobj`, `timeout` and `zstd`. A live run also requires `bwrap`,
user namespaces and `qemu-system-aarch64`. Run from the repository's `vm/`
directory. The commands below assume an already isolated environment with
only loopback visible; the launcher checks this before staging.

1. Print exact basenames, sizes and SHA-256 values with
   `python3 -EBs -m frico_vm._wine_vulkan_inputs`. Set `BASE`, `EXTRA`,
   `ART` and `WORK` to separate, non-nested absolute directories owned by
   the operator (0700; `WORK` empty). Use regular single-link files,
   preferably 0400. Do not use symlinks. The harness never downloads inputs.
2. Put the 11 `inputs` records in `BASE`: Phoenix `phoenix/7.2-15`
   `Image.gz` under the listed name, the FEX Noble PPA public key,
   InRelease, ARM64 Packages.gz and deb, and signed x86 glibc, libgcc
   and Wine packages with their detached signatures. Put the 28 `extra`
   records in `EXTRA`: signed libstdc++ and signature, the ash crate and
   25 ARM packages from [the pinned catalog](../manifests/gamescope_software_smoke.json).
   Use historical Arch Linux and Arch Linux ARM packages at the exact
   versions. Check upstream signatures and provenance when staging. The
   harness verifies the PPA chain and Arch x86 signatures offline; it
   authenticates the kernel, ash and ARM packages by pinned hashes.
3. Follow [the upstream source recipe](host/CORRECTED-HOST.md) in an
   independent build environment. Retain its signed records, notices and
   reference comparison. Put only the verified corrected `libvulkan-host.so`
   in `ART`. The fixture separately verifies its exact bytes and ELF identity.
   No stock or reference host can satisfy this selection.
4. Supply independently built `init` and `probe.exe` in `ART`, or explicitly
   add `--build-probes` to compile both in temporary staging. See `build()` in
   [the runner](../frico_vm/guest_fex_wine_vulkan.py) for the exact argv.
   The Cargo manifest builds native tests only.

## Probe build prerequisites

The runner looks up the real UID's home directory with `getpwuid` and
appends `.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/rustc`.
That absolute path must resolve to itself. A dated toolchain directory
alone or a rustup proxy on `PATH` will not satisfy the check. The required
commit is `87e5904f5eb6398af6b22eac2802c78934260c48`. The installed
rustup channel manifest identifies the **2026-07-21** nightly distribution
(`1.99.0-nightly`, compiler revision `87e5904f5` dated 2026-07-20).
Include the `aarch64-unknown-linux-musl` and `x86_64-pc-windows-gnu`
standard libraries and the compiler's bundled
`lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld`.

The following Arch Linux package versions identify the installed build
tools. They do not establish that a new PE build matches the pinned output.

- `/usr/bin/glslc`: `shaderc 2026.5-1`, with `glslang 1:1.4.370.0-1`
  and `spirv-tools 1:1.4.370.0-1`.
- `/usr/bin/x86_64-w64-mingw32-gcc`: `mingw-w64-gcc 16.2.0-2`,
  including `collect2` and `libgcc.a`. The target linker
  `x86_64-w64-mingw32-ld` comes from `mingw-w64-binutils 2.47-1`.
  The host `binutils 2.47-4` supplies native tools.
- `mingw-w64-crt`, `mingw-w64-headers` and `mingw-w64-winpthreads`:
  `14.0.0-1` each. Keep the CRT's `libmsvcrt.a` and `libkernel32.a`
  in the target library search path. The PE uses `-nostartfiles` and
  entry point `probe_entry`; it loads Vulkan dynamically.

For the ARM64 init, `rustc --print sysroot` must report the directory
containing the compiler's `bin` directory. The runner passes that sysroot
explicitly, maps the source directory to `/frico/vm/guest-fex-wine-vulkan`
and disables translation back to local paths. The Windows build uses
relative sources, suppresses location detail and disables linker timestamps.
Compiler components, shader compiler and MinGW versions can affect the bytes.
The exact [binary and inventory pins](../frico_vm/_wine_vulkan_archive.py)
apply to both routes. Stop on drift. The portable init and its projected
inventory require separate runtime qualification.

## Prepare, then separately opt into a guest

```sh
python3 -EBs -m frico_vm.guest_fex_wine_vulkan --corrected-host \
  --inputs-dir "$BASE" --extra-dir "$EXTRA" --artifacts-dir "$ART" \
  --work-dir "$WORK"
```

Preparation authenticates stock members before replacing exactly
`usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so` at 0755.
It keeps the stock x86 thunk and all other members. Both projections
require 1,846 ordered records including the trailer. After separately
checking the host and eight-byte challenge, hash compact JSON rows
`[path,mode,length,sha256]` with the stock host length/hash and challenge
digest `fresh`. The final newc must be 668,968,504 bytes. An independent
gzip/newc decoder checks every header and payload, padding, CRC and EOF,
then verifies Wine selection, PE imports, API sets, ELF dependencies and
unique omission targets. Read `readback.json` and `completion.json`.

Only with separate approval, invoke the same command with **a new empty
work directory** and `--run-guest`. It repeats preparation with a fresh
challenge and launches once. Never clear consumed markers. Keep the first
failure, `winvk-*` records and readback locally; staging is temporary.
Timeout or any refusal fails the run. Avoid publishing raw evidence.

The VM uses two Cortex-A76 TCG CPUs, 2304 MiB, no disks or network,
300/150/150/30-second windows (630 total), 145 seconds per internal
negative and a 256 KiB console. Negative diagnostics stay within 128 KiB
raw and 16 KiB displayed. PID 1 verifies the initial anonymous tmpfs and
may remove group/other writes from mode 01777 before any child. The
workload runs as UID/GID 1000. Expect direct ENOEXEC, missing-ntdll refusal,
live mappings, the exact 512-byte render and calculated exit. The missing
ICD must reach the PE's `VK_ERROR_INCOMPATIBLE_DRIVER` (-9) marker and
normal 42 with empty stdout and server drainage. With the host withheld,
the same guard must report ENOENT and normal 43, with no permit, challenge
or stdout. Require restoration, quiescence, reaping and clean poweroff.

## Terms

Original fixture sources are MIT under the [repository license](../../LICENSE).
FEX and its bundled dependencies retain their individual upstream notices;
keep the package copyright file and source licenses, including those for
fmt and Vulkan-Headers. Preserve the ash MIT notice, Wine LGPL terms,
Phoenix Linux GPL-2.0 terms, Mesa and Vulkan loader notices, and the
per-package license records for the runtime and build tools. Consult
each exact archive's copyright files, including applicable source and
relinking obligations, before distributing any results. The fixture ships
no upstream implementations, compiled tools, runtime packages or images.
