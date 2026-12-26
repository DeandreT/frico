# Headless Linux x86-64 OpenXR through FEX

This opt-in check runs a translated x86-64 Rust probe, Khronos loader and
Monado IPC client against stock ARM64 `monado-service` in one diskless,
networkless Cortex-A76 TCG guest. The service uses a simulated HMD, null
compositor and ARM64 Lavapipe. No graphics binding, swapchain, frame
submission, display or physical headset is exercised.

Use the trusted host tools from [FEX](GUEST_FEX.md), the cached nightly
Rust x86-64 GNU and AArch64 musl targets, offline `guest-gamescope` Cargo
dependencies for PID 1, and the [paired verifier](GUEST_GAMESCOPE.md).
Keep the following directories separate and private. Supply regular,
single-link files with their pinned names; retain licenses and notices.

* `INPUTS`: FEX key, signed index, package and signed x86 glibc from
  [FEX](GUEST_FEX.md); signed x86 libgcc and libstdc++ from
  [FEX Vulkan](GUEST_FEX_VULKAN.md); and Arch Linux extra x86-64
  `openxr-1.1.60-2-x86_64.pkg.tar.zst` (Apache-2.0) and
  `jsoncpp-1.9.8-1-x86_64.pkg.tar.zst` (MIT and public domain).
  Include each Arch package's detached `.sig`. The [runner](frico_vm/guest_fex_openxr.py)
  checks archive and signature hashes, signing identities and XR library pins.
* `ARM`: `phoenix-7.2-15-Image.gz` and all 51 archives selected by
  `resolve_service_closure_pins()` in the [stock service diagnostic](../xr/tools/real_monado_service_diag.py).
  Its existing offline verifier stages the ARM libraries and ICD.
* `RUNTIME`: the separate [OpenXR client recipe](../xr/driver/OPENXR_CLIENT.md)
  output `libopenxr_monado.so`, mode `0444`, 1,212,544 bytes, SHA-256
  `9b351fc3b7552c0dcbb7676bcc8904378b8f8251042086d7e4999b895d670eb0`.
  The guest supplies its own runtime manifest. Keep the natural `v25.1.0`
  identity and upstream IPC version checks.
* `WORK`: existing writable scratch, mode `0700`.

From `vm/`, run the offline fixtures without launching QEMU:

```sh
python3 -B -m unittest discover -s tests -p test_guest_fex_openxr.py
```

For an explicitly authorized integrated run, export the four directory
variables and `FRICO_RS_BIN`, then invoke once from `vm/`:

```sh
python3 -B - <<'PY'
import os
from pathlib import Path
from frico_vm.guest_fex_openxr import smoke

print(smoke(*(Path(os.environ[key]).absolute()
              for key in ("INPUTS", "ARM", "RUNTIME", "WORK"))))
PY
```

The unprivileged supervisor requires direct-execution `ENOEXEC`, then
`XR_ERROR_RUNTIME_FAILURE` from instance creation without a service.
With the service running, the same probe must discover the simulated HMD,
begin a headless session, locate VIEW relative to LOCAL and locate two
valid stereo views at the same converted time. While the client waits,
the supervisor checks both processes' mappings and the device and inode
of their shared `monado_shm` object. Success also requires session exit,
object destruction, child cleanup and kernel poweroff. The returned
`separation_um` is the simulated eye separation in micrometres.
