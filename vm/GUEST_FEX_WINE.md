# Optional Win32 console proof under Linux FEX

From `vm/` in a trusted checkout, prepare and discard a diskless image:

```sh
python3 -B -m frico_vm.guest_fex_wine --inputs-dir "$INPUTS" --work-dir "$WORK"
```

Add `--run-guest` to boot the fixed image once. Use separate absolute,
owner-only directories without symlinks, regular single-link inputs and
a fresh work directory with at least 2 GiB free. A run reserves
`wine-attempt.json` before launch, saves the bounded `wine-console.log`
and records normal QEMU returns in `wine-exit.json`. Existing evidence
names cause refusal. Check the command exit status and final JSON
`status` (`prepared` or `passed`); QEMU exit alone cannot show success.
Keep evidence private. The temporary image and prefix are disposable.

## Toolchain and inputs

Start with [the Linux FEX host requirements and nine inputs](GUEST_FEX.md).
Add nightly Rust's `x86_64-pc-windows-gnu` target, GNU `timeout`, MinGW-w64
`x86_64-w64-mingw32-ld` and `x86_64-w64-mingw32-objdump`, and its Kernel32
import library at `/usr/x86_64-w64-mingw32/lib/libkernel32.a`.
Also supply both archives below with their adjacent `.sig` files:

* [Arch x86-64 libgcc](https://archive.archlinux.org/packages/l/libgcc/libgcc-16.2.1%2Br23%2Bgd564253eb6c8-1-x86_64.pkg.tar.zst)
  from the [FEX Vulkan pins](GUEST_FEX_VULKAN.md), under the same GCC runtime
  exception and notices. It uses the x86 glibc signer.
* [Arch x86-64 Wine 11.23-1](https://archive.archlinux.org/packages/w/wine/wine-11.23-1-x86_64.pkg.tar.zst)
  ([Wine source](https://github.com/wine-mirror/wine/tree/wine-11.23),
  LGPL-2.1-or-later). The expected [Arch signer](https://archlinux.org/people/package-maintainers/#ptr1337)
  is `D2E95FEC015CF1F911AAAB0C3D4C5008BB5C8D29`.

The [runner](frico_vm/guest_fex_wine.py) checks package and signature
digests, validates signatures against the local distribution keyring,
and streams selected files into the initramfs. Wine's separate limits
are 32 MiB of Zstandard window, 625,213,440 tar bytes, 4,228 members and
31,079,968 bytes per member. The selection digest covers each archive-order
path, NUL and binary SHA-256 of its contents. Only Wine and wineserver,
the selected Unix libraries and loaders, packaged Windows runtime files
for prefix setup, and Wine data are included. Preserve upstream notices;
no installation, network fetch or package hook runs.

## Evidence and limits

The guest uses Phoenix `7.2.0-pico4`, 4 KiB pages, two Cortex-A76 TCG CPUs,
2,304 MiB RAM, no NIC, disks or shared directories, a 300-second wall
limit and a 256 KiB console cap. The [ARM64 supervisor](guest-fex-wine/init.rs)
requires `ENOEXEC` for direct Wine and PE launches and Wine's loader
refusal with Unix `ntdll.so` withheld. It restores that file before
running unmodified Wineboot in a fresh UID 1000 prefix, checking registry
creation and waiting for wineserver. Mono and Gecko are disabled.

The [Rust AMD64 console PE](guest-fex-wine/console.rs) reads 16 fresh bytes
using Win32 standard handles, writes its response and waits for an
acknowledgement. During that wait PID 1 checks separate UID 1000 processes
mapping FEX with the PE and Unix `ntdll.so`, and FEX with wineserver.
The host independently checks the response, exit code, ordered controls,
kernel poweroff and QEMU status.

Wine can report missing fonts, graphics, OLE/RPC and device services
including Winebus during this headless test. A pass covers the fixed
console workload only. It does not establish a fully functional desktop
prefix, ARM64EC Proton, Steam, games, display, input, XR or PICO hardware
performance.
