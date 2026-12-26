# Diskless ARM64 Android v2 VM proof

`frico_vm._ram_android.qualify` is an internal, single-use proof for a network-isolated
host sandbox with read-only inputs and private disposable temporary storage.
There is no device mode. Keep all physical startup, battery, storage and USB gates.
No disk, network interface, host share, proprietary runtime or device firmware is required.

The caller supplies fresh approved build pins and an empty `AndroidCapture`.
Bind `/inputs/{Image,config,ram-init,ram-verify,frico-rs}` read-only and set
`FRICO_RS_BIN=/inputs/frico-rs`. Use the independently qualified no-block kernel/config
pair, matching artifact engine and the exact 19 public FOSS archives named in
`steamframe/manifests/steamframe_systemd_257_foss.json` under `/inputs/packages`.
The separate locked crates build the Linux host verifier and a static, non-PIE
`aarch64-unknown-linux-musl` guest (`+crt-static`, `relocation-model=static`).
The host needs the pinned QEMU and AOSP tools, bubblewrap and executable sealed memfds.
Only the guest launch consumes `/inputs/u-boot.bin`, through one sealed snapshot
after the image check. The caller owns custody, sandbox isolation and releases.

The constructor omits smoke units and the synthetic machine ID. It pins the
selected newc before extending the exact root-only passwd and group files with
one locked non-login UID/GID 1000 account in RAM. The final audit includes
these files, the static init, console and proof units. The ELF
report binds the full archive digest and separates the executed dependency graph
from unreferenced programs. Both `/lib` and `/usr/lib` interpreter spellings
must reach the same pinned loader. The selected libc and libcap also carry
interpreter declarations. Each process loads direct dependencies before their
children and reuses only exact unique loaded SONAMEs. RUNPATH applies only to
the declaring object. Only the fixed guest search directories are permitted.
This verifies interpreter and declared library reachability; runtime symbol
versions and optional `dlopen` behavior require live evidence.

The raw kernel executes at `0x44000000`. The padded ramdisk starts at
`0x48d38000`; its complete gzip and the 1 MiB packaged DT must end by `0x49de0000`
before Linux clears BSS. The live FDT originates at `0x40000000`. U-Boot
v2026.10 adds `CONFIG_SYS_FDT_PAD=0x3000` (`lib/Kconfig`, `boot/image-fdt.c`)
when relocating it. Require the page-aligned `0x103000` allocation immediately
below the relocated initrd. The FDT log prints an inclusive last byte; the
initrd log and guest DT properties report the exclusive end. The verifier
checks the actual addresses against the guest-observed initrd bounds.

Linux 7.2 mounts the unpacked root above nullfs. The proof requests tmpfs and
checks its filesystem type before and after PID 1 exec. The entire filesystem is
already there; moving a second root or deleting the initramfs would lose that
property. The 64 MiB limit counts page-rounded regular files at assembly, not
subsequent runtime allocations. Init sets `/` to 0755 and mounts `/run` as a
separate 0755 tmpfs before starting systemd.

The root oneshot compares `/proc/1/exe` with the selected systemd inode.
Both oneshots require PID 1 as parent and verify the unified hierarchy, PID 1's
`init.scope`, their own exact service path and sole live membership. The second
oneshot requires real/effective UID and GID 1000 and answers a fresh console
challenge. Its successful exit requests immediate poweroff on this volatile root.
Only guest-originated QMP shutdown, clean exit and matching ordered serial
evidence within the deadline count. This establishes a system service running
as an ordinary user; a login session or per-user manager is outside this proof.
