# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Declarative profiles, clean upstream allowlists, pin decisions, and honest gap inventory.

All upstream binaries, libraries, units, and configuration files come strictly from
existing SHA-256-pinned FOSS manifests in sibling ``steamframe/``, ``vm/``, and
``xr/driver/``. No smoke units, mock XR runtimes, synthetic IDs, Lavapipe files,
privileged startup policy, or PICO ``target/`` overlay files belong in a clean base.
"""

from __future__ import annotations

from typing import Any

PROFILE_MINIMAL = "minimal"
PROFILE_XR_EXTENDED = "xr-extended"
PROFILE_PICO4_RUNTIME = "pico4-runtime"
SUPPORTED_PROFILES: tuple[str, ...] = (
    PROFILE_MINIMAL,
    PROFILE_XR_EXTENDED,
    PROFILE_PICO4_RUNTIME,
)

# Relative paths from repo root for sibling manifests and our delta pin manifest.
TURNIP_MANIFEST_RELPATH = "graphics/manifests/steamframe_arm64_turnip.json"
AUDIO_PINS_RELPATH = "system/audio/audio_abi_pins.json"
NETWORK_PINS_RELPATH = "system/network/network_pins.json"
PICO4_RUNTIME_DELTA_RELPATH = "system/base/manifests/pico4_runtime_delta.json"

# Packages strictly forbidden in any clean native base profile (emulation/CPU Lavapipe or proprietary).
FORBIDDEN_PACKAGE_NAMES: frozenset[str] = frozenset(
    {
        "vulkan-swrast",
        "llvm-libs",
        "spirv-llvm-translator",
        "deckard-steam",
        "steamvr",
        "steamclient",
        "steamos-firmware",
        "linux-firmware",
        "holo-firmware",
    }
)

# Remaining 3 GNU coreutils 9.9-1 binaries enabled only in pico4-runtime (where gmp provides libgmp.so.10).
COREUTILS_GMP_BINS: tuple[str, ...] = (
    "usr/bin/basenc",
    "usr/bin/expr",
    "usr/bin/factor",
)

# Test-only artifacts still emitted by frico_steamframe.systemd_vm.verified_systemd_guest_entries
# even when include_smoke_units=False and include_test_machine_id=False.
SYSTEMD_VM_TEST_ONLY_DROP_PATHS: frozenset[str] = frozenset(
    {
        "etc/hostname",
        "etc/nsswitch.conf",
        "usr/libexec/frico",
    }
)

# All 99 GNU coreutils 9.9-1 binaries whose DT_NEEDED closure is 100% satisfied by the
# 19-package Steam Frame systemd manifest (ld-linux-aarch64.so.1, libc.so.6, libacl.so.1,
# libattr.so.1, libcap.so.2, libcrypto.so.3). Excludes only basenc, expr, factor (libgmp.so.10).
COREUTILS_SATISFIED_BINS: tuple[str, ...] = (
    "usr/bin/[",
    "usr/bin/b2sum",
    "usr/bin/base32",
    "usr/bin/base64",
    "usr/bin/basename",
    "usr/bin/cat",
    "usr/bin/chgrp",
    "usr/bin/chmod",
    "usr/bin/chown",
    "usr/bin/chroot",
    "usr/bin/cksum",
    "usr/bin/comm",
    "usr/bin/cp",
    "usr/bin/csplit",
    "usr/bin/cut",
    "usr/bin/date",
    "usr/bin/dd",
    "usr/bin/df",
    "usr/bin/dir",
    "usr/bin/dircolors",
    "usr/bin/dirname",
    "usr/bin/du",
    "usr/bin/echo",
    "usr/bin/env",
    "usr/bin/expand",
    "usr/bin/false",
    "usr/bin/fmt",
    "usr/bin/fold",
    "usr/bin/groups",
    "usr/bin/head",
    "usr/bin/hostid",
    "usr/bin/id",
    "usr/bin/install",
    "usr/bin/join",
    "usr/bin/link",
    "usr/bin/ln",
    "usr/bin/logname",
    "usr/bin/ls",
    "usr/bin/md5sum",
    "usr/bin/mkdir",
    "usr/bin/mkfifo",
    "usr/bin/mknod",
    "usr/bin/mktemp",
    "usr/bin/mv",
    "usr/bin/nice",
    "usr/bin/nl",
    "usr/bin/nohup",
    "usr/bin/nproc",
    "usr/bin/numfmt",
    "usr/bin/od",
    "usr/bin/paste",
    "usr/bin/pathchk",
    "usr/bin/pinky",
    "usr/bin/pr",
    "usr/bin/printenv",
    "usr/bin/printf",
    "usr/bin/ptx",
    "usr/bin/pwd",
    "usr/bin/readlink",
    "usr/bin/realpath",
    "usr/bin/rm",
    "usr/bin/rmdir",
    "usr/bin/seq",
    "usr/bin/sha1sum",
    "usr/bin/sha224sum",
    "usr/bin/sha256sum",
    "usr/bin/sha384sum",
    "usr/bin/sha512sum",
    "usr/bin/shred",
    "usr/bin/shuf",
    "usr/bin/sleep",
    "usr/bin/sort",
    "usr/bin/split",
    "usr/bin/stat",
    "usr/bin/stdbuf",
    "usr/bin/stty",
    "usr/bin/sum",
    "usr/bin/sync",
    "usr/bin/tac",
    "usr/bin/tail",
    "usr/bin/tee",
    "usr/bin/test",
    "usr/bin/timeout",
    "usr/bin/touch",
    "usr/bin/tr",
    "usr/bin/true",
    "usr/bin/truncate",
    "usr/bin/tsort",
    "usr/bin/tty",
    "usr/bin/uname",
    "usr/bin/unexpand",
    "usr/bin/uniq",
    "usr/bin/unlink",
    "usr/bin/users",
    "usr/bin/vdir",
    "usr/bin/wc",
    "usr/bin/who",
    "usr/bin/whoami",
    "usr/bin/yes",
)

# Clean upstream expansion from the SAME verified 19 archives in
# steamframe/manifests/steamframe_systemd_257_foss.json (never re-inventing a package manager).
CORE_CLEAN_EXTRA_EXTRACT: dict[str, tuple[str, ...]] = {
    "filesystem": (
        # Upstream SteamOS (ID=steamos, VERSION_CODENAME=holo) core configs & packaged symlinks.
        # Deliberately omits etc/shadow, etc/gshadow, etc/crypttab, etc/securetty, and mnt->var/mnt
        # (keeping /mnt as a standard empty directory avoids collisions with /mnt/vendor/persist).
        "bin",
        "sbin",
        "lib",
        "usr/sbin",
        "var/run",
        "var/lock",
        "etc/arch-release",
        "etc/fstab",
        "etc/group",
        "etc/host.conf",
        "etc/hosts",
        "etc/issue",
        "etc/ld.so.conf",
        "etc/mtab",
        "etc/nsswitch.conf",
        "etc/passwd",
        "etc/profile",
        "etc/profile.d/locale.sh",
        "etc/resolv.conf",
        "etc/shells",
        "etc/steamos-release",
        "usr/lib/os-release",
        "usr/lib/sysctl.d/10-arch.conf",
        "usr/lib/sysusers.d/01-steamos-enforce-UID-GID.conf",
        "usr/lib/sysusers.d/arch.conf",
        "usr/lib/tmpfiles.d/arch.conf",
        "usr/lib/tmpfiles.d/steamos.conf",
    ),
    "bash": (
        "etc/bash.bashrc",
        "etc/bash.bash_logout",
        "etc/skel/.bash_logout",
        "etc/skel/.bash_profile",
        "etc/skel/.bashrc",
        "usr/bin/bash",
        "usr/bin/sh",
    ),
    "coreutils": COREUTILS_SATISFIED_BINS + ("usr/lib/coreutils/libstdbuf.so",),
    "glibc": (
        "usr/lib/ld-linux-aarch64.so.1",
        "usr/lib/libc.so.6",
        "usr/lib/libm.so.6",
        "usr/lib/libdl.so.2",
        "usr/lib/libpthread.so.0",
        "usr/lib/librt.so.1",
        "usr/lib/libresolv.so.2",
        "usr/lib/libutil.so.1",
        "usr/lib/libnss_files.so.2",
        "usr/lib/libnss_dns.so.2",
        "usr/bin/getconf",
        "usr/bin/getent",
        "usr/bin/iconv",
        "usr/bin/ldconfig",
        "usr/bin/locale",
        "usr/bin/localedef",
    ),
    "gcc-libs": (
        "usr/lib/libgcc_s.so.1",
        "usr/lib/libstdc++.so.6",
        "usr/lib/libstdc++.so.6.0.34",
        "usr/lib/libatomic.so.1",
        "usr/lib/libatomic.so.1.2.0",
    ),
    "openssl": (
        "usr/lib/libcrypto.so.3",
        "usr/lib/libssl.so.3",
    ),
    "systemd-libs": (
        "usr/lib/libsystemd.so.0",
        "usr/lib/libsystemd.so.0.40.0",
        "usr/lib/libudev.so.1",
        "usr/lib/libudev.so.1.7.10",
        "usr/lib/libnss_systemd.so.2",
        "usr/lib/libnss_myhostname.so.2",
        "usr/lib/libnss_mymachines.so.2",
        "usr/lib/libnss_resolve.so.2",
    ),
    "systemd": (
        # Core systemd daemons & tools (100% DT_NEEDED-satisfied by the 19-package manifest;
        # no cryptsetup/resolved/journal-remote binaries requiring absent external libraries).
        "usr/lib/systemd/systemd",
        "usr/lib/systemd/systemd-executor",
        "usr/lib/systemd/systemd-shutdown",
        "usr/lib/systemd/libsystemd-core-257.7-2.2.so",
        "usr/lib/systemd/libsystemd-shared-257.7-2.2.so",
        "usr/lib/systemd/systemd-journald",
        "usr/lib/systemd/systemd-udevd",
        "usr/lib/systemd/systemd-sysctl",
        "usr/lib/systemd/systemd-remount-fs",
        "usr/lib/systemd/systemd-random-seed",
        "usr/lib/systemd/systemd-modules-load",
        "usr/lib/systemd/systemd-user-sessions",
        "usr/lib/systemd/systemd-user-runtime-dir",
        "usr/lib/systemd/systemd-update-done",
        "usr/lib/systemd/systemd-update-utmp",
        "usr/lib/systemd/systemd-logind",
        "usr/lib/systemd/systemd-sulogin-shell",
        "usr/lib/systemd/system-generators/systemd-fstab-generator",
        "usr/bin/systemctl",
        "usr/bin/journalctl",
        "usr/bin/udevadm",
        "usr/bin/systemd-tmpfiles",
        "usr/bin/systemd-sysusers",
        "usr/bin/systemd-machine-id-setup",
        "usr/bin/systemd-analyze",
        "usr/bin/systemd-notify",
        "usr/bin/systemd-escape",
        "usr/bin/systemd-path",
        "usr/bin/systemd-id128",
        "usr/bin/systemd-detect-virt",
        "usr/bin/systemd-cat",
        "usr/bin/systemd-run",
        "usr/bin/busctl",
        "usr/bin/hostnamectl",
        "usr/bin/loginctl",
        "usr/bin/timedatectl",
        "usr/bin/localectl",
        # Upstream vendor defaults under etc/systemd & etc/udev (comments/defaults only, no new policy).
        "etc/systemd/journald.conf",
        "etc/systemd/logind.conf",
        "etc/systemd/system.conf",
        "etc/systemd/user.conf",
        "etc/udev/udev.conf",
        # Upstream sysusers.d / tmpfiles.d definitions from systemd.
        "usr/lib/sysusers.d/basic.conf",
        "usr/lib/sysusers.d/systemd-journal.conf",
        "usr/lib/tmpfiles.d/etc.conf",
        "usr/lib/tmpfiles.d/systemd.conf",
        "usr/lib/tmpfiles.d/systemd-tmp.conf",
        "usr/lib/tmpfiles.d/tmp.conf",
        "usr/lib/tmpfiles.d/var.conf",
        # Upstream target hierarchy & basic/sysinit/multi-user/shutdown units (no custom policy,
        # no autologin, no smoke units, no auto-poweroff override).
        "usr/lib/systemd/system/basic.target",
        "usr/lib/systemd/system/default.target",
        "usr/lib/systemd/system/dev-hugepages.mount",
        "usr/lib/systemd/system/dev-mqueue.mount",
        "usr/lib/systemd/system/emergency.target",
        "usr/lib/systemd/system/final.target",
        "usr/lib/systemd/system/getty-pre.target",
        "usr/lib/systemd/system/getty.target",
        "usr/lib/systemd/system/graphical.target",
        "usr/lib/systemd/system/halt.target",
        "usr/lib/systemd/system/ldconfig.service",
        "usr/lib/systemd/system/local-fs-pre.target",
        "usr/lib/systemd/system/local-fs.target",
        "usr/lib/systemd/system/local-fs.target.wants/tmp.mount",
        "usr/lib/systemd/system/multi-user.target",
        "usr/lib/systemd/system/multi-user.target.wants/getty.target",
        "usr/lib/systemd/system/multi-user.target.wants/systemd-logind.service",
        "usr/lib/systemd/system/multi-user.target.wants/systemd-user-sessions.service",
        "usr/lib/systemd/system/network-online.target",
        "usr/lib/systemd/system/network-pre.target",
        "usr/lib/systemd/system/network.target",
        "usr/lib/systemd/system/nss-lookup.target",
        "usr/lib/systemd/system/nss-user-lookup.target",
        "usr/lib/systemd/system/paths.target",
        "usr/lib/systemd/system/poweroff.target",
        "usr/lib/systemd/system/reboot.target",
        "usr/lib/systemd/system/remote-fs-pre.target",
        "usr/lib/systemd/system/remote-fs.target",
        "usr/lib/systemd/system/rescue.target",
        "usr/lib/systemd/system/shutdown.target",
        "usr/lib/systemd/system/slices.target",
        "usr/lib/systemd/system/sockets.target",
        "usr/lib/systemd/system/sockets.target.wants/systemd-journald-dev-log.socket",
        "usr/lib/systemd/system/sockets.target.wants/systemd-journald.socket",
        "usr/lib/systemd/system/sockets.target.wants/systemd-udevd-control.socket",
        "usr/lib/systemd/system/sockets.target.wants/systemd-udevd-kernel.socket",
        "usr/lib/systemd/system/swap.target",
        "usr/lib/systemd/system/sys-fs-fuse-connections.mount",
        "usr/lib/systemd/system/sys-kernel-config.mount",
        "usr/lib/systemd/system/sys-kernel-debug.mount",
        "usr/lib/systemd/system/sys-kernel-tracing.mount",
        "usr/lib/systemd/system/sysinit.target",
        "usr/lib/systemd/system/sysinit.target.wants/dev-hugepages.mount",
        "usr/lib/systemd/system/sysinit.target.wants/dev-mqueue.mount",
        "usr/lib/systemd/system/sysinit.target.wants/ldconfig.service",
        "usr/lib/systemd/system/sysinit.target.wants/sys-fs-fuse-connections.mount",
        "usr/lib/systemd/system/sysinit.target.wants/sys-kernel-config.mount",
        "usr/lib/systemd/system/sysinit.target.wants/sys-kernel-debug.mount",
        "usr/lib/systemd/system/sysinit.target.wants/sys-kernel-tracing.mount",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-journald.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-machine-id-commit.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-modules-load.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-random-seed.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-sysctl.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-sysusers.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-tmpfiles-setup-dev-early.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-tmpfiles-setup-dev.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-tmpfiles-setup.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-udev-trigger.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-udevd.service",
        "usr/lib/systemd/system/sysinit.target.wants/systemd-update-done.service",
        "usr/lib/systemd/system/systemd-halt.service",
        "usr/lib/systemd/system/systemd-journald-audit.socket",
        "usr/lib/systemd/system/systemd-journald-dev-log.socket",
        "usr/lib/systemd/system/systemd-journald.service",
        "usr/lib/systemd/system/systemd-journald.socket",
        "usr/lib/systemd/system/systemd-logind.service",
        "usr/lib/systemd/system/systemd-machine-id-commit.service",
        "usr/lib/systemd/system/systemd-modules-load.service",
        "usr/lib/systemd/system/systemd-poweroff.service",
        "usr/lib/systemd/system/systemd-random-seed.service",
        "usr/lib/systemd/system/systemd-reboot.service",
        "usr/lib/systemd/system/systemd-remount-fs.service",
        "usr/lib/systemd/system/systemd-sysctl.service",
        "usr/lib/systemd/system/systemd-sysusers.service",
        "usr/lib/systemd/system/systemd-tmpfiles-setup-dev-early.service",
        "usr/lib/systemd/system/systemd-tmpfiles-setup-dev.service",
        "usr/lib/systemd/system/systemd-tmpfiles-setup.service",
        "usr/lib/systemd/system/systemd-udev-trigger.service",
        "usr/lib/systemd/system/systemd-udevd-control.socket",
        "usr/lib/systemd/system/systemd-udevd-kernel.socket",
        "usr/lib/systemd/system/systemd-udevd.service",
        "usr/lib/systemd/system/systemd-update-done.service",
        "usr/lib/systemd/system/systemd-user-sessions.service",
        "usr/lib/systemd/system/time-set.target",
        "usr/lib/systemd/system/time-sync.target",
        "usr/lib/systemd/system/timers.target",
        "usr/lib/systemd/system/tmp.mount",
        "usr/lib/systemd/system/user.slice",
    ),
}

# Standard FHS empty directories ensured inside base/ (no special files, no SUID/SGID,
# no populated /home or /etc/machine-id or /etc/hostname).
BASE_FHS_DIRS: tuple[tuple[str, int], ...] = (
    ("dev", 0o755),
    ("etc", 0o755),
    ("etc/ld.so.conf.d", 0o755),
    ("etc/systemd", 0o755),
    ("etc/systemd/system", 0o755),
    ("etc/udev", 0o755),
    ("etc/udev/rules.d", 0o755),
    ("home", 0o755),
    ("mnt", 0o755),
    ("opt", 0o755),
    ("proc", 0o555),
    ("root", 0o750),
    ("run", 0o755),
    ("run/lock", 0o755),
    ("sys", 0o555),
    ("tmp", 0o1777),
    ("usr", 0o755),
    ("usr/bin", 0o755),
    ("usr/lib", 0o755),
    ("usr/lib/systemd", 0o755),
    ("usr/lib/systemd/system", 0o755),
    ("usr/share", 0o755),
    ("var", 0o755),
    ("var/cache", 0o755),
    ("var/lib", 0o755),
    ("var/log", 0o755),
    ("var/tmp", 0o1777),
)

# Canonical usr-merge compatibility symlinks required by frico_system/vfs.py when not
# already present from filesystem-2021.12.07-1.26 (which provides bin, sbin, lib, usr/sbin,
# var/run, var/lock directly).
COMPAT_SYMLINKS: tuple[tuple[str, str], ...] = (
    ("lib64", "usr/lib"),
    ("usr/lib64", "lib"),
    ("etc/os-release", "../usr/lib/os-release"),
)

# Preferred Frame package versions explicitly enforced when merging manifests.
PREFERRED_FRAME_VERSIONS: dict[str, str] = {
    "bash": "5.3.3-3",
    "filesystem": "2021.12.07-1.26",
    "systemd": "257.7-2.2",
    "systemd-libs": "257.7-2.2",
    "libdrm": "2.4.134-1",
    "wayland": "1.26.0-1",
}

DELIBERATE_VERSION_CHOICES: tuple[dict[str, str], ...] = (
    {
        "package": "filesystem",
        "selected": "filesystem-2021.12.07-1.26-aarch64.pkg.tar.zst (archlinux-deckard-hotfixes-0.3.x, ID=steamos)",
        "over": "filesystem-2025.10.12-1-any.pkg.tar.zst (vm/ holo-core-aarch64-preview generic Arch)",
        "reason": "Authentic Steam Frame OS / SteamOS identity (ID=steamos, VERSION_CODENAME=holo) matched to overpressure/packages packages.lock.",
    },
    {
        "package": "bash",
        "selected": "bash-5.3.3-3-aarch64.pkg.tar.zst (archlinux-deckard-hotfixes-0.3.x)",
        "over": "bash-5.3.3-2-aarch64.pkg.tar.zst (vm/ holo-core-aarch64-preview)",
        "reason": "Frame hotfix pin matched to overpressure/packages packages.lock.",
    },
    {
        "package": "busybox",
        "selected": "omitted (real GNU coreutils 9.9-1 + bash 5.3.3-3 from Frame lock)",
        "over": "busybox-1.36.1-2.2-aarch64.pkg.tar.zst (vm/ test initramfs fixture)",
        "reason": "Clean non-test userspace uses real upstream GNU coreutils and Frame bash instead of VM BusyBox fixtures.",
    },
    {
        "package": "systemd-libs",
        "selected": "systemd-libs-257.7-2.2-aarch64.pkg.tar.zst (archlinux-deckard-hotfixes-0.3.x)",
        "over": "unpinned or non-Frame systemd-libs",
        "reason": "Identical Frame 257.7-2.2 pin shared by steamframe/ and xr/driver/ manifests.",
    },
    {
        "package": "libdrm",
        "selected": "libdrm-2.4.134-1-aarch64.pkg.tar.zst (packages.lock Frame pin, xr-extended profile)",
        "over": "unpinned host or non-Frame libdrm",
        "reason": "Verified packages.lock Frame pin from xr/driver/manifests/pico4_monado_basalt_delta.json.",
    },
    {
        "package": "wayland",
        "selected": "wayland-1.26.0-1-aarch64.pkg.tar.zst (packages.lock Frame pin, xr-extended profile)",
        "over": "unpinned host or non-Frame wayland",
        "reason": "Verified packages.lock Frame pin from xr/driver/manifests/pico4_monado_basalt_delta.json.",
    },
    {
        "package": "pico4-monado & pico4-basalt",
        "selected": "excluded from clean base (supplied independently by target/ curated overlay)",
        "over": "bundling PICO 4 overlay binaries inside base/",
        "reason": "Keeps base/ cleanly separated from the independent frico_target overlay with zero path conflicts.",
    },
)

PICO4_RUNTIME_VERSION_CHOICES: tuple[dict[str, str], ...] = (
    {
        "package": "deckard-mesa-linux-aarch64",
        "selected": "deckard-mesa-linux-aarch64-26.3.0_devel+git8aa73b4b-1 (archlinux-deckard-hotfixes-0.3.x)",
        "over": "vulkan-swrast / Lavapipe CPU emulation or unpinned Mesa",
        "reason": "Native Steam Frame / Overpressure Mesa Turnip ICD (freedreno_icd.aarch64.json + libvulkan_freedreno.so); Lavapipe is strictly excluded.",
    },
    {
        "package": "pipewire & pipewire-audio",
        "selected": "1:1.6.8-1.2 (archlinux-deckard-hotfixes-release-0.3, stock unmodified libspa-alsa.so)",
        "over": "holo-core preview 1:1.4.9-1 or destructive base replacement",
        "reason": "Matches overpressure-spa-alsa 1.6.8-1 ABI while keeping base stock /usr/lib/spa-0.2/alsa/libspa-alsa.so pristine for system/audio opt-in selection.",
    },
    {
        "package": "dbus-broker & dbus-broker-units",
        "selected": "dbus-broker 37-2 + dbus-broker-units 37-2 (with SUID dbus-daemon-launch-helper omitted)",
        "over": "legacy SUID dbus-daemon-launch-helper",
        "reason": "Provides systemd-native D-Bus activation and libdbus-1.so.3 without introducing any SUID binary into the clean base.",
    },
    {
        "package": "steamos-customizations-deckard",
        "selected": "NetworkManager conf.d defaults only (10-steamos-defaults, 20-wlanap-unmanaged, 30-wifi-no-power-save)",
        "over": "Deckard offload/oobe/rauc/polkit policy files or baking system/network opt-in drop-in into base",
        "reason": "Supplies clean upstream Steam Frame NM defaults while leaving system/network's 45-frico-pico4-wifi-backend.conf strictly opt-in.",
    },
    {
        "package": "util-linux",
        "selected": "util-linux-2.41.2-1 mount/umount (SUID bit stripped to 0755) + blockdev/findmnt/mountpoint/blkid/fsck/swapon/swapoff + license notices",
        "over": "SUID 4755 binaries or omitting /usr/bin/mount and /usr/bin/blockdev",
        "reason": "Satisfies systemd PID 1 .mount units and curated sm8250-base /usr/libexec/sm8250/persist blockdev --setro while preserving zero-SUID rootless ext4 assembly (allow_suid=False).",
    },
    {
        "package": "e2fsprogs",
        "selected": "e2fsprogs-1.47.3-1.1 e2fsck + fsck.ext4 hardlink + MIT-LICENSE (already pinned in network_pins.json; no systemd-fsck units)",
        "over": "leaving util-linux /usr/bin/fsck without an ext4 backend or enabling fsck services/generators",
        "reason": "Provides manual/offline ext4 filesystem checking without adding fsck systemd services, generator changes, or automatic activation.",
    },
    {
        "package": "v4l-utils & libbpf",
        "selected": "v4l-utils-1.33.0-1 (deckard-hotfixes) & libbpf-1.5.1-1 (holo-core core.db) matched verbatim to packages.lock",
        "over": "holo-core v4l-utils 1.32.0-1 or deckard-hotfixes libbpf rebuild (neither matches packages.lock)",
        "reason": "Exact SHA-256 parity with overpressure/packages packages.lock; v4l2-ctl (GPL-2.0-or-later) + libv4l2/libv4lconvert (LGPL-2.1-or-later) support curated vrdevice_path, and libbpf/libelf/libmnl close iproute2 usr/bin/ip.",
    },
    {
        "package": "systemd udev naming/classification rules",
        "selected": "7 audited read-only naming/classification rules (60-drm, 60-input-id, 60-persistent-{alsa,input,storage}, 75-net-description, 80-net-setup-link) + ata_id/scsi_id",
        "over": "broad udev extraction (50-udev-default, 70-uaccess, 71/73-seat, 99-systemd, 99-default.link, 60-persistent-v4l, 70-power-switch, 80-drivers)",
        "reason": "Enables staged 10-pico4-wlan.link interface naming and read-only DRM/input/ALSA/disk-label classification without granting device permissions, seat/uaccess tags, camera probing, sysfs writes, or service triggers.",
    },
    {
        "package": "etc/machine-id",
        "selected": "empty zero-byte regular file (mode 0444, pico4-runtime only)",
        "over": "pre-populated/synthetic machine-id or omitting mountpoint on read-only root",
        "reason": "Per systemd machine-id(5), an empty 0-byte /etc/machine-id allows systemd on a read-only root to bind-mount a transient /run/machine-id without pre-populating any static/host/test ID.",
    },
)

EMPTY_FILE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# Clean allowlisted exact files/symlinks extracted ONLY in the optional pico4-runtime profile.
# Every listed ELF binary/library is 100% DT_NEEDED-satisfied by the 110-package pico4-runtime closure;
# zero SUID binaries, zero Lavapipe files, and zero PICO target/ overlay paths are included.
PICO4_RUNTIME_EXACT_EXTRACT: dict[str, tuple[str, ...]] = {
    # Coreutils libgmp completion + base runtime SONAME additions from already-pinned packages.
    "coreutils": COREUTILS_GMP_BINS,
    "gmp": (
        "usr/lib/libgmp.so.10",
        "usr/lib/libgmp.so.10.5.0",
        "usr/lib/libgmpxx.so.4",
        "usr/lib/libgmpxx.so.4.7.0",
    ),
    "util-linux-libs": (
        "usr/lib/libsmartcols.so.1",
        "usr/lib/libsmartcols.so.1.1.0",
        "usr/lib/libuuid.so.1",
        "usr/lib/libuuid.so.1.3.0",
    ),
    "util-linux": (
        "usr/bin/blkid",
        "usr/bin/blockdev",
        "usr/bin/findmnt",
        "usr/bin/fsck",
        "usr/bin/mountpoint",
        "usr/bin/swapoff",
        "usr/bin/swapon",
        "usr/share/licenses/util-linux/COPYING.BSD-2-Clause",
        "usr/share/licenses/util-linux/COPYING.BSD-3-Clause",
        "usr/share/licenses/util-linux/COPYING.BSD-4-Clause-UC",
        "usr/share/licenses/util-linux/COPYING.ISC",
        "usr/share/licenses/util-linux/util-linux-BSD-2-Clause.txt",
    ),
    "ncurses": (
        "usr/lib/libpanelw.so.6",
        "usr/lib/libpanelw.so.6.5",
    ),
    "opencv": (
        "usr/lib/libopencv_calib3d.so.412",
        "usr/lib/libopencv_calib3d.so.4.12.0",
    ),
    # Native Mesa Turnip Vulkan ICD + exact DT_NEEDED deps (from graphics/manifests/steamframe_arm64_turnip.json).
    "deckard-mesa-linux-aarch64": (
        "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
        "usr/lib/libvulkan_freedreno.so",
        "usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE",
    ),
    "expat": (
        "usr/lib/libexpat.so.1",
        "usr/lib/libexpat.so.1.11.1",
    ),
    "libxshmfence": (
        "usr/lib/libxshmfence.so.1",
        "usr/lib/libxshmfence.so.1.0.0",
    ),
    "overpressure-libdisplay-info": (
        "usr/lib/libdisplay-info.so.1",
        "usr/lib/libdisplay-info.so.0.1.1",
    ),
    "spirv-tools": (
        "usr/lib/libSPIRV-Tools.so",
    ),
    "libxcb": (
        "usr/lib/libxcb-dri3.so.0",
        "usr/lib/libxcb-dri3.so.0.1.0",
        "usr/lib/libxcb-present.so.0",
        "usr/lib/libxcb-present.so.0.0.0",
        "usr/lib/libxcb-randr.so.0",
        "usr/lib/libxcb-randr.so.0.1.0",
        "usr/lib/libxcb-shm.so.0",
        "usr/lib/libxcb-shm.so.0.0.0",
        "usr/lib/libxcb-sync.so.1",
        "usr/lib/libxcb-sync.so.1.0.0",
        "usr/lib/libxcb-xfixes.so.0",
        "usr/lib/libxcb-xfixes.so.0.0.0",
    ),
    # D-Bus runtime + systemd-native dbus-broker (deliberately omits SUID dbus-daemon-launch-helper & dbus-test-tool).
    "dbus": (
        "usr/lib/libdbus-1.so.3",
        "usr/lib/libdbus-1.so.3.38.3",
        "usr/bin/dbus-cleanup-sockets",
        "usr/bin/dbus-daemon",
        "usr/bin/dbus-monitor",
        "usr/bin/dbus-run-session",
        "usr/bin/dbus-send",
        "usr/bin/dbus-update-activation-environment",
        "usr/bin/dbus-uuidgen",
        "usr/lib/systemd/system/dbus.socket",
        "usr/lib/systemd/system/multi-user.target.wants/dbus.service",
        "usr/lib/systemd/system/sockets.target.wants/dbus.socket",
        "usr/lib/systemd/user/dbus.socket",
        "usr/lib/systemd/user/sockets.target.wants/dbus.socket",
        "usr/lib/sysusers.d/dbus.conf",
        "usr/lib/tmpfiles.d/dbus.conf",
        "usr/share/dbus-1/session.conf",
        "usr/share/dbus-1/system.conf",
    ),
    "dbus-broker": (
        "usr/bin/dbus-broker",
        "usr/bin/dbus-broker-launch",
        "usr/lib/systemd/system/dbus-broker.service",
        "usr/lib/systemd/user/dbus-broker.service",
    ),
    "dbus-broker-units": (
        "usr/lib/systemd/system/dbus.service",
        "usr/lib/systemd/user/dbus.service",
    ),
    # Stock upstream systemd 257.7-2.2 D-Bus system policies (org.freedesktop.{systemd1,login1})
    # plus the 7 audited read-only naming/classification udev rules and ata_id/scsi_id helpers.
    # Strictly omits 99-default.link, systemd-fsck* units, 50-udev-default, 70-uaccess, 71/73-seat,
    # 99-systemd, 80-drivers, 60-block, 70-power-switch, 60-persistent-v4l/v4l_id, and 78-sound-card.
    "systemd": (
        "usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf",
        "usr/share/dbus-1/system.d/org.freedesktop.login1.conf",
        "usr/lib/udev/rules.d/60-drm.rules",
        "usr/lib/udev/rules.d/60-input-id.rules",
        "usr/lib/udev/rules.d/60-persistent-alsa.rules",
        "usr/lib/udev/rules.d/60-persistent-input.rules",
        "usr/lib/udev/rules.d/60-persistent-storage.rules",
        "usr/lib/udev/rules.d/75-net-description.rules",
        "usr/lib/udev/rules.d/80-net-setup-link.rules",
        "usr/lib/udev/ata_id",
        "usr/lib/udev/scsi_id",
    ),
    # Stock PipeWire 1:1.6.8, WirePlumber 0.5.14, Lua, ALSA 1.2.14 (from system/audio/audio_abi_pins.json + delta).
    "libpipewire": (
        "usr/lib/libpipewire-0.3.so.0",
        "usr/lib/libpipewire-0.3.so.0.1608.0",
    ),
    "pipewire": (
        "usr/bin/pipewire",
        "usr/bin/pw-cli",
        "usr/bin/pw-config",
        "usr/bin/pw-container",
        "usr/bin/pw-dot",
        "usr/bin/pw-dump",
        "usr/bin/pw-link",
        "usr/bin/pw-metadata",
        "usr/bin/pw-mon",
        "usr/bin/pw-profiler",
        "usr/bin/pw-reserve",
        "usr/bin/pw-top",
        "usr/bin/spa-inspect",
        "usr/bin/spa-json-dump",
        "usr/bin/spa-monitor",
        "usr/lib/spa-0.2/control/libspa-control.so",
        "usr/lib/spa-0.2/support/libspa-dbus.so",
        "usr/lib/spa-0.2/support/libspa-journal.so",
        "usr/lib/spa-0.2/support/libspa-support.so",
        "usr/lib/spa-0.2/v4l2/libspa-v4l2.so",
        "usr/lib/spa-0.2/videoconvert/libspa-videoconvert.so",
        "usr/lib/spa-0.2/videotestsrc/libspa-videotestsrc.so",
        "usr/lib/systemd/user/pipewire.service",
        "usr/lib/systemd/user/pipewire.socket",
    ),
    "pipewire-audio": (
        "usr/bin/pipewire-aes67",
        "usr/bin/pipewire-avb",
        "usr/bin/pw-loopback",
        "usr/bin/pw-mididump",
        "usr/bin/spa-acp-tool",
        "usr/lib/alsa-lib/libasound_module_ctl_pipewire.so",
        "usr/lib/alsa-lib/libasound_module_pcm_pipewire.so",
        "usr/lib/pipewire-0.3/libpipewire-module-avb.so",
        "usr/lib/pipewire-0.3/libpipewire-module-echo-cancel.so",
        "usr/lib/pipewire-0.3/libpipewire-module-fallback-sink.so",
        "usr/lib/pipewire-0.3/libpipewire-module-filter-chain.so",
        "usr/lib/pipewire-0.3/libpipewire-module-loopback.so",
        "usr/lib/pipewire-0.3/libpipewire-module-parametric-equalizer.so",
        "usr/lib/pipewire-0.3/libpipewire-module-pipe-tunnel.so",
        "usr/lib/pipewire-0.3/libpipewire-module-protocol-simple.so",
        "usr/lib/pipewire-0.3/libpipewire-module-rtp-sap.so",
        "usr/lib/pipewire-0.3/libpipewire-module-vban-recv.so",
        "usr/lib/pipewire-0.3/libpipewire-module-vban-send.so",
        "usr/lib/spa-0.2/aec/libspa-aec-null.so",
        "usr/lib/spa-0.2/alsa/libspa-alsa.so",
        "usr/lib/spa-0.2/audioconvert/libspa-audioconvert.so",
        "usr/lib/spa-0.2/audiomixer/libspa-audiomixer.so",
        "usr/lib/spa-0.2/audiotestsrc/libspa-audiotestsrc.so",
        "usr/lib/spa-0.2/avb/libspa-avb.so",
        "usr/lib/spa-0.2/bluez5/libspa-bluez5.so",
        "usr/lib/spa-0.2/bluez5/libspa-codec-bluez5-g722.so",
        "usr/lib/spa-0.2/bluez5/libspa-codec-bluez5-hfp-cvsd.so",
        "usr/lib/spa-0.2/filter-graph/libspa-filter-graph-plugin-ladspa.so",
        "usr/lib/systemd/user/filter-chain.service",
        "usr/share/alsa/alsa.conf.d/50-pipewire.conf",
        "usr/share/alsa/alsa.conf.d/99-pipewire-default.conf",
        "usr/share/pipewire/filter-chain.conf",
        "usr/share/pipewire/pipewire-aes67.conf",
        "usr/share/pipewire/pipewire-avb.conf",
        "usr/share/spa-0.2/bluez5/bluez-hardware.conf",
    ),
    "libwireplumber": (
        "usr/lib/libwireplumber-0.5.so.0",
        "usr/lib/libwireplumber-0.5.so.0.514.0",
        "usr/share/licenses/libwireplumber/LICENSE",
    ),
    "wireplumber": (
        "usr/bin/wireplumber",
        "usr/bin/wpctl",
        "usr/bin/wpexec",
        "usr/lib/systemd/user/wireplumber.service",
        "usr/lib/systemd/user/wireplumber@.service",
    ),
    "lua": (
        "usr/lib/liblua.so.5.4",
        "usr/lib/liblua.so.5.4.8",
        "usr/lib/liblua++.so.5.4",
        "usr/lib/liblua++.so.5.4.8",
        "usr/share/licenses/lua/LICENSE",
    ),
    "alsa-lib": (
        "usr/lib/libasound.so.2",
        "usr/lib/libasound.so.2.0.0",
        "usr/lib/libatopology.so.2",
        "usr/lib/libatopology.so.2.0.0",
    ),
    "alsa-card-profiles": (
        "usr/lib/udev/rules.d/90-pipewire-alsa.rules",
    ),
    # NetworkManager 1.52.1-1.1, Steam Frame NM defaults, iwd 3.10-1, BlueZ 5.79-1.3 & transitive libs.
    "networkmanager": (
        "etc/NetworkManager/NetworkManager.conf",
        "usr/bin/NetworkManager",
        "usr/bin/nm-online",
        "usr/bin/nmcli",
        "usr/lib/NetworkManager/1.52.1-1.1/libnm-device-plugin-adsl.so",
        "usr/lib/NetworkManager/1.52.1-1.1/libnm-device-plugin-wifi.so",
        "usr/lib/NetworkManager/1.52.1-1.1/libnm-ppp-plugin.so",
        "usr/lib/NetworkManager/conf.d/20-connectivity.conf",
        "usr/lib/nm-daemon-helper",
        "usr/lib/nm-dhcp-helper",
        "usr/lib/nm-dispatcher",
        "usr/lib/nm-initrd-generator",
        "usr/lib/nm-priv-helper",
        "usr/lib/systemd/system/NetworkManager-dispatcher.service",
        "usr/lib/systemd/system/NetworkManager-wait-online.service",
        "usr/lib/systemd/system/NetworkManager.service",
        "usr/lib/systemd/system/nm-priv-helper.service",
        "usr/lib/udev/rules.d/84-nm-drivers.rules",
        "usr/lib/udev/rules.d/85-nm-unmanaged.rules",
        "usr/lib/udev/rules.d/90-nm-thunderbolt.rules",
        "usr/share/dbus-1/system-services/org.freedesktop.nm_dispatcher.service",
        "usr/share/dbus-1/system-services/org.freedesktop.nm_priv_helper.service",
        "usr/share/dbus-1/system.d/nm-dispatcher.conf",
        "usr/share/dbus-1/system.d/nm-priv-helper.conf",
        "usr/share/dbus-1/system.d/org.freedesktop.NetworkManager.conf",
    ),
    "libnm": (
        "usr/lib/libnm.so.0",
        "usr/lib/libnm.so.0.1.0",
    ),
    "steamos-customizations-deckard": (
        "usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf",
        "usr/lib/NetworkManager/conf.d/20-wlanap-unmanaged.conf",
        "usr/lib/NetworkManager/conf.d/30-wifi-no-power-save.conf",
    ),
    "iwd": (
        "usr/bin/iwctl",
        "usr/bin/iwmon",
        "usr/lib/iwd/ead",
        "usr/lib/iwd/iwd",
        "usr/lib/systemd/network/80-iwd.link",
        "usr/lib/systemd/system/ead.service",
        "usr/lib/systemd/system/iwd.service",
        "usr/share/dbus-1/system-services/net.connman.ead.service",
        "usr/share/dbus-1/system-services/net.connman.iwd.service",
        "usr/share/dbus-1/system.d/ead-dbus.conf",
        "usr/share/dbus-1/system.d/iwd-dbus.conf",
    ),
    "ell": (
        "usr/lib/libell.so.0",
        "usr/lib/libell.so.0.0.2",
    ),
    "bluez": (
        "etc/bluetooth/input.conf",
        "etc/bluetooth/main.conf",
        "etc/bluetooth/network.conf",
        "etc/bluetooth/wake-policy.conf",
        "usr/lib/bluetooth/bluetoothd",
        "usr/lib/systemd/system/bluetooth.service",
        "usr/share/dbus-1/system-services/org.bluez.service",
        "usr/share/dbus-1/system.d/bluetooth.conf",
    ),
    "bluez-libs": (
        "usr/lib/libbluetooth.so.3",
        "usr/lib/libbluetooth.so.3.19.15",
    ),
    "bluez-utils": (
        "usr/bin/bluetooth-player",
        "usr/bin/bluetoothctl",
        "usr/bin/btattach",
        "usr/bin/btmgmt",
        "usr/bin/btmon",
        "usr/bin/hid2hci",
        "usr/bin/mpris-proxy",
        "usr/lib/systemd/user/mpris-proxy.service",
    ),
    "curl": (
        "usr/lib/libcurl.so.4",
        "usr/lib/libcurl.so.4.8.0",
    ),
    "e2fsprogs": (
        "usr/lib/libcom_err.so.2",
        "usr/lib/libcom_err.so.2.1",
        "usr/lib/libe2p.so.2",
        "usr/lib/libe2p.so.2.3",
        "usr/lib/libext2fs.so.2",
        "usr/lib/libext2fs.so.2.4",
        "usr/lib/libss.so.2",
        "usr/lib/libss.so.2.0",
    ),
    "glib2": (
        "usr/lib/libgio-2.0.so.0",
        "usr/lib/libgio-2.0.so.0.8600.1",
        "usr/lib/libgirepository-2.0.so.0",
        "usr/lib/libgirepository-2.0.so.0.8600.1",
        "usr/lib/libglib-2.0.so.0",
        "usr/lib/libglib-2.0.so.0.8600.1",
        "usr/lib/libgmodule-2.0.so.0",
        "usr/lib/libgmodule-2.0.so.0.8600.1",
        "usr/lib/libgobject-2.0.so.0",
        "usr/lib/libgobject-2.0.so.0.8600.1",
        "usr/lib/libgthread-2.0.so.0",
        "usr/lib/libgthread-2.0.so.0.8600.1",
    ),
    "keyutils": (
        "usr/lib/libkeyutils.so.1",
        "usr/lib/libkeyutils.so.1.10",
    ),
    "krb5": (
        "usr/lib/libgssapi_krb5.so.2",
        "usr/lib/libgssapi_krb5.so.2.2",
        "usr/lib/libk5crypto.so.3",
        "usr/lib/libk5crypto.so.3.1",
        "usr/lib/libkrb5.so.3",
        "usr/lib/libkrb5.so.3.3",
        "usr/lib/libkrb5support.so.0",
        "usr/lib/libkrb5support.so.0.1",
    ),
    "libidn2": (
        "usr/lib/libidn2.so.0",
        "usr/lib/libidn2.so.0.4.0",
    ),
    "libndp": (
        "usr/lib/libndp.so.0",
        "usr/lib/libndp.so.0.3.0",
    ),
    "libnghttp2": (
        "usr/lib/libnghttp2.so.14",
        "usr/lib/libnghttp2.so.14.29.2",
    ),
    "libnghttp3": (
        "usr/lib/libnghttp3.so.9",
        "usr/lib/libnghttp3.so.9.4.0",
    ),
    "libpsl": (
        "usr/lib/libpsl.so.5",
        "usr/lib/libpsl.so.5.3.5",
    ),
    "libssh2": (
        "usr/lib/libssh2.so.1",
        "usr/lib/libssh2.so.1.0.1",
    ),
    "libunistring": (
        "usr/lib/libunistring.so.5",
        "usr/lib/libunistring.so.5.2.0",
    ),
    "nspr": (
        "usr/lib/libnspr4.so",
        "usr/lib/libplc4.so",
        "usr/lib/libplds4.so",
    ),
    "nss": (
        "usr/lib/libfreebl3.so",
        "usr/lib/libfreeblpriv3.so",
        "usr/lib/libnss3.so",
        "usr/lib/libnssckbi.so",
        "usr/lib/libnssutil3.so",
        "usr/lib/libsmime3.so",
        "usr/lib/libsoftokn3.so",
        "usr/lib/libssl3.so",
    ),
    "pcre2": (
        "usr/lib/libpcre2-16.so.0",
        "usr/lib/libpcre2-16.so.0.15.0",
        "usr/lib/libpcre2-32.so.0",
        "usr/lib/libpcre2-32.so.0.15.0",
        "usr/lib/libpcre2-8.so.0",
        "usr/lib/libpcre2-8.so.0.15.0",
        "usr/lib/libpcre2-posix.so.3",
        "usr/lib/libpcre2-posix.so.3.0.7",
    ),
    # Python 3.13 runtime + C-extension library deps + UTC zoneinfo.
    "python": (
        "usr/bin/python",
        "usr/bin/python3",
        "usr/bin/python3.13",
        "usr/lib/libpython3.so",
        "usr/lib/libpython3.13.so",
        "usr/lib/libpython3.13.so.1.0",
    ),
    "mpdecimal": (
        "usr/lib/libmpdec.so.4",
        "usr/lib/libmpdec.so.4.0.1",
        "usr/lib/libmpdec++.so.4",
        "usr/lib/libmpdec++.so.4.0.1",
        "usr/share/licenses/mpdecimal/COPYRIGHT.txt",
    ),
    "bzip2": (
        "usr/lib/libbz2.so.1",
        "usr/lib/libbz2.so.1.0",
        "usr/lib/libbz2.so.1.0.8",
        "usr/share/licenses/bzip2/LICENSE",
    ),
    "gdbm": (
        "usr/lib/libgdbm.so.6",
        "usr/lib/libgdbm.so.6.0.0",
        "usr/lib/libgdbm_compat.so.4",
        "usr/lib/libgdbm_compat.so.4.0.0",
    ),
    "sqlite": (
        "usr/lib/libsqlite3.so.0",
        "usr/lib/libsqlite3.so.3.51.0",
        "usr/share/licenses/sqlite/license.txt",
    ),
    # Curated PICO 4 helper script commands (grep, sed, ip + libbpf/libelf/libmnl, amixer, v4l2-ctl).
    "grep": (
        "usr/bin/grep",
    ),
    "sed": (
        "usr/bin/sed",
    ),
    "iproute2": (
        "usr/bin/ip",
    ),
    "libbpf": (
        "usr/lib/libbpf.so",
        "usr/lib/libbpf.so.1",
        "usr/lib/libbpf.so.1.5.1",
        "usr/share/licenses/libbpf/LICENSE.BSD-2-Clause",
    ),
    "libelf": (
        "usr/lib/libelf.so",
        "usr/lib/libelf.so.1",
        "usr/lib/libelf-0.194.so",
    ),
    "libmnl": (
        "usr/lib/libmnl.so",
        "usr/lib/libmnl.so.0",
        "usr/lib/libmnl.so.0.2.0",
    ),
    "alsa-utils": (
        "usr/bin/amixer",
    ),
    "v4l-utils": (
        "usr/bin/v4l2-ctl",
        "usr/lib/libv4l2.so",
        "usr/lib/libv4l2.so.0",
        "usr/lib/libv4l2.so.0.0.0",
        "usr/lib/libv4lconvert.so",
        "usr/lib/libv4lconvert.so.0",
        "usr/lib/libv4lconvert.so.0.0.0",
    ),
}

# Bounded prefix-filtered extraction rules for larger upstream data/stdlib trees in pico4-runtime.
# (tzdata uses exact-with-hardlink-resolution inside the same bounded tar helper.)
PICO4_RUNTIME_PREFIX_EXTRACT: dict[str, dict[str, tuple[str, ...]]] = {
    "pipewire": {
        "allow_prefixes": ("usr/lib/pipewire-0.3/", "usr/share/pipewire/"),
        "allow_exact": (),
        "exclude_prefixes": (),
        "exclude_substrings": (),
        "exclude_suffixes": (),
    },
    "pipewire-audio": {
        "allow_prefixes": (),
        "allow_exact": ("etc/alsa/conf.d/50-pipewire.conf",),
        "exclude_prefixes": (),
        "exclude_substrings": (),
        "exclude_suffixes": (),
    },
    "wireplumber": {
        "allow_prefixes": ("usr/lib/wireplumber-0.5/", "usr/share/wireplumber/"),
        "allow_exact": (),
        "exclude_prefixes": (),
        "exclude_substrings": (),
        "exclude_suffixes": (),
    },
    "alsa-lib": {
        "allow_prefixes": ("usr/share/alsa/",),
        "allow_exact": (),
        "exclude_prefixes": (),
        "exclude_substrings": (),
        "exclude_suffixes": (),
    },
    "alsa-ucm-conf": {
        "allow_prefixes": ("usr/share/alsa/ucm2/",),
        "allow_exact": (),
        "exclude_prefixes": (),
        "exclude_substrings": (),
        "exclude_suffixes": (),
    },
    "alsa-card-profiles": {
        "allow_prefixes": ("usr/share/alsa-card-profile/",),
        "allow_exact": (),
        "exclude_prefixes": (),
        "exclude_substrings": (),
        "exclude_suffixes": (),
    },
    "python": {
        "allow_prefixes": ("usr/lib/python3.13/",),
        "allow_exact": (),
        "exclude_prefixes": (
            "usr/lib/python3.13/test/",
            "usr/lib/python3.13/idlelib/",
            "usr/lib/python3.13/tkinter/",
            "usr/lib/python3.13/turtledemo/",
            "usr/lib/python3.13/ensurepip/",
            "usr/lib/python3.13/pydoc_data/",
            "usr/lib/python3.13/Tools/",
            "usr/lib/python3.13/config-3.13-aarch64-linux-gnu/",
        ),
        "exclude_substrings": (
            "__pycache__/",
            "/_tkinter.cpython-",
        ),
        "exclude_suffixes": (".pyc", ".pyo"),
    },
    "tzdata": {
        "allow_prefixes": (),
        "allow_exact": (
            "usr/share/zoneinfo/Etc/UCT",
            "usr/share/zoneinfo/Etc/UTC",
            "usr/share/zoneinfo/UTC",
            "usr/share/zoneinfo/Etc/GMT",
            "usr/share/zoneinfo/GMT",
            "usr/share/zoneinfo/tzdata.zi",
            "usr/share/zoneinfo/zone1970.tab",
            "usr/share/zoneinfo/iso3166.tab",
            "usr/share/licenses/tzdata/LICENSE",
        ),
        "exclude_prefixes": (),
        "exclude_substrings": (),
        "exclude_suffixes": (),
    },
    "util-linux": {
        "allow_prefixes": (),
        "allow_exact": (
            "usr/bin/mount",
            "usr/bin/umount",
        ),
        "strip_suid_exact": (
            "usr/bin/mount",
            "usr/bin/umount",
        ),
        "exclude_prefixes": (),
        "exclude_substrings": (),
        "exclude_suffixes": (),
    },
    "e2fsprogs": {
        # Resolves in-archive tar hardlink usr/bin/fsck.ext4 -> usr/bin/e2fsck cleanly without fsck services.
        "allow_prefixes": (),
        "allow_exact": (
            "usr/bin/e2fsck",
            "usr/bin/fsck.ext4",
            "usr/share/licenses/e2fsprogs/MIT-LICENSE",
        ),
        "exclude_prefixes": (),
        "exclude_substrings": (),
        "exclude_suffixes": (),
    },
}

# Paths/substrings forbidden inside any clean native base tree.
FORBIDDEN_PATH_SUBSTRINGS: tuple[str, ...] = (
    "frico-steamframe-",
    "frico-vm-",
    "frico_mock_runtime",
    "libfrico_mock_openxr_runtime",
    "frico-xr-probe",
    "libvulkan_lvp",
    "lvp_icd",
    "XrApiLayer_VALVE_fdm_injection",
)

FORBIDDEN_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "init",
        "etc/machine-id",
        "etc/hostname",
        "usr/bin/busybox",
        "usr/libexec/frico",
        "etc/systemd/system/default.target",
    }
)


def known_absent_for_profile(profile: str) -> list[dict[str, str]]:
    """Return an honest, profile-specific inventory of absent OS/hardware components."""
    if profile == PROFILE_PICO4_RUNTIME:
        return [
            {
                "component": "gamescope_compositor",
                "detail": (
                    "gamescope (/usr/bin/gamescope) and its full GL/EGL/DRM/Wayland/XWayland/seatd "
                    "compositor closure are absent from pico4-runtime."
                ),
            },
            {
                "component": "optional_pipewire_codecs_and_dsp_plugins",
                "detail": (
                    "Optional PipeWire Bluetooth audio codec plugins (SBC/AAC/LDAC/aptX/LC3/Opus), "
                    "WebRTC AEC, pw-cat/libsndfile, and filter-graph DSP plugins (fftw/lilv/ebur128/mysofa) "
                    "are omitted because those extra codec/DSP libraries are not pinned. Core PipeWire 1:1.6.8, "
                    "stock libspa-alsa.so (ABI-matched to overpressure-spa-alsa), audioconvert, audiomixer, "
                    "WirePlumber, ALSA 1.2.14, and UCM/card-profiles are present."
                ),
            },
            {
                "component": "optional_networkmanager_plugins_and_optin_dropins",
                "detail": (
                    "Optional NetworkManager plugins requiring extra libraries (nmtui/newt, ovs/team/jansson, "
                    "wwan/ModemManager) are omitted; WiFi plugin, iwd, bluetoothd, nmcli, and Steam Frame "
                    "NM defaults are present. Opt-in integration drop-ins (system/network "
                    "45-frico-pico4-wifi-backend.conf and system/audio stage-optin SPA-ALSA override) "
                    "remain external and opt-in rather than baked into base/."
                ),
            },
            {
                "component": "python_gui_and_test_stdlib_modules",
                "detail": (
                    "Python 3.13 tkinter/_tkinter (Tcl/Tk), idlelib, test, turtledemo, ensurepip, and "
                    "pydoc_data are omitted; all 11 curated target/ PICO 4 Python helper scripts use core "
                    "stdlib modules included in pico4-runtime."
                ),
            },
            {
                "component": "systemd_udev_device_and_seat_rules",
                "detail": (
                    "Only the 7 audited read-only naming/classification rules (60-drm, 60-input-id, "
                    "60-persistent-alsa, 60-persistent-input, 60-persistent-storage + ata_id/scsi_id, "
                    "75-net-description, 80-net-setup-link) are staged. Upstream systemd udev "
                    "device-permission, seat, camera-probing, power-switch, sysfs-mutating, and "
                    "service-triggering rules under /usr/lib/udev/rules.d/ (including 50-udev-default.rules, "
                    "60-block.rules, 60-persistent-v4l.rules, 70-power-switch.rules, 70-uaccess.rules, "
                    "71-seat.rules, 73-seat-late.rules, 78-sound-card.rules, 80-drivers.rules, and "
                    "99-systemd.rules) plus 99-default.link are deliberately omitted so clean base staging "
                    "never grants hardware device access or auto-activates privileged services. Unprivileged "
                    "logind seat/uaccess device access and PICO 4 hardware node permissions remain explicit "
                    "operator-provisioned prerequisites."
                ),
            },
            {
                "component": "persist_by_name_udev_alias",
                "detail": (
                    "60-persistent-storage.rules creates standard GPT /dev/disk/by-partlabel/persist, not "
                    "Android's /dev/block/by-name/persist expected by curated /usr/libexec/sm8250/persist. "
                    "No broad Android /dev/block/by-name/* alias is staged; supplying a confined UFS-scoped "
                    "persist symlink rule (1d84000.ufshc / ufshcd-qcom, GPT PARTNAME=persist) remains an "
                    "explicit owner-provisioned prerequisite."
                ),
            },
            {
                "component": "systemd_fsck_services_omitted",
                "detail": (
                    "e2fsck and fsck.ext4 are staged for manual/offline ext4 checking, while systemd-fsck, "
                    "systemd-fsck-root.service, and systemd-fsck@.service are deliberately omitted so "
                    "clean base staging adds no automatic fsck service activation or generator changes."
                ),
            },
            {
                "component": "zram_generator_binary",
                "detail": (
                    "systemd-zram-generator (/usr/lib/systemd/system-generators/zram-generator) is omitted from "
                    "pico4-runtime (only swapon/swapoff from util-linux are staged). Staging a target/ drop-in "
                    "such as /usr/lib/systemd/zram-generator.conf.d/50-pico4.conf onto pico4-runtime supplies "
                    "static configuration only and does not provide or activate zram swap."
                ),
            },
            {
                "component": "proprietary_steamvr_and_firmware",
                "detail": (
                    "Valve Steam Client, SteamVR (/opt/steamvr), and device-owned Qualcomm/PICO firmware "
                    "blobs (/usr/lib/firmware/*) and /mnt/vendor/persist calibration data are excluded."
                ),
            },
            {
                "component": "offline_hooks_and_optional_kernel_modules",
                "detail": (
                    "Offline assembly never executes .INSTALL scripts, ldconfig (/etc/ld.so.cache), "
                    "systemd-sysusers, systemd-tmpfiles, or systemctl preset-all, and supplies no "
                    "loadable .ko kernel modules or bootloader/rollback unlock."
                ),
            },
        ]

    items: list[dict[str, str]] = [
        {
            "component": "coreutils_libgmp_utilities",
            "detail": (
                "usr/bin/basenc, usr/bin/expr, and usr/bin/factor are omitted from coreutils-9.9-1 "
                "because they require libgmp.so.10 (absent from the 19-package manifest)."
            ),
        },
        {
            "component": "python3_runtime",
            "detail": (
                "Python 3 interpreter (/usr/bin/python3) is absent; 11 curated target/ Python helper "
                "scripts (e.g., pico4-fan, battery-guard, bt-address, pico4-audiocal) cannot run until "
                "a full base provides ARM64 Python 3 and required modules."
            ),
        },
        {
            "component": "graphics_mesa_turnip_and_gamescope",
            "detail": (
                "Mesa Turnip/Zink Vulkan ICD (freedreno_icd.aarch64.json, libvulkan_freedreno.so) "
                "and gamescope are absent; Lavapipe/simulated drivers are intentionally excluded."
            ),
        },
        {
            "component": "audio_pipewire_alsa",
            "detail": (
                "PipeWire 1:1.6.8, WirePlumber, and ALSA (libasound.so.2) are absent; "
                "overpressure-spa-alsa libspa-alsa.so requires libasound.so.2 and exact PipeWire 1:1.6.8."
            ),
        },
        {
            "component": "network_bluetooth_dbus",
            "detail": (
                "D-Bus daemon/libdbus-1.so.3, NetworkManager, iwd, BlueZ, and systemd-logind D-Bus "
                "runtime prerequisites are absent; target/ usr/bin/monado-cli also needs libdbus-1.so.3."
            ),
        },
        {
            "component": "proprietary_steamvr_and_firmware",
            "detail": (
                "Valve Steam Client, SteamVR (/opt/steamvr), and device-owned Qualcomm/PICO firmware "
                "blobs (/usr/lib/firmware/*) and /mnt/vendor/persist calibration data are excluded."
            ),
        },
        {
            "component": "offline_hooks_and_optional_kernel_modules",
            "detail": (
                "Offline assembly never executes .INSTALL scripts, ldconfig (/etc/ld.so.cache), "
                "systemd-sysusers, systemd-tmpfiles, or systemctl preset-all, and supplies no "
                "loadable .ko kernel modules or bootloader/rollback unlock."
            ),
        },
    ]
    if profile == PROFILE_MINIMAL:
        items.insert(
            1,
            {
                "component": "monado_basalt_extended_xr_libs",
                "detail": (
                    "Minimal profile includes Holo OpenXR loader (libopenxr_loader.so.1.1.53) and "
                    "jsoncpp/libstdc++ only; Vulkan loader (libvulkan.so.1), OpenCV 4.12, onetbb, fmt, "
                    "libdrm, wayland, X11/XCB, libusb, and libbsd require --profile xr-extended."
                ),
            },
        )
    else:
        items.insert(
            1,
            {
                "component": "monado_cli_extra_libs",
                "detail": (
                    "xr-extended supplies the complete verified ARM64 library closure for driver_monado.so, "
                    "monado-service, libbasalt.so.2.0.1, libopenxr_monado.so, and PICO 4 Vulkan/OpenXR tools, "
                    "but target/ usr/bin/monado-cli additionally links libdbus-1.so.3 and libopencv_calib3d.so.412 "
                    "(not in the driver/service/basalt linkage manifests)."
                ),
            },
        )
    return items


def profile_metadata(profile: str) -> dict[str, Any]:
    if profile == PROFILE_MINIMAL:
        return {
            "profile": PROFILE_MINIMAL,
            "description": (
                "Clean, test-free minimal ARM64 Steam Frame OS / Holo Core userspace base "
                "(19 pinned Frame systemd/filesystem/bash/coreutils packages + Holo OpenXR loader 1.1.53)."
            ),
            "includes_xr_extended_libs": False,
        }
    if profile == PROFILE_XR_EXTENDED:
        return {
            "profile": PROFILE_XR_EXTENDED,
            "description": (
                "Clean, test-free ARM64 Steam Frame OS / Holo Core userspace base plus verified "
                "base-only ARM64 XR/Vulkan/OpenCV/Wayland/DRM/TBB/fmt runtime libraries for PICO 4 "
                "Monado and Basalt (zero PICO target/ overlay files, zero Lavapipe/mock files)."
            ),
            "includes_xr_extended_libs": True,
        }
    if profile == PROFILE_PICO4_RUNTIME:
        return {
            "profile": PROFILE_PICO4_RUNTIME,
            "description": (
                "Clean, test-free ARM64 Steam Frame OS / Holo Core userspace base extended with "
                "verified native Mesa Turnip Vulkan ICD, stock PipeWire 1:1.6.8 / WirePlumber / ALSA, "
                "NetworkManager / iwd / BlueZ, systemd-native D-Bus broker, libopencv_calib3d, and "
                "ARM64 Python 3.13 runtime for PICO 4 target/ helpers (zero Lavapipe, zero target/ files, "
                "zero proprietary or firmware files)."
            ),
            "includes_xr_extended_libs": True,
            "includes_pico4_runtime_stack": True,
        }
    raise ValueError(
        f"Unknown profile {profile!r}; expected one of: {', '.join(SUPPORTED_PROFILES)}"
    )
