# Temporary Steam Frame home on PICO 4

Add `--overlay bringup/memory/overlay` to the full Phoenix Btrfs pack command.
The layer contains an early system service and a helper. It needs the Frame
root's Bash, coreutils, util-linux and `mkfs.btrfs`, plus the Phoenix kernel's
zram, LZ4 and Btrfs Zstd support. Use only with the temporary RAM root.

`local-fs.target` pulls in the service before tmpfiles and SteamOS home
creation. It mounts a new single-profile Btrfs filesystem directly over the
empty `/home` tmpfs supplied by init. The Frame profile supplies a volatile
`home.mount` in place of the stock disk-backed unit. No existing disk is
formatted. If setup fails, the original
tmpfs remains available with its smaller capacity.

SteamOS still creates the user's home, extracts the client, manages its
installation state and writes updates. The helper never handles user data.
Home contents, including updates, **disappear at shutdown**.

## Budget

The 6 GiB zram device size limits logical block addresses. It doesn't reserve
6 GiB or guarantee that much free RAM. Btrfs compresses file extents with
Zstd level 1. The underlying zram device uses fast LZ4 on individual pages;
already compressed pages can cost a full page each. Single data and metadata
profiles avoid storing a second copy on the same RAM device. Synchronous
discard releases freed blocks to zram during replacements.

Count the original Steam archive inside the resident root even after unpacking.
Use `mm_stat` field 3 (`mem_used_total`) for each zram pool, not the gzip
transfer size, logical disk size or field 2 (`compr_data_size`). Field 5 is
the pool high-water mark. Page tables, allocator metadata, caches, applications,
the root overlay and any swap also use RAM. Check `MemAvailable` throughout
the workload. A first boot that fits does not establish game capacity.

## Private guest check

For a dedicated offline check, also pass `--overlay bringup/memory/fixture`
**instead of** the generic full-root test fixture. Use the full Frame image
and the isolated QEMU command with `systemd.unit=frico-test.service`. Never
include this poweroff fixture in a device image.

The guest runs the deployed service, invokes the stock UID 1000 home creator,
checks that a second setup refuses the populated home, extracts the packaged
archive as that user and replaces a disposable file. It samples available
memory once per second and prints pool statistics after filesystem sync.
Require `FRICO_COMPRESSED_HOME_OK` and clean guest poweroff. This exercises
storage without launching the client, signing in or marking setup complete.
