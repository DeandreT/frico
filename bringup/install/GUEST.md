# Isolated installer guest

Use only test media. The `guest-fixture` executable accepts QEMU `virt`,
uses synthetic NVMe for the destination and reads the prepared artifact
from a read-only emulated USB disk. It has no ACM session or physical UFS
selection. This lets the full kernel exercise exclusive block access,
cache invalidation and readback separately from host authentication.

Use the [host setup](README.md#prepare-offline) and a private `WORK`.
Prepare a separate [8 GiB pair](../full/STORAGE.md#two-start-guest-check)
with `--overlay bringup/full/storage-fixture` and no session overlay.
Set `MEDIA` to that output. Use absolute paths for `WORK`, `ROOT`,
`BUNDLE` and `MEDIA`. The following GPT and disk letter are synthetic.

```sh
set -eu
T=$(mktemp -d "$WORK/installer-test.XXXXXXXX")
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/install/Cargo.toml \
    --target-dir "$T/target" --features guest-fixture --release --locked \
    --offline --target aarch64-unknown-linux-musl
TEST_INIT="$T/target/aarch64-unknown-linux-musl/release/phoenix-install"
gzip -dc "$BUNDLE/board/Image.gz" > "$T/Image"
truncate -s 8260M "$T/disk.raw"
sgdisk -n 1:2048:+64M -c 1:boot -n 2:133120:+8G -c 2:userdata "$T/disk.raw"
printf 'sda 1 2048 131072 boot\nsda 2 133120 16777216 userdata\n' > "$T/geometry.txt"
printf STOCK_FIXTURE | dd of="$T/disk.raw" bs=1M seek=1 conv=notrunc
options=(--media "$MEDIA" --root "$ROOT" --bundle "$BUNDLE" \
         --geometry "$T/geometry.txt" --init "$TEST_INIT")
python3 bringup/install/installer.py prepare "${options[@]}" \
  --erase-userdata --installer "$T/state"
python3 bringup/install/installer.py prepare "${options[@]}" \
  --replace-boot --installer "$T/boot"
```

Run the following in the same Bash session. QEMU has only the indicated
file-backed disks and no network. The first comparison happens **before**
any guest mount of the new state. Boot directly from the paired system
for the trial. Then install normal boot, unpack the newly written bytes
and start those components with the same state disk.

```sh
guest() {
  local kernel=$1 init=$2 phase=$3
  shift 3
  timeout 1000 qemu-system-aarch64 -no-user-config -nodefaults \
    -machine virt,gic-version=3 -accel tcg,thread=multi -cpu max -smp 4 \
    -m 4096 -display none -nic none -serial stdio -no-reboot \
    -kernel "$kernel" -initrd "$init" \
    -append "rdinit=/init rootfstype=tmpfs fstab=no systemd.gpt_auto=no console=ttyAMA0 loglevel=6 systemd.log_target=console systemd.unit=frico-storage-test.service panic=-1 frico.fixture=$phase" \
    -drive "if=none,id=state,file=$T/disk.raw,format=raw" \
    -device nvme,drive=state,serial=FRICO-INSTALL "$@" > "$T/$phase.log" 2>&1
}
deliver() {
  guest "$T/Image" "$T/$1/initramfs.gz" "$1" \
    -drive "if=none,id=source,file=$MEDIA/$2,format=raw,readonly=on" \
    -device qemu-xhci -device usb-storage,drive=source,removable=on,serial=FRICO-SOURCE
  grep "phoenix-install: verified $3 " "$T/$1.log"
}
deliver state state.ext4 userdata
cmp -n 8589934592 -i 0:68157440 "$MEDIA/state.ext4" "$T/disk.raw"
printf STOCK_FIXTURE | cmp -n 13 -i 0:1048576 - "$T/disk.raw"
guest "$T/Image" "$MEDIA/initramfs.gz" seed
grep FRICO_STATE_WRITTEN "$T/seed.log"
deliver boot boot.img boot
dd if="$T/disk.raw" of="$T/read.img" bs=4096 skip=256 \
  count="$(($(stat -c %s "$MEDIA/boot.img") / 4096))"
cmp "$MEDIA/boot.img" "$T/read.img"
unpack_bootimg --boot_img "$T/read.img" --out "$T/recovered"
gzip -dc "$T/recovered/kernel" > "$T/recovered/Image"
guest "$T/recovered/Image" "$T/recovered/ramdisk" readback
grep FRICO_STATE_RESTORED "$T/readback.log"
```

This starts the kernel directly with QEMU's DT. It cannot test a retail
loader, USB gadget, actual headset geometry or power-loss recovery.
