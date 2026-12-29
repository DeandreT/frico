# Temporary installed trial over physical ACM

This separate boot image uses already staged [guarded state](STORAGE.md#guarded-state-opt-in).
Leave the original boot, state, installer and their pins intact. The standard
installed loader opens local storage without creating a USB gadget. Adding
the status overlay alone cannot create that channel.

## Matching repack

Use the same verified [CV selection](CV.md), kernel, DTB, firmware, board,
session, controller, power and other production layers. Keep the programmer
and DSP masks. Follow [Prepare](README.md#prepare) in a new private work
directory, adding `--features installed-trial` to the **loader** build.
Use this `INIT` when defining [common](ASSEMBLY.md#shared-pack-arguments),
including `--cv-kernel`. Keep the production kernel encoding. Omit compressed
home, `display-test`, `trial-stream-return` and guest overrides.

Stage the ordinary static ARM64 [status responder](../root-status/README.md)
with `stage.sh` in a fresh `STATUS` directory. Select its matching diagnostic
features and helpers for the intended observations. For late `--hands`,
include `pico-station`; the trusted cable can also request pairing with this
helper. Keep the same trial overlays for both boots.

```bash
mkdir "$STATUS/etc/systemd/system/frico-root-status.service.d"
cat > "$STATUS/etc/systemd/system/frico-root-status.service.d/trial.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/lib/frico/root-status --allow-bootloader
EOF
python3 bringup/full/pack.py "${common[@]}" --installed-trial \
  --overlay "$STATUS" --state-spec "$MEDIA/state.spec" \
  --state-spec-sha256 "$STATE_SPEC_SHA256" --output "$WORK/trial"
```

Use the independently retained pin and the **same** selected root bytes.
The packer verifies the guarded specification, measurement, selection,
loader capability, status unit, enablement, trial drop-in and responder.
Capability strings detect incompatible inputs; they cannot authenticate
binaries or establish what a populated writable upper will select. Inspect
the resulting boot size and changed layers separately. This repack creates
no state volume. Never supply this temporary boot as the normal boot image.

## Startup and handoff

On the physical Phoenix board, the loader checks the paired profile before
opening state. The ordinary battery monitor, blower, guard, ext4 and fs-verity
paths still apply. Before detaching staging mounts, PID 1 checks that the
admitted ext4 device backs the overlay upper, home and both home binds.
First use may take time to construct the verity tree and changes state.

After local root setup and the Qualcomm bootloader-mode check, PID 1 binds
the existing single-function **Frico Phoenix root** gadget (`1d6b:0104`,
no serial). It closes its raw tty without a greeting, upload or receipt.
The configfs mount moves with `/sys`; the function remains bound. The
responder reopens the port named by `acm.root/port_num`, resets tty mode
and independently checks bootloader registration. The admitted specification
is available only to the trial on tmpfs as `/run/frico-state.spec` (root,
0400). This file is local evidence for a persistence probe; never export it.

Use one trusted direct-port owner. Allow for storage preparation before
enumeration and for systemd startup after enumeration. Attach without a root
feed. A USB connection alone cannot prove a working responder. Observe
graphical startup separately from mount type, capacity and any two-start
write/readback witness. The transport itself writes no persistence markers.

## Return

Use the [fresh bootloader challenge](../root-status/README.md#bootloader-return-for-a-full-root-trial)
on the same exclusive connection. Verify detach and Fastboot independently.
The challenge prevents accidental mode confusion; it does not authenticate
the host or disable the ordinary normal-reboot command. Never substitute
normal reboot or START: stock Android can reformat staged userdata.
Startup failures follow the existing power-off path. A failed challenge or
unresponsive system provides no automatic recovery. The temporary trial
does not establish autonomous production boot or produce a boot installation
receipt.
