# Two starts of one guarded installed trial

Use this optional witness only with the temporary installed-trial loader.
Build the normal static ARM64 responder with `--features persistence-probe`
and stage it with `stage.sh` and the installed trial's `trial.conf`. Stage
the witness separately:

```bash
sh bringup/root-status/stage-persistence.sh "$WORK/persistence"
```

Add `--overlay "$WORK/persistence"` to the matching guarded trial repack.
Use **the same temporary boot image and state volume on both starts**.
Staging generates a fresh trial ID. Do not restage between starts or add
either trial layer to the production boot. The service needs `/usr/bin/python3`
and the bundled state parser. It leaves user profiles and game saves alone.

The loader must first check that the admitted ext4 volume backs the home
binds and overlay upper. Only then does it supply the exact guarded state
specification on tmpfs as `/run/frico-state.spec` (root:root, 0400).
The service verifies the live `/home` and `/run/frico-home` ext4 binds,
the `/var` mount ID against the root overlay with `upperdir=/ram/upper`,
and the volatile `/run` mount. It requires root-controlled parent directories.

After ordinary startup observations, call `client.persistence(fd)` on the
existing exclusive connection, or use `client.py "$ACM" --persistence`
as the sole client. The nonce-framed query reads only the current boot's
result. It cancels any pending reboot challenge. No host argument selects
a path, starts the service or changes a marker.

1. Expect `written`. The service exclusively creates
   `/home/.frico-trial-persistence-v1` and `/var/.frico-trial-persistence-v1`.
   UID/GID 1000 writes and rereads the home file; root writes the var file.
   Both files and their parent directories are synced. Each marker binds the
   staged trial ID, guarded specification digest and kernel boot ID.
2. After a separate challenged bootloader return and a new start, expect
   `verified`. Both records must match the same trial and state, with a
   different boot ID. UID 1000 rereads the home record. Only after both
   checks does the service unlink the verified pair and sync both directories.

Require that sequence. Repeated queries return the same snapshot. Another
`written` indicates a new pair, never successful readback. `unavailable`
means no completed result; `failed` means a check or operation failed.
Partial writes or interrupted cleanup can leave markers. Do not overwrite
or automatically remove unexpected files. A missing protocol feature,
timeout or malformed reply raises a transport or protocol error.

An explicit negative result gives the standalone client a nonzero exit
after any separately requested return. Persistence never initiates a
return, changes battery handling or proves shutdown. Check bootloader
arrival separately. This is local evidence under the trusted loader and
OS; a cloned volume or privileged changes can reproduce the same identity.
