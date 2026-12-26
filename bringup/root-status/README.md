# Phoenix full-root status and return

This optional service runs in the temporary OS after the [root loader](../full/README.md)
executes systemd. Use the Frame profile with `usb-gadget.target` masked. The
loader closes its serial descriptor and moves `/dev` and `/sys`, including the
configfs mount, into the new root. The service reads `acm.root/port_num` under
`usb_gadget/frico-root` and reopens that `ttyGS` port raw, without echo or
the loader's input timeout. It never rebinds the controller. The standalone
diagnostic uses a different product and protocol.

## Add the overlay

From the repository root with a private work directory:

```sh
export CARGO_TARGET_DIR="$WORK/status-target"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/root-status/Cargo.toml \
  --locked --offline --release --target aarch64-unknown-linux-musl
sh bringup/root-status/stage.sh \
  "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/frico-root-status" \
  "$WORK/status-overlay"
```

Pass `--overlay "$WORK/status-overlay"` alongside the other overlays to
`bringup/full/pack.py`. The unit starts with `sysinit.target` so it can report
while the OS is still starting. It skips machines without the loader's port.

## Optional installed references

The separate [UFS overlay](../ufs/README.md) adds a fixed, encrypted export
on this same connection. Without the helper the service returns unavailable.
The operator must finish the transfer before any other query and obtain a
fresh status challenge for reboot.

## Query the booted OS

Use a trusted direct connection. After `feed.feed(fd, stream, pin)` returns,
the same operator can call `client.status(fd, timeout=120)` on the same open
descriptor. `client.reboot(fd, timeout=10)` queries again, requests a normal
reboot and returns the state seen immediately before the request. Both calls
restore the descriptor settings. If the feeder has already closed, select the
current **Frico Phoenix root** ACM device and run one client at a time:

```sh
python3 bringup/root-status/client.py "$ACM"
python3 bringup/root-status/client.py "$ACM" --login
python3 bringup/root-status/client.py "$ACM" --services --audio
python3 bringup/root-status/client.py "$ACM" --reboot
```

`FRICO_ROOT_VERIFIED` covers the decompressed bytes in RAM. A fresh
`FRICO_OS_V1 pid1=systemd state=…` response requires `/proc/1/exe` to match
`/usr/lib/systemd/systemd` by device and inode and a successful live
`systemctl show --property=SystemState --value`. `starting` and `degraded`
are reported as observed. Even `running` says nothing about graphics, games,
timing or the health of a particular application.

The wire format uses ASCII lines terminated by LF. `FRICO_OS_STATUS <id>`
returns `FRICO_OS_V1 <id> pid1=systemd state=<state>`. The client generates
a fresh 16-digit hexadecimal ID to reject stale responses. The attached host
can send `FRICO_OS_REBOOT_NORMAL <id>` with the latest ID to request
`systemctl --no-block reboot`. The ID does not authenticate the host.
There is no shell, automatic return timer or confirmation of the next OS.
Observe the next boot separately. A timeout or disconnect is inconclusive.

## Observe graphical login first

On images with login support, call `client.login(fd)` before probing user
services or audio. The CLI runs `--login` after status and before either of
those optional checks, regardless of argument order. For a second observation,
repeat the login query before starting any user tools. Earlier images still
support their original requests; omit `--login` on those images.

`FRICO_OS_LOGIN <id>` returns `FRICO_LOGIN_V1 <id>` with four fixed unit
records (`sddm`, `user_manager`, `logind`, `gamescope`) and six flags:

- `can_graphical` is logind's `CanGraphical` for seat0.
- `sddm_session` requires a local, non-closing steamos user session on
  seat0, registered with logind by SDDM or its autologin service. A greeter,
  remote login or `runuser` session does not count. This identifies a
  registered session; it cannot diagnose individual PAM modules.
- `graphical_session` also requires Wayland or X11. `graphical_active`
  requires such a session to be active on the seat.
- `gamescope_notify_ready` checks whether the notification-based
  `gamescope-session.service` is active and running. `gamescope_main`
  independently checks that its main process belongs to the expected user
  and executes the installed Gamescope binary. The unit allows notifications
  from its children. Neither flag proves that frames reached a display.

The probe reads the system manager first. It queries logind only while
running. It queries Gamescope only through the existing user manager's
private socket when `user@1000.service` is active and running. It uses no
PAM login, user bus activation, session launcher or unit start. A skipped
or unavailable observation yields `unknown` or null. No account names,
session IDs, process IDs or journal text are returned. Values are sampled
in sequence and can change during startup.

## Investigate a dark display

Use `client.services(fd)` and `client.audio(fd)` sequentially on the same
open descriptor. Each takes an optional timeout in seconds (default 30).
The CLI prints the PID 1 check first, then any requested summaries as JSON.
Status and reboot work independently of either probe. If a summary times
out, a separate `reboot(fd)` still makes its own fresh status check.

`services` returns `ActiveState`, `SubState`, `Result` and `ExecMainStatus`
for these fixed groups:

- `display_manager` follows `display-manager.service` (SDDM on Frame).
  `gamescope`, `steamvr` and `steam` query `gamescope-session.service`,
  `steamvr.service` and `steam.service` in the steamos user manager.
- `imu`, `fan` and `battery_guard` query `pico4-imu-ready`, `pico4-fan`
  and `pico4-battery-guard`.
- `persist`, `wlan0`, `wifi_mac`, `network_manager`, `wpa_supplicant`,
  `resolved`, `hci0`, `bluetooth_mac`, `bluetooth` and `iwd` cover the
  persistence service, radio device units, address setup and network
  services. An inactive alternative supplicant is normal.

`missing` means systemd returned `LoadState=not-found`. `unknown` means
the probe could not establish a recognized value. `failed` is a manager
observation. `ExecMainStatus` is null without a recorded process exit.
Interpret `Result` alongside activity: an inactive service can have a
default result of `success` without ever starting.

`msm_render` checks for a DRM character device matching the sysfs device
number on the `msm_dpu` driver. `bonded_panel` checks for a connected DSI
connector advertising the combined 4320×2160 mode. These read-only checks
do not force detection, open the GPU or establish visible output.

`audio` returns the three state strings for `frico-pico4-{adsp,audiopd,audio}`
and `wpctl_ok`, `speaker_present`, `speaker_default`, `mic_present`,
`mic_default`, `auto_null_present`. It runs `wpctl status -n` as steamos
(UID 1000) with `XDG_RUNTIME_DIR=/run/user/1000`. Only exact PICO speaker
and microphone nodes in the sink and source lists count. Unknown booleans
are null. Default routing does not prove playback or capture.

`FRICO_OS_SERVICES <id>` and `FRICO_OS_AUDIO <id>` return fixed-order
`FRICO_SERVICES_V1` and `FRICO_AUDIO_V1` records with the same ID. No
caller-supplied unit, command, filename or user is accepted. Probes return
only selected states, exit codes and flags. They omit logs, account and
device identifiers, network addresses, profiles and raw audio listings.

## Tests

Run `cargo +nightly nextest run --manifest-path bringup/root-status/Cargo.toml --locked --offline`
and `python3 -B -m unittest discover -s bringup/root-status`. The PTY test
uses the existing feeder, a synthetic state and the actual client and parser.
It stops before calling systemctl.

For a `linux,dummy-virt` guest with a second serial port, add the following
guest-only drop-in at `etc/systemd/system/frico-root-status.service.d/guest.conf`
and pull the unit into the test boot with `Wants=frico-root-status.service`.
Keep the guest running for the client's `--reboot` request. Use the second
port's host PTY, separate from the console.

```ini
[Unit]
ConditionPathExists=
[Service]
ExecStart=
ExecStart=/usr/lib/frico/root-status --guest-tty /dev/ttyAMA1
```
