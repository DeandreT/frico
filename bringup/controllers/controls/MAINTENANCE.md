# Opt-in bootloader request

Only the [permanent-install option](README.md#maintenance-optional)
stages `maintenance.py` and its dashboard panel. The backend has no
command-line entry point. The only intended caller is the `steamos`
PICO Controls user service (UID 1000, unified cgroup, `NoNewPrivileges=yes`).
The context check prevents accidental use; login1 and polkit decide access.

Call `request_bootloader(confirm=…, cancelled=…)` off the UI thread. Supply
a fresh `threading.Event` and a callback that asks for **explicit final
confirmation** of this restart. Warn that work may be lost, an ordinary
restart is possible and a failed request can affect the next restart.
Return `True` only for an affirmative response. Dismissal must decline.
Set the event to cancel during preflight. Cancellation ends at the last
check before `SetRebootParameter("bootloader")`; never promise cancellation
once dispatch starts.

The backend requires both capability replies to be `yes`, checks shutdown,
sleep, blocking inhibitors and competing boot choices, then repeats the
checks after confirmation. It refuses even an existing `bootloader`
parameter. After the setter it checks again and requires exact readback
before ordinary noninteractive `Reboot(false)`. Logind handles delay locks.

## Interpreting a result

- `busy`, `cancelled`, `blocked` and `unavailable` stop before the setter.
- `setter-refused` and `setter-uncertain` stop before requesting reboot.
  `stopped` means the setter succeeded but revalidation failed.
- `reboot-refused` means an explicit refusal. `reboot-uncertain` means
  acceptance could not be determined. Never retry automatically.
- `accepted` means login1 acknowledged the request. The selection is the
  last pre-reboot readback. The service may exit before it receives a reply.

After a failed dispatch, `selection` reports a fresh snapshot. `empty`
means no parameter was visible at that instant. `bootloader` or `other`
means a parameter remains pending; `unknown` means it could not be checked.
Warn about a possible later restart to that destination. A lost reply can
precede a late write, even after an empty snapshot.

**There is no atomic reservation, conditional write or owner-aware clear.**
Another caller can race the last read, change the parameter before shutdown
or select the same value. The process lock only prevents local reentry.
The backend never clears a selection. Do not activate this path where
exclusive ownership or guaranteed rollback is required.

Systemd can [fall back to ordinary restart](https://github.com/systemd/systemd/blob/v257.7/src/shutdown/shutdown.c#L652-L669)
if parameterized restart returns. Neither API acceptance nor a kernel
restart command proves entry into Fastboot.
