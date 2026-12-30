# Setup updater observation

Build root-status with `--features updater` and enable `--updater` alongside
`--installed-trial --display` in the matching `bringup/full/transfer.py` kit.
The requests require the guarded bootloader-return responder and are absent
from `display-test`. Neither request starts an updater or changes Steam.

`UPDATEBASE` follows systemd status, before the first login observation.
`UPDATER` runs once with the final observations, before any persistence or
return request. Both use strict endpoint checks. The host budgets are one
and four seconds respectively. There is no additional sampling interval.
Each valid reply is printed even if its sources are unavailable. As for
presentation history, transfer completion says nothing about marker coverage.

## Reading the evidence

- `update-base` describes the **existing** `bootstrap_log.txt` tail. This
  can include earlier boots and early activity in this boot. Neither the
  file's modification time nor local timestamps identify a boot. A rotated
  previous log would also lack boot identity.
- `updater.bootstrap` with `appended` covers whole lines added after that
  baseline to the same open file under the same home, with the last up to
  512 baseline bytes rechecked. This assumes ordinary append logging.
  `appeared` means absent initially and visible later; a file moved into
  place can contain older data. `changed` means continuity was lost.
  `absent` and `unavailable` provide no evidence. Each read scans at most
  the last 64 KiB in its range. A cut, split or malformed record sets
  `partial`. Local clock steps do not change the boundary.
- `updater.atomupd` and `updater.rauc` use one current-boot journal query
  for the two system units (root, last 128 records combined, 256 KiB,
  1.5 seconds plus 0.2 seconds kill grace). `tail` means usable rows,
  `empty` means no usable rows for that unit. A full window or rejected
  row marks both partial. A query failure leaves both unavailable.
  Log retention, filtering and verbosity still limit a clean read.
- Marker sets preserve failures alongside progress across retries. They
  describe reports, without ordering, attempt identity or proof of the
  cause of a setup dialog. No recognized markers means **unknown**.
  A metadata fetch is distinct from a bundle transfer. Slot lookup errors
  can occur when RAUC starts, before any install. Even an installation
  success cannot establish activation or the next boot.

The Frame launcher redirects output to a file. The bootstrap feed uses the
normal Steam log in the user's persistent home. The atomupd feed recognizes
the shipped `steamosatomupd/client.py` helper's stderr; several progress
messages require debug logging and may never appear. RAUC uses its
[installation events](https://github.com/rauc/rauc/blob/v1.14/src/install.c),
bundle announcements and boot selection diagnostics. The wrapper's time
sync wait is outside these feeds. Neither a generic status code nor the
presence of either service establishes a clock, network or slot failure.

## Wire format

`FRICO_UPDATEBASE_V1 <id> <history>` and
`FRICO_UPDATER_V1 <id> <bootstrap> <atomupd> <rauc>` carry only fixed
categories. A sampled field is `scope/partial/xxxxxxxx` with a boolean
partial bit and eight binary digits. From least significant bit up:

- Steam: check, manifest download, package download, downloaded, installing,
  updated, manifest load failure, download failure.
- atomupd: metadata request, response, fetch failure, rejection, installing,
  install failure. The remaining two bits are zero.
- RAUC: installing, installed, failed, rejected, bundle transfer start,
  slot A lookup error, slot B lookup error, boot state error.

`absent`, `changed` and `unavailable` stand alone. Journal fields share
the same query status. The guest returns no log text or wall times.
