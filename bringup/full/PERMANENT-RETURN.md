# Confirmed early return on permanent Phoenix installations

Only for a separately selected permanent Linux boot. Never temporarily boot
this profile over Android-selected storage. A guarded specification alone
cannot tell PID 1 which boot image the loader will select next.

Use the [static loader build](README.md#prepare) in a separate target
directory with `--features permanent-return`. Pair it with `pack.py
--permanent-return` on a verified guarded Btrfs repack (`--state-spec`,
`--state-spec-sha256`, `--cv-kernel`). The binary marker and archive
`permanent-return.spec` must agree. Leave out trial features, display
tests and root-status layers. No storage provisioning or installation
is part of this option.

PID 1 takes one initial sample after starting battery monitoring and
attempting cooling discovery, before opening storage. There is no startup
countdown. Only Volume Down already held alone enters the sequence:

1. Hold Down for at least 800 ms after sampling. Release on cyan.
2. Keep all keys released for 300 ms. Wait for magenta.
3. Press Up and hold for at least 800 ms. Release on white.
4. Leave all keys released for 300 ms. The prompt clears.

Power cancels. Complete the sequence within 12 seconds. Missing providers,
charger mode, invalid input or LED failure leave normal startup in place.
After confirmation PID 1 retires cooling and battery monitoring in handoff
order, including the final battery check. A failed final check of input or
bootloader support, or a returned `RESTART2("bootloader")`, goes to the
existing terminal power-off path. No second request follows.

On [Phoenix 7.2-15](https://github.com/overpressure/linux/tree/dc26a086d9744a3fbc6f0adedd0927ea4422a67f)
`gpio-keys` samples Down on open; `pm8941-pwrkey` seeds Up and Power at
probe. Separate evdev clients preserve queued transitions across state
queries. The PM8150L `rgb:status` LED must have no active trigger.
PID 1 checks the RGB order and reads back each prompt, then sets brightness
to zero before handing off. The inherited hardware color cannot reliably
be reconstructed from the LPG driver's initial software state.

Disconnected controls cannot establish probe timing, physical key state,
visible colors or Fastboot arrival. A late provider can miss the checkpoint.
There is no handler in the graphical session or during a later storage hang.

## Optional early RTC observation

For a future permanent engineering build, add `observe-rtc` to the init's
Cargo features (`--features permanent-return,observe-rtc`). It implies
`permanent-return` and inherits its guarded state and trial/display exclusions.
Keep the same permanent packer arguments and any selected release epoch.
The regular permanent profile does not sample the RTC. Pair this option with
[Early RTC in Controls](../controllers/controls/README.md#optional-early-rtc-evidence).

After moving the runtime mounts and entering the verified root, before
executing systemd, PID 1 reads `name`, `hctosys` and `since_epoch` from
`/sys/class/rtc/rtc0` once. It brackets the counter and following realtime
read with `CLOCK_BOOTTIME`. The boot's tmpfs `/run/frico-rtc` contains only
`RTC1 rtc-pm8xxx H S B0 R B1` and a newline. H is the kernel boot selection
result (0 or 1); S is the unsigned 32-bit RTC reading in whole seconds;
B0, R and B1 are boot, realtime and boot milliseconds rounded down. On the
standard Phoenix PMIC configuration the driver adds zero offset. The name
check keeps only the driver token, discarding the parent device identifier.
Another driver yields `RTC1 unsupported`. Missing or invalid inputs and
publication errors leave the observation unavailable. There is no retry,
clock adjustment, service, persistent record or boot dependency.
