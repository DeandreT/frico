# PICO 4 probe and USB backup identity intake

`frico probe`, direct `run_read_only_probe()`, and USB `backup plan` and `backup
create` require a matching trusted `frico-rs`. Use the installed executable
at `<Python installation prefix>/bin/frico-rs` or set `FRICO_RS_BIN` to the
absolute path of the already-built executable. Pairing does not search `PATH`,
build, or download anything. The rule applies to `--usb` and `--serial`;
it does not add an identity requirement to `--from-export`.

The paired engine must accept the local ADB environment before each ADB
command. Python keeps the actual environment, selectors, and device paths
local, strips `ANDROID_SERIAL`, and sends only endpoint and port categories,
state labels, opaque row indexes, and comparison results. Rust decides target
selection, physical USB proof, and the final authorization recheck. Python
executes the same allowlisted commands in the same order, with the existing
per-command timeouts.

The empty identity request still checks compatibility before probe or USB
backup communicates with ADB. A missing, invalid, or incompatible pair fails
closed. Rust checks sanitized identity properties, then checks them again with
runtime architecture and device-tree evidence. Both checks must allow the
target before USB backup inventory. Neither policy adds command or descriptor
authority to the bridge.

A8110/Phoenix can identify a standard PICO 4 candidate. These identifiers
alone do not distinguish PICO 4 Pro or Enterprise editions. Check the physical
model when an experiment depends on the edition.
