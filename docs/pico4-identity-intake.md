# PICO 4 probe and USB backup identity intake

`frico probe`, direct `run_read_only_probe()`, and USB `backup plan` and `backup
create` require a matching trusted `frico-rs`. Use the installed executable
at `<Python installation prefix>/bin/frico-rs` or set `FRICO_RS_BIN` to the
absolute path of the already-built executable. Pairing does not search `PATH`,
build, or download anything. The rule applies to `--usb` and `--serial`;
it does not add an identity requirement to `--from-export`.

After existing local argument checks, an empty-evidence Rust request checks
protocol support before any ADB command. A missing, invalid, or incompatible
pair fails closed. Python still enforces the local ADB and physical USB checks
and performs only the existing allowlisted reads. Rust first checks sanitized
identity properties, then checks them again with runtime architecture and
device-tree evidence. Both checks must allow the target before USB backup
inventory. The Rust request receives no serial selector, command, path, or
additional descriptor.

A8110/Phoenix can identify a standard PICO 4 candidate. These identifiers
alone do not distinguish PICO 4 Pro or Enterprise editions; physical edition
confirmation is still required.
