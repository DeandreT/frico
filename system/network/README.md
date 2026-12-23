# PICO 4 (QCA6390) Network & Bluetooth Compatibility

Offline compatibility drop-in, pinned FOSS manifest, and isolated verification harness for Qualcomm **QCA6390** Wi-Fi 6 (`ath11k_pci`, PCI `17cb:1101`) and Bluetooth 5.1 (`hci_qca`, UART6 `serial@998000`) on ARM64 Steam Frame / Holo Core + `pico4-base`.

Original files in this directory are **MIT-licensed** ([LICENSE](../../LICENSE)). Referenced upstream packages and kernel artifacts retain their upstream licenses:
- [`overpressure/packages`](https://github.com/overpressure/packages/tree/a78867170d00cbc4cfc6854eb6968813da10eaf3) release `2026.12.6` (`pico4-base 2026.12.4-1`, `Unlicense`; `headsets/phoenix/steamos/packages.lock`)
- [`overpressure/linux`](https://github.com/overpressure/linux/releases/tag/phoenix/7.2-15) release `phoenix/7.2-15` (`GPL-2.0-only` kernel `.config`, `BSD-3-Clause`/`GPL-2.0-only` `sm8250-pico4-phoenix.dtb`)
- Valve/Collabora public FOSS packages (`networkmanager 1.52.1-1.1`, `steamos-customizations-deckard 20260823.1-2`, `iwd 3.10-1`, `bluez 5.79-1.3`, `systemd 257.7-2.2`) from [`holo-packages.steamos.cloud`](https://holo-packages.steamos.cloud/holo-core-aarch64-preview/mash-20251118.3/)

## Compatibility Findings & Opt-In Drop-In

1. **NetworkManager Wi-Fi backend (`wpa_supplicant` default vs. `iwd`):**
   - `steamos-customizations-deckard` (`/usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf`) leaves `wifi.backend=iwd` commented out, so pinned ARM64 `NetworkManager 1.52.1-1.1 --print-config` resolves `# wifi.backend=wpa_supplicant` and leaves `pico4-base`'s `50-pico4-wifi-autoconnect.conf` (`wifi.iwd.autoconnect=false`) and `/etc/iwd/main.conf` (`[DriverQuirks] DefaultInterface=ath11k_pci`) inert.
   - **Opt-in drop-in ([`45-frico-pico4-wifi-backend.conf`](overlay/etc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf)):** Sets `[device] wifi.backend=iwd` at priority `45` without replacing upstream files, auto-connecting anything, or weakening security/privacy (`ipv6.ip6-privacy=2`, `auth-polkit=true`, scan MAC randomization), while staying overridable by `steamos-manager`'s `/etc/NetworkManager/conf.d/99-valve-wifi-backend.conf`. Layer `system/network/overlay` **opt-in** only on targets that include `networkmanager` + `iwd` + `pico4-base`.
2. **Interface naming, Bluetooth & Kernel/DTB (`phoenix/7.2-15`):**
   - `10-pico4-wlan.link` wins `systemd.link(5)` precedence ahead of `80-iwd.link` and `99-default.link`, keeping `wlan0` and `MACAddressPolicy=none`.
   - `bluez 5.79-1.3` sets `Privacy=device`, `FastConnectable=true`, `KernelExperimental=15c0a148-c273-11ea-b3de-0242ac130004`, and defaults `UserspaceHID=true` (using `CONFIG_UHID=y` while `CONFIG_BT_HIDP` is unset).
   - `phoenix/7.2-15` enables `pci17cb,1101`, `qcom,qca6390-pmu`, and `qcom,qca6390-bt` in DTB with `CONFIG_ATH11K_PCI=y` and `CONFIG_BT_HCIUART_QCA=y` built-in (`=y`), requiring post-mount driver rebind plus owner-supplied firmware and persist MACs. Non-fatal gaps: `wireless-regdb` is absent from `packages.lock`; `CONFIG_KEY_DH_OPERATIONS`, `CONFIG_PKCS8_PRIVATE_KEY_PARSER`, `CONFIG_CRYPTO_USER`, `CONFIG_BT_HIDP`, `CONFIG_BT_BNEP`, and `CONFIG_CFG80211_WEXT` are unset.

## Pin Manifest & Offline Verification

[`network_pins.json`](network_pins.json) pins the minimal FOSS packages not already pinned in other repository manifests (`steamframe/manifests/`, `xr/driver/manifests/`, `target/`, `native/`), plus `packages.lock`.

```bash
# Audit the checked-in drop-in and inspect the minimal FOSS pin manifest (no external files)
python3 system/network/check_network.py audit-dropin
python3 system/network/check_network.py print-manifest --format text

# Run offline unit and fixture checks
python3 -m unittest discover -s system/network -v

# Exercise real ARM64 NetworkManager 1.52.1-1.1 --print-config in an isolated
# bwrap --unshare-all + qemu-aarch64 sandbox against separately staged FOSS packages
# (--pkg-dir is repeatable to combine a shared package directory with a delta directory)
python3 system/network/check_network.py verify-staged \
  --pkg-dir /path/to/network-delta-dir \
  --pkg-dir /path/to/shared-inputs-dir

FRICO_NETWORK_STAGED_DIR=/path/to/network-delta-dir:/path/to/shared-inputs-dir \
  python3 -m unittest discover -s system/network -v
```

## Limits

- **Verified offline:** Real ARM64 `NetworkManager 1.52.1-1.1 --print-config` loading/precedence inside a no-network, no-device, no-host-`/etc`, no-D-Bus sandbox (including upstream `wpa_supplicant` fallback, patched `iwd` activation, `99-valve-wifi-backend.conf` override, malformed-INI failure, and privacy/auth regression checks), `iwd`/`BlueZ`/`systemd.link` policy checks, and `phoenix/7.2-15` kernel `.config`/DTB QCA6390 enablement.
- **Not verified (requires physical PICO 4 hardware and owner-supplied vendor firmware):** Live QCA6390 firmware loading (`ath11k/QCA6390/hw2.0/{amss,m3,board}.bin`, `qca/{htbtfw20.tlv,htnv20.bin}`), live `ath11k_pci`/`hci_qca` rebind, live `NetworkManager`/`iwd`/`bluetoothd` daemons, RF regulatory behavior, Wi-Fi association/DHCP, or Bluetooth pairing/audio.
