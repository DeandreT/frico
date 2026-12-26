# Private Frame Wi-Fi guest

This fixture boots the Valve ARM64 Btrfs root read-only under QEMU TCG. A
separate, initially empty ext4 disk backs OverlayFS writes and `/home` across
two boots. It models the [persistent profile](../../full/STORAGE.md) without
using the installation image or touching a headset. The temporary streaming
profile discards its upper directory, including network profiles, at reboot.

Use the matching ARM64 kernel, modules with depmod indexes and static BusyBox
from the [virtual seat instructions](../../full/virtual-seat.md). The kernel
must include `mac80211_hwsim`. Use the stock `rootfs-A`, PICO board overlay
and [staged radio layer](../README.md). All paths should be absolute. Choose
a new directory under private working storage for `WORK`.

```bash
PYTHONPATH=src:native/src:system/src:vm:board python3 -B bringup/full/wifi_guest.py \
    --frame "$FRAME" --kernel "$KERNEL" --pico "$PICO" --radios "$RADIOS" \
    --work "$WORK"
```

Keep the initramfs, console logs and writable disk private. Delete the
disposable directory after reviewing the result. Never use this guest
initramfs, AP or station service in deployment. The runner only asks the host
module tools for file dependencies. QEMU has no NIC, host network backend,
port forwarding, shared folders or physical devices.

Inside the guest, a read-only synthetic persist mount supplies a test
`wlan_mac.bin` in place of UFS. The board helper, MAC service, NetworkManager
configuration and session authorization policies come from the real layers.
One simulated PHY stays with NetworkManager. The other goes to a private
network namespace running hostapd, dnsmasq and a single local HTTP resource.
The test passphrase is public fixture data. Frame's `softapmanager` cleans up
processes named `hostapd` across network namespaces. The fixture runs the
stock hostapd binary as `lab-ap` so this cleanup leaves the test AP running.

The station uses the stock `steamos` account in a PAM console session.
It exercises NetworkManager through `nmcli`, without a graphical Steam login.
On first boot a caller outside the session must receive an authentication
challenge or denial for system profile changes. The active seat must be
allowed to scan, control connections and save a system profile. The station
discovers `FricoLab`, joins with WPA2 and checks that the interface uses the
synthetic address after scanning. Both boots require a DHCP lease, the AP's
DNS server, resolution of `wifi.test` and the expected HTTP response.
The second boot must find a root-owned mode `0600` profile before testing
connectivity and reconnect without a connect command.
This test cannot establish QCA6390 probing, RF behavior, physical calibration,
Steam UI behavior, Internet access or account sign-in.
