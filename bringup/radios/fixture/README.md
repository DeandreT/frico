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

## Check discovery from the graphical session

To separate Steam startup from connection setup, start with the
[offline graphical seat](../../full/virtual-seat.md) and its
[headless setup controls](../../full/seat-memory.md). Use the temporary
profile, an empty home, the Phoenix radio layer and no external NIC.
Keep the following changes in the disposable guest only.

1. For the graphical Wi-Fi guest (including automatic B), set `REPO` to
   the absolute checkout path. Replace the virtual seat's `for m ...; do`
   header with the following. Keep its dependency expansion, deduplication
   and `/guest-start` loading loop.

   ```bash
   mapfile -t wifi <"$REPO/bringup/radios/fixture/wifi-drivers"
   for m in virtio_gpu virtio_input uinput uhid evdev xhci_pci usb_storage sd_mod \
            hid_generic usbhid btrfs ext4 overlay zram lz4 ipv6 loop dm_mod \
            ccm cmac gcm "${wifi[@]}"; do
   ```

   Python assemblers should replace the single `mac80211_hwsim` entry
   with `*(repo / "bringup/radios/fixture/wifi-drivers").read_text().split()`
   in the module list. This shares the console guest's Wi-Fi selection.
   On Debian `6.12.117+deb13-arm64`, check that `/early/af_alg.ko` loads
   once before both `algif_hash.ko` and `algif_skcipher.ko`. The guest's
   iwd also checks for DES at startup. Resolve `des_generic` through
   `modprobe` so `libdes.ko` loads before `des_generic.ko`, then load
   `mac80211_hwsim.ko` before `/init`. All must come from the same
   guest kernel tree. Append `wifi.phase=seat` to the guest command
   line. Keep the normal graphical login. Omit the console station and
   probe units, their scripts and the Wi-Fi fixture's `/init`.
2. In the guest copy of `frico-pico4-persist.service`, clear the UFS
   condition and replace its start command with a helper gated on QEMU
   `linux,dummy-virt`, `wifi.phase=seat` and the loaded hwsim module.
   Mount a tmpfs at `/var/mnt/vendor/persist`, write only
   `Intf0MacAddress=025000001234` to `wlan_mac.bin` and remount it read-only.
   Retain the board address helper and NetworkManager policy.
3. Install [ap](ap) as `/usr/libexec/ap` and [wifi-ap.service](wifi-ap.service)
   in the guest. Add `Wants=wifi-ap.service` and `After=wifi-ap.service`
   to the `[Unit]` section of a NetworkManager drop-in. Confirm the lab
   namespace has an AP advertising `FricoLab`. For the combined automatic
   station watcher, also install the [partial evidence copy](checkpoint/README.md).
4. Confirm that the active local `seat0` session belongs to `steamos`.
   Sample permissions and cached discovery in the Steam user service
   before launch, for example with a guest-only `ExecCondition` helper
   that exits successfully after recording the observations:

   ```bash
   nmcli -t general permissions |
       grep -E '^org\.freedesktop\.NetworkManager\.(wifi\.scan|network-control|settings\.modify\.system):'
   nmcli -t -f SSID device wifi list ifname wlan0 --rescan no |
       grep -Fx FricoLab
   ```

   Record whether each permission is `yes`. Check for a pre-existing
   wireless profile, associated link or AP lease before attributing any
   later connection to Steam. Do not request a scan or a connection.
5. Sample `nmcli -t -f GENERAL.STATE device show wlan0`, the cached
   `SSID,SECURITY` list with `--rescan no`, `iw dev wlan0 link` and the
   presence of a lease in `/run/lab.leases` at startup and at handback.
   Distinguish a disconnected station with a cached WPA2 AP from an
   unavailable station. Check the supplicant separately; a running AP
   does not establish continued station availability.

These observations establish what the graphical user can discover through
NetworkManager. A visible Steam network list requires separate evidence
from the client. Check the stop command, unit result, exit status, helper
drainage, unmounts and reboot independently.
