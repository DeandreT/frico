// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

const DT: &str = "firmware/devicetree/base";
const RGB: &str = "soc@0/cci@ac4f000/i2c-bus@0/camera@1a";
const WIFI: &str = "soc@0/pcie@1c00000/pcie@0/wifi@0";
const BT: &str = "soc@0/geniqup@9c0000/serial@998000/bluetooth";
const SECRET: &str = "synthetic-private-sentinel";
const QCA_PCI: &str = "0000:01:00.0";
const FIXTURE_DIRS: &[&str] = &[
    "bus/platform/devices",
    "bus/i2c/devices",
    "bus/pci/devices",
    "bus/serial/devices",
    "class/video4linux",
    "class/sound",
    "class/ieee80211",
    "class/net",
    "class/bluetooth",
];

struct Snapshot(TempDir);

impl Snapshot {
    fn new() -> Self {
        let snapshot = Self(tempdir().unwrap());
        for dir in FIXTURE_DIRS {
            snapshot.mkdir(dir);
        }
        snapshot.write(&format!("{DT}/compatible"), b"pico,phoenix\0qcom,sm8250\0");
        snapshot
    }

    fn root(&self) -> &Path {
        self.0.path()
    }

    fn path(&self, rel: &str) -> std::path::PathBuf {
        self.root().join("sys").join(rel)
    }

    fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.path(rel)).unwrap();
    }

    fn write(&self, rel: &str, value: &[u8]) {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, value).unwrap();
    }

    fn link(&self, at: &str, relative_target: &str) {
        let path = self.path(at);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(relative_target, path).unwrap();
    }

    fn device(&self, bus: &str, name: &str, of: &str, compatible: &[u8], driver: &str) {
        self.write(&format!("{DT}/{of}/compatible"), compatible);
        self.mkdir(&format!("bus/{bus}/drivers/{driver}"));
        self.link(
            &format!("devices/{name}/of_node"),
            &format!("../../{DT}/{of}"),
        );
        self.link(
            &format!("devices/{name}/subsystem"),
            &format!("../../bus/{bus}"),
        );
        self.link(
            &format!("devices/{name}/driver"),
            &format!("../../bus/{bus}/drivers/{driver}"),
        );
        self.link(
            &format!("bus/{bus}/devices/{name}"),
            &format!("../../../devices/{name}"),
        );
    }

    fn class(&self, class: &str, name: &str, parent: &str) {
        self.link(&format!("devices/{parent}/{name}/device"), "..");
        self.link(
            &format!("class/{class}/{name}"),
            &format!("../../devices/{parent}/{name}"),
        );
    }

    fn phy(&self, pci: &str, phy: &str) {
        let path = format!("devices/{pci}/ieee80211/{phy}");
        self.link(&format!("{path}/device"), "../..");
        self.link(&format!("class/ieee80211/{phy}"), &format!("../../{path}"));
    }

    fn net(&self, pci: &str, name: &str, phy_link: Option<&str>) {
        let path = format!("devices/{pci}/net/{name}");
        self.link(&format!("{path}/device"), "../..");
        if let Some(phy) = phy_link {
            self.link(&format!("{path}/phy80211"), phy);
        }
        self.link(&format!("class/net/{name}"), &format!("../../{path}"));
    }

    fn full() -> Self {
        let root = Self::new();
        for slot in 0..4_u32 {
            let name = format!("camera-{slot}");
            root.device(
                "platform",
                &name,
                &name,
                b"pico,phoenix-ov7251\0",
                "pico4-ov7251",
            );
            root.write(
                &format!("{DT}/{name}/pico,camera-slot"),
                &slot.to_be_bytes(),
            );
            root.class("video4linux", &format!("v4l-subdev{}", slot + 4), &name);
        }
        root.device(
            "i2c",
            "2-001a",
            RGB,
            b"pico,phoenix-imx471\0",
            "pico4-imx471",
        );
        root.class("video4linux", "v4l-subdev22", "2-001a");
        root.device(
            "platform",
            "sound",
            "sound",
            b"qcom,sm8250-sndcard\0",
            "snd-sm8250",
        );
        root.write(&format!("{DT}/sound/model"), b"PICO4\0");
        root.class("sound", "card3", "sound");
        root.write("devices/sound/card3/id", b"PICO4\n");
        root.class("sound", "pcmC3D0p", "sound/card3");
        root.class("sound", "pcmC3D1c", "sound/card3");
        root.device("pci", QCA_PCI, WIFI, b"pci17cb,1101\0", "ath11k_pci");
        root.write(&format!("devices/{QCA_PCI}/vendor"), b"0x17cb\n");
        root.write(&format!("devices/{QCA_PCI}/device"), b"0x1101\n");
        root.phy(QCA_PCI, "phy2");
        root.net(QCA_PCI, SECRET, Some("../../ieee80211/phy2"));
        root.write(
            &format!("devices/{QCA_PCI}/net/{SECRET}/address"),
            SECRET.as_bytes(),
        );
        root.device(
            "serial",
            "serial0-0",
            BT,
            b"qcom,qca6390-bt\0",
            "hci_uart_qca",
        );
        root.class("bluetooth", "hci7", "serial0-0");
        root.write("devices/serial0-0/hci7/address", SECRET.as_bytes());
        root
    }
}

fn outcome(command: &mut Command, root: &Path, format: &str) -> Output {
    command.args(["--format", format, "hardware", "registration", "--root"]);
    command.arg(root).output().unwrap()
}

fn cli(root: &Path, format: &str) -> Output {
    let output = outcome(
        &mut Command::new(env!("CARGO_BIN_EXE_frico-rs")),
        root,
        format,
    );
    if let Some(arm64) = std::env::var_os("FRICO_REGISTRATION_ARM64_BIN") {
        let runner = std::env::var_os("FRICO_REGISTRATION_QEMU").expect("explicit QEMU wrapper");
        let guest = outcome(Command::new(runner).arg(arm64), root, format);
        assert_eq!(output.status.code(), guest.status.code());
        assert!(
            output.stdout == guest.stdout,
            "ARM64 and host reports differ"
        );
        assert!(
            output.stderr == guest.stderr,
            "ARM64 and host diagnostics differ"
        );
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!text.contains(SECRET));
    if root != Path::new("/") {
        assert!(!text.contains(root.to_str().unwrap()));
    }
    output
}

fn report(snapshot: &Snapshot) -> Value {
    let output = cli(snapshot.root(), "json");
    assert!(
        output.status.success(),
        "registration did not produce a report"
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn correlates_all_classes_without_publishing_dynamic_names_or_claiming_operation() {
    let snapshot = Snapshot::full();
    let value = report(&snapshot);
    for slot in 0..4 {
        assert_eq!(
            value["tracking_cameras"][slot],
            json!({"slot": slot, "evidence": "registered"})
        );
    }
    assert_eq!(value["rgb_camera"], "registered");
    assert_eq!(
        value["audio"],
        json!({"evidence":"registered","playback_registered":true,"capture_registered":true})
    );
    assert_eq!(
        value["wifi"],
        json!({"evidence":"registered","interface_count":1})
    );
    assert_eq!(value["bluetooth"], "registered");
    assert_eq!(value["physical_hardware_verified"], false);
    assert!(cli(snapshot.root(), "text").status.success());
}

#[test]
fn distinguishes_absence_disabled_and_incomplete_bindings() {
    let snapshot = Snapshot::full();
    fs::remove_dir_all(snapshot.path(&format!("{DT}/camera-0"))).unwrap();
    fs::remove_file(snapshot.path("bus/platform/devices/camera-0")).unwrap();
    fs::remove_file(snapshot.path("class/video4linux/v4l-subdev4")).unwrap();
    snapshot.write(&format!("{DT}/soc@0/cci@ac4f000/status"), b"disabled\0");
    fs::remove_file(snapshot.path("class/video4linux/v4l-subdev5")).unwrap();
    fs::remove_file(snapshot.path("devices/camera-2/driver")).unwrap();
    fs::remove_file(snapshot.path("class/sound/pcmC3D1c")).unwrap();
    fs::remove_file(snapshot.path(format!("class/net/{SECRET}").as_str())).unwrap();
    fs::remove_dir_all(snapshot.path("class/bluetooth")).unwrap();
    let value = report(&snapshot);
    assert_eq!(value["tracking_cameras"][0]["evidence"], "missing");
    assert_eq!(value["tracking_cameras"][1]["evidence"], "bound");
    assert_eq!(value["tracking_cameras"][2]["evidence"], "declared");
    assert_eq!(value["rgb_camera"], "disabled");
    assert_eq!(
        value["audio"],
        json!({"evidence":"bound","playback_registered":true,"capture_registered":false})
    );
    assert_eq!(
        value["wifi"],
        json!({"evidence":"bound","interface_count":0})
    );
    assert_eq!(value["bluetooth"], "unavailable");
}

#[test]
fn rejects_inconsistent_slots_driver_chip_and_class_ancestry() {
    let snapshot = Snapshot::full();
    snapshot.write(
        &format!("{DT}/camera-1/pico,camera-slot"),
        &0_u32.to_be_bytes(),
    );
    snapshot.mkdir("bus/platform/drivers/wrong-camera");
    fs::remove_file(snapshot.path("devices/camera-2/driver")).unwrap();
    snapshot.link(
        "devices/camera-2/driver",
        "../../bus/platform/drivers/wrong-camera",
    );
    fs::remove_file(snapshot.path("devices/2-001a/subsystem")).unwrap();
    snapshot.link("devices/2-001a/subsystem", "../../bus/platform");
    fs::remove_file(snapshot.path("devices/sound/card3/pcmC3D1c/device")).unwrap();
    snapshot.link("devices/sound/card3/pcmC3D1c/device", "../../..");
    snapshot.write("devices/0000:01:00.0/device", b"0x1103\n");
    fs::remove_file(snapshot.path("devices/serial0-0/hci7/device")).unwrap();
    snapshot.link("devices/serial0-0/hci7/device", "../../sound");
    snapshot.class("video4linux", "video0", "camera-3");
    fs::remove_file(snapshot.path("class/video4linux/v4l-subdev7")).unwrap();
    let value = report(&snapshot);
    assert_eq!(value["tracking_cameras"][0]["evidence"], "ambiguous");
    assert_eq!(value["tracking_cameras"][1]["evidence"], "mismatch");
    assert_eq!(value["tracking_cameras"][2]["evidence"], "mismatch");
    assert_eq!(value["tracking_cameras"][3]["evidence"], "bound");
    assert_eq!(value["rgb_camera"], "mismatch");
    assert_eq!(value["audio"]["evidence"], "mismatch");
    assert_eq!(value["wifi"]["evidence"], "mismatch");
    assert_eq!(value["bluetooth"], "bound");
}

#[test]
fn refuses_absolute_escaping_and_looping_links_without_reading_targets() {
    let snapshot = Snapshot::full();
    let outside = tempdir().unwrap();
    fs::write(outside.path().join("compatible"), SECRET).unwrap();
    fs::remove_file(snapshot.path("devices/camera-0/of_node")).unwrap();
    snapshot.link("devices/camera-0/of_node", outside.path().to_str().unwrap());
    fs::remove_file(snapshot.path("devices/serial0-0/hci7/device")).unwrap();
    snapshot.link("devices/serial0-0/hci7/device", "device");
    let phy_device = format!("devices/{QCA_PCI}/ieee80211/phy2/device");
    fs::remove_file(snapshot.path(&phy_device)).unwrap();
    snapshot.link(&phy_device, "../../../../../");
    let value = report(&snapshot);
    assert_eq!(value["tracking_cameras"][0]["evidence"], "unavailable");
    assert_eq!(value["bluetooth"], "unavailable");
    assert_eq!(value["wifi"]["evidence"], "unavailable");
}

#[test]
fn rejects_duplicate_registrations_and_does_not_mix_unrelated_devices() {
    let snapshot = Snapshot::full();
    snapshot.class("video4linux", "v4l-subdev55", "camera-1");
    snapshot.write("devices/sound/card3/id", SECRET.as_bytes());
    // Counterfeit labels on devices whose ancestry is not the pinned hardware.
    snapshot.class("sound", "card9", "unrelated");
    snapshot.write("devices/unrelated/card9/id", b"PICO4\n");
    snapshot.class("sound", "pcmC9D0p", "unrelated/card9");
    snapshot.class("sound", "pcmC9D1c", "unrelated/card9");
    snapshot.phy("unrelated", "phy9");
    snapshot.net("unrelated", "other-wlan", Some("../../ieee80211/phy9"));
    fs::remove_file(snapshot.path(&format!("class/net/{SECRET}"))).unwrap();
    snapshot.class("bluetooth", "hci9", "serial0-0");
    let value = report(&snapshot);
    assert_eq!(value["tracking_cameras"][1]["evidence"], "ambiguous");
    assert_eq!(
        value["audio"],
        json!({"evidence":"mismatch","playback_registered":false,"capture_registered":false})
    );
    assert_eq!(
        value["wifi"],
        json!({"evidence":"bound","interface_count":0})
    );
    assert_eq!(value["bluetooth"], "ambiguous");
}

#[test]
fn unavailable_capture_is_not_hidden_by_missing_playback() {
    let snapshot = Snapshot::full();
    fs::remove_file(snapshot.path("class/sound/pcmC3D0p")).unwrap();
    fs::remove_dir_all(snapshot.path("devices/sound/card3/pcmC3D1c")).unwrap();
    let value = report(&snapshot);
    assert_eq!(
        value["audio"],
        json!({"evidence":"unavailable","playback_registered":false,"capture_registered":false})
    );
}

#[test]
fn wifi_requires_matching_pci_and_phy_links_and_ignores_interface_names() {
    let snapshot = Snapshot::full();
    snapshot.net(QCA_PCI, "not-a-wireless-name", Some("../../ieee80211/phy2"));
    snapshot.net(QCA_PCI, "wired-name", None);
    snapshot.phy("unrelated", "phy9");
    snapshot.net("unrelated", "other-radio", Some("../../ieee80211/phy9"));
    assert_eq!(
        report(&snapshot)["wifi"],
        json!({"evidence":"registered","interface_count":2})
    );

    let wrong_phy = Snapshot::full();
    wrong_phy.phy("unrelated", "phy9");
    wrong_phy.net(QCA_PCI, "other", Some("../../../unrelated/ieee80211/phy9"));
    assert_eq!(
        report(&wrong_phy)["wifi"],
        json!({"evidence":"mismatch","interface_count":0})
    );

    let wrong_pci = Snapshot::full();
    let target = format!("../../../{QCA_PCI}/ieee80211/phy2");
    wrong_pci.net("unrelated", "other", Some(&target));
    assert_eq!(
        report(&wrong_pci)["wifi"],
        json!({"evidence":"mismatch","interface_count":0})
    );
}

#[test]
fn wifi_distinguishes_missing_dangling_unsafe_and_duplicate_net_links() {
    let snapshot = Snapshot::full();
    let net = format!("devices/{QCA_PCI}/net/{SECRET}");
    let wireless = format!("{net}/phy80211");
    fs::remove_file(snapshot.path(&wireless)).unwrap();
    assert_eq!(
        report(&snapshot)["wifi"],
        json!({"evidence":"bound","interface_count":0})
    );

    for target in ["../../ieee80211/nonexistent", "../../../../../", "phy80211"] {
        snapshot.link(&wireless, target);
        assert_eq!(
            report(&snapshot)["wifi"],
            json!({"evidence":"unavailable","interface_count":0})
        );
        fs::remove_file(snapshot.path(&wireless)).unwrap();
    }
    snapshot.link(&wireless, "../../ieee80211/phy2");
    fs::remove_file(snapshot.path(&format!("{net}/device"))).unwrap();
    assert_eq!(
        report(&snapshot)["wifi"],
        json!({"evidence":"unavailable","interface_count":0})
    );
    snapshot.link(&format!("{net}/device"), "../..");
    snapshot.link("class/net/duplicate", &format!("../../{net}"));
    assert_eq!(
        report(&snapshot)["wifi"],
        json!({"evidence":"ambiguous","interface_count":0})
    );
    fs::remove_dir_all(snapshot.path("class/net")).unwrap();
    assert_eq!(
        report(&snapshot)["wifi"],
        json!({"evidence":"unavailable","interface_count":0})
    );
}

#[test]
fn fails_closed_on_foreign_or_unavailable_roots_without_opening_device_nodes() {
    let snapshot = Snapshot::new();
    snapshot.write(&format!("{DT}/compatible"), b"linux,dummy-virt\0");
    let foreign = cli(snapshot.root(), "json");
    assert_eq!(foreign.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&foreign.stdout).unwrap()["stop_code"],
        "snapshot_board_unconfirmed"
    );
    let linked = tempdir().unwrap();
    symlink(snapshot.path(""), linked.path().join("sys")).unwrap();
    let linked = cli(linked.path(), "json");
    assert_eq!(linked.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&linked.stdout).unwrap()["stop_code"],
        "snapshot_sysfs_unavailable"
    );
    let bare = cli(Path::new("/"), "json");
    assert_eq!(bare.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&bare.stdout).unwrap()["stop_code"],
        "UNSAFE_PATH"
    );
}
