// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Offline correlation of the pinned Phoenix DT, device bindings and Linux classes.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{Dir, FileType, OFlags, ResolveFlags, fstat};
use rustix::io::Errno;
use serde::Serialize;

use super::sysfs::{SysfsRead, open_sysfs_path, read_regular_attribute};
use crate::common::{FricoError, TextRender, open_confined_dir};

const DT: &str = "firmware/devicetree/base";
const MAX_ENTRIES: usize = 2048;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Offline snapshot directory containing a sys subtree.
    #[arg(long)]
    pub root: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Identity(u64, u64);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lookup {
    Missing,
    Unavailable,
}

type Found<T> = Result<T, Lookup>;

struct Tree<'a>(BorrowedFd<'a>);

impl Tree<'_> {
    fn open(&self, path: &str, flags: OFlags) -> Found<OwnedFd> {
        // kernfs uses relative links across sysfs class, bus, device and OF
        // trees. Never follow an absolute link or leave the supplied sys tree.
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV;
        // openat2 rejects I/O flags on O_PATH metadata-only descriptors.
        let flags = flags | OFlags::CLOEXEC;
        let flags = if flags.contains(OFlags::PATH) {
            flags
        } else {
            flags | OFlags::NONBLOCK
        };
        open_sysfs_path(self.0, path, flags, resolve).map_err(|error| match error {
            Errno::NOENT => Lookup::Missing,
            _ => Lookup::Unavailable,
        })
    }

    fn id(&self, path: &str) -> Found<Identity> {
        let fd = self.open(path, OFlags::PATH | OFlags::DIRECTORY)?;
        let stat = fstat(fd).map_err(|_| Lookup::Unavailable)?;
        Ok(Identity(stat.st_dev, stat.st_ino))
    }

    fn linked_id(&self, path: &str) -> Found<Identity> {
        match self.id(path) {
            Err(Lookup::Missing) => match self.open(path, OFlags::PATH | OFlags::NOFOLLOW) {
                Err(Lookup::Missing) => Err(Lookup::Missing),
                _ => Err(Lookup::Unavailable),
            },
            result => result,
        }
    }

    fn read(&self, path: &str) -> Found<Vec<u8>> {
        let flags = OFlags::NOFOLLOW;
        let kind = self.open(path, OFlags::PATH | flags)?;
        let stat = fstat(kind).map_err(|_| Lookup::Unavailable)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(Lookup::Unavailable);
        }
        let fd = self.open(path, OFlags::RDONLY | flags)?;
        match read_regular_attribute(fd.as_fd(), 4096) {
            SysfsRead::Bytes(bytes) => Ok(bytes),
            _ => Err(Lookup::Unavailable),
        }
    }

    fn entries(&self, path: &str) -> Found<Vec<String>> {
        let dir = self.open(path, OFlags::RDONLY | OFlags::DIRECTORY)?;
        let mut entries = Vec::new();
        for item in Dir::new(dir).map_err(|_| Lookup::Unavailable)? {
            let item = item.map_err(|_| Lookup::Unavailable)?;
            let name = item.file_name().to_str().map_err(|_| Lookup::Unavailable)?;
            if matches!(name, "." | "..") {
                continue;
            }
            if entries.len() == MAX_ENTRIES {
                return Err(Lookup::Unavailable);
            }
            entries.push(name.to_owned());
        }
        Ok(entries)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Evidence {
    Missing,
    Disabled,
    Declared,
    Bound,
    Registered,
    Mismatch,
    Ambiguous,
    Unavailable,
}

impl Evidence {
    fn label(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Disabled => "disabled",
            Self::Declared => "declared",
            Self::Bound => "bound",
            Self::Registered => "registered",
            Self::Mismatch => "mismatch",
            Self::Ambiguous => "ambiguous",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Serialize)]
struct Camera {
    slot: u8,
    evidence: Evidence,
}

#[derive(Serialize)]
struct Audio {
    evidence: Evidence,
    playback_registered: bool,
    capture_registered: bool,
}

#[derive(Serialize)]
struct Wifi {
    evidence: Evidence,
    interface_count: usize,
}

#[derive(Serialize)]
pub struct RegistrationReport {
    schema: &'static str,
    tracking_cameras: [Camera; 4],
    rgb_camera: Evidence,
    audio: Audio,
    wifi: Wifi,
    bluetooth: Evidence,
    physical_hardware_verified: bool,
}

impl TextRender for RegistrationReport {
    fn render_text(&self) -> String {
        let mut text = String::from("PICO 4 registration (offline snapshot)\n");
        for camera in &self.tracking_cameras {
            let _ = writeln!(
                text,
                "Tracking camera {}: {}",
                camera.slot,
                camera.evidence.label()
            );
        }
        let _ = writeln!(text, "RGB camera: {}", self.rgb_camera.label());
        let _ = writeln!(
            text,
            "Audio: {} (playback={}, capture={})",
            self.audio.evidence.label(),
            self.audio.playback_registered,
            self.audio.capture_registered,
        );
        let _ = writeln!(
            text,
            "Wi-Fi: {} (interfaces={})",
            self.wifi.evidence.label(),
            self.wifi.interface_count,
        );
        let _ = writeln!(text, "Bluetooth: {}", self.bluetooth.label());
        text.push_str("Physical operation was not verified.");
        text
    }

    fn exit_code(&self) -> u8 {
        0
    }
}

pub fn inspect(args: &Args) -> Result<RegistrationReport, FricoError> {
    // This command consumes only an offline root. Opening `sys` without
    // following a link or crossing a mount also rejects a bind-mounted host sysfs.
    let root = open_confined_dir(&args.root)?;
    let sys = Tree(root.as_fd())
        .open("sys", OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW)
        .map_err(|_| {
            FricoError::new(
                "snapshot_sysfs_unavailable",
                "An offline sys directory is required.",
            )
        })?;
    let tree = Tree(sys.as_fd());
    let board = tree.read(&format!("{DT}/compatible"));
    if board.as_deref() != Ok(b"pico,phoenix\0qcom,sm8250\0".as_slice()) {
        return Err(FricoError::new(
            "snapshot_board_unconfirmed",
            "The snapshot does not identify the pinned Phoenix device tree.",
        ));
    }

    let platform = Bus::read(&tree, "platform");
    let i2c = Bus::read(&tree, "i2c");
    let pci = Bus::read(&tree, "pci");
    let serial = Bus::read(&tree, "serial");
    let video = Class::read(&tree, "video4linux", |name| numbered(name, "v4l-subdev"));
    let sound = Class::read(&tree, "sound", |name| numbered(name, "card"));
    let phys = Class::read(&tree, "ieee80211", |name| numbered(name, "phy"));
    let hci = Class::read(&tree, "bluetooth", |name| numbered(name, "hci"));
    let slots = camera_slots(&tree);
    let tracking_cameras = std::array::from_fn(|slot| {
        let evidence = slots[slot]
            .and_then(|of| platform.binding(of, "pico4-ov7251"))
            .map_or_else(|state| state, |dev| one_class(&video, dev));
        Camera {
            slot: slot as u8,
            evidence,
        }
    });
    let rgb_camera = declaration(
        &tree,
        "soc@0/cci@ac4f000/i2c-bus@0/camera@1a",
        b"pico,phoenix-imx471",
    )
    .and_then(|of| i2c.binding(of, "pico4-imx471"))
    .map_or_else(|state| state, |dev| one_class(&video, dev));
    let audio = audio_registration(&tree, &platform, &sound);
    let wifi = wifi_registration(&tree, &pci, &phys);
    let bluetooth = declaration(
        &tree,
        "soc@0/geniqup@9c0000/serial@998000/bluetooth",
        b"qcom,qca6390-bt",
    )
    .and_then(|of| serial.binding(of, "hci_uart_qca"))
    .map_or_else(|state| state, |dev| one_class(&hci, dev));

    Ok(RegistrationReport {
        schema: "frico.rs.hardware.registration.v1",
        tracking_cameras,
        rgb_camera,
        audio,
        wifi,
        bluetooth,
        physical_hardware_verified: false,
    })
}

fn numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|number| {
        !number.is_empty()
            && number.len() <= 6
            && (number.len() == 1 || !number.starts_with('0'))
            && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn has_compatible(raw: &[u8], expected: &[u8]) -> bool {
    raw.strip_suffix(b"\0")
        .is_some_and(|tokens| tokens.split(|b| *b == 0).any(|token| token == expected))
}

fn lookup_state(error: Lookup) -> Evidence {
    match error {
        Lookup::Missing => Evidence::Missing,
        Lookup::Unavailable => Evidence::Unavailable,
    }
}

fn declaration(tree: &Tree<'_>, rel: &str, compatible: &[u8]) -> Result<Identity, Evidence> {
    let node = format!("{DT}/{rel}");
    let identity = tree.id(&node).map_err(lookup_state)?;
    let raw = tree
        .read(&format!("{node}/compatible"))
        .map_err(|_| Evidence::Unavailable)?;
    if !has_compatible(&raw, compatible) {
        return Err(Evidence::Mismatch);
    }
    let mut ancestor = Path::new(&node);
    while ancestor.starts_with(DT) {
        let path = format!("{}/status", ancestor.display());
        match tree.read(&path).as_deref() {
            Ok(b"ok\0" | b"okay\0") | Err(Lookup::Missing) => {}
            Ok(b"disabled\0" | b"reserved\0" | b"fail\0") => return Err(Evidence::Disabled),
            Ok(raw) if raw.starts_with(b"fail-") && raw.ends_with(b"\0") => {
                return Err(Evidence::Disabled);
            }
            _ => return Err(Evidence::Unavailable),
        }
        let Some(parent) = ancestor.parent() else {
            break;
        };
        ancestor = parent;
    }
    Ok(identity)
}

const TRACKING_COMPATIBLE: &[u8] = b"pico,phoenix-ov7251";

fn camera_slots(tree: &Tree<'_>) -> [Result<Identity, Evidence>; 4] {
    let mut result = std::array::from_fn(|slot| {
        let rel = format!("camera-{slot}");
        let node = format!("{DT}/{rel}");
        declaration(tree, &rel, TRACKING_COMPATIBLE).and_then(|id| {
            let slot_bytes = tree
                .read(&format!("{node}/pico,camera-slot"))
                .map_err(|_| Evidence::Unavailable)?;
            if slot_bytes == (slot as u32).to_be_bytes() {
                Ok(id)
            } else {
                Err(Evidence::Mismatch)
            }
        })
    });
    // Count alternate descriptions too; a second OV7251 claiming the same slot
    // makes that slot ambiguous even when the expected node itself looks valid.
    let Ok(nodes) = tree.entries(DT) else {
        return [Err(Evidence::Unavailable); 4];
    };
    let mut claims = [0_u16; 4];
    for node in nodes.into_iter().filter(|name| name.starts_with("camera-")) {
        let node = format!("{DT}/{node}");
        match tree.read(&format!("{node}/compatible")) {
            Ok(raw) if has_compatible(&raw, TRACKING_COMPATIBLE) => {}
            Ok(_) | Err(Lookup::Missing) => continue,
            Err(_) => return [Err(Evidence::Unavailable); 4],
        }
        if let Ok(bytes) = tree.read(&format!("{node}/pico,camera-slot"))
            && let Ok(bytes) = <[u8; 4]>::try_from(bytes)
            && let Some(claim) = claims.get_mut(u32::from_be_bytes(bytes) as usize)
        {
            *claim += 1;
        }
    }
    for (state, count) in result.iter_mut().zip(claims) {
        if count > 1 {
            *state = Err(Evidence::Ambiguous);
        }
    }
    result
}

struct Bus<'a> {
    tree: &'a Tree<'a>,
    name: &'static str,
    // Lookup failures are not dropped: they might be the expected device.
    devices: Found<Vec<(String, Identity)>>,
}

impl<'a> Bus<'a> {
    fn read(tree: &'a Tree<'a>, name: &'static str) -> Self {
        let base = format!("bus/{name}/devices");
        let devices = tree.entries(&base).and_then(|entries| {
            let mut devices = Vec::new();
            for entry in entries {
                let path = format!("{base}/{entry}");
                match tree.linked_id(&format!("{path}/of_node")) {
                    Ok(of) => devices.push((path, of)),
                    Err(Lookup::Missing) if tree.id(&path).is_ok() => {}
                    Err(_) => return Err(Lookup::Unavailable),
                }
            }
            Ok(devices)
        });
        Self {
            tree,
            name,
            devices,
        }
    }

    fn binding(&self, of: Identity, driver: &str) -> Result<&str, Evidence> {
        let devices = self.devices.as_ref().map_err(|_| Evidence::Unavailable)?;
        let mut matches = devices.iter().filter(|(_, node)| *node == of);
        let Some((path, _)) = matches.next() else {
            return Err(Evidence::Declared);
        };
        if matches.next().is_some() {
            return Err(Evidence::Ambiguous);
        }
        let attached_bus = self.tree.id(&format!("{path}/subsystem"));
        let expected_bus = self.tree.id(&format!("bus/{}", self.name));
        if attached_bus.is_err() || expected_bus.is_err() {
            return Err(Evidence::Unavailable);
        }
        if attached_bus != expected_bus {
            return Err(Evidence::Mismatch);
        }
        let bound = match self.tree.linked_id(&format!("{path}/driver")) {
            Ok(bound) => bound,
            Err(Lookup::Missing) => return Err(Evidence::Declared),
            Err(_) => return Err(Evidence::Unavailable),
        };
        match self.tree.id(&format!("bus/{}/drivers/{driver}", self.name)) {
            Ok(expected) if expected == bound => Ok(path),
            Ok(_) | Err(Lookup::Missing) => Err(Evidence::Mismatch),
            Err(_) => Err(Evidence::Unavailable),
        }
    }
}

struct Class<'a> {
    tree: &'a Tree<'a>,
    entries: Found<Vec<(String, Identity)>>,
}

impl<'a> Class<'a> {
    fn read(tree: &'a Tree<'a>, name: &str, filter: impl Fn(&str) -> bool) -> Self {
        let base = format!("class/{name}");
        let entries = tree.entries(&base).and_then(|names| {
            let mut entries = Vec::new();
            for name in names.into_iter().filter(|name| filter(name)) {
                let path = format!("{base}/{name}");
                match tree.linked_id(&format!("{path}/device")) {
                    Ok(parent) => entries.push((path, parent)),
                    Err(Lookup::Missing) if tree.id(&path).is_ok() => {}
                    Err(_) => return Err(Lookup::Unavailable),
                }
            }
            Ok(entries)
        });
        Self { tree, entries }
    }

    fn matching(&self, parent: &str) -> Result<impl Iterator<Item = &str>, Evidence> {
        let parent = self.tree.id(parent).map_err(|_| Evidence::Unavailable)?;
        let entries = match &self.entries {
            Ok(entries) => entries.as_slice(),
            Err(_) => return Err(Evidence::Unavailable),
        };
        Ok(entries
            .iter()
            .filter_map(move |(path, attached)| (*attached == parent).then_some(path.as_str())))
    }

    fn unique(&self, parent: &str) -> Result<&str, Evidence> {
        let mut found = self.matching(parent)?;
        let Some(path) = found.next() else {
            return Err(Evidence::Bound);
        };
        if found.next().is_some() {
            Err(Evidence::Ambiguous)
        } else {
            Ok(path)
        }
    }
}

fn one_class(class: &Class<'_>, device: &str) -> Evidence {
    class
        .unique(device)
        .map_or_else(|state| state, |_| Evidence::Registered)
}

fn audio_registration(tree: &Tree<'_>, platform: &Bus<'_>, sound: &Class<'_>) -> Audio {
    let mut playback_registered = false;
    let mut capture_registered = false;
    let mut inspect = || -> Result<Evidence, Evidence> {
        let of = declaration(tree, "sound", b"qcom,sm8250-sndcard")?;
        match tree.read(&format!("{DT}/sound/model")).as_deref() {
            Ok(b"PICO4\0") => {}
            Ok(_) => return Err(Evidence::Mismatch),
            Err(_) => return Err(Evidence::Unavailable),
        }
        let device = platform.binding(of, "snd-sm8250")?;
        let card = sound.unique(device)?;
        match tree.read(&format!("{card}/id")).as_deref() {
            Ok(b"PICO4\n" | b"PICO4") => {}
            Ok(_) => return Err(Evidence::Mismatch),
            Err(_) => return Err(Evidence::Unavailable),
        }
        let index = card
            .strip_prefix("class/sound/card")
            .ok_or(Evidence::Unavailable)?;
        let card_id = tree.id(card).map_err(|_| Evidence::Unavailable)?;
        let pcm = |suffix| {
            let path = format!("class/sound/pcmC{index}D{suffix}");
            match tree.linked_id(&path) {
                Err(Lookup::Missing) => Ok(false),
                Err(Lookup::Unavailable) => Err(Evidence::Unavailable),
                Ok(_) => match tree.id(&format!("{path}/device")) {
                    Ok(parent) if parent == card_id => Ok(true),
                    Ok(_) => Err(Evidence::Mismatch),
                    Err(_) => Err(Evidence::Unavailable),
                },
            }
        };
        // These are the pinned MultiMedia1 playback and MultiMedia2 capture PCM IDs.
        let playback = pcm("0p");
        let capture = pcm("1c");
        playback_registered = playback.as_ref() == Ok(&true);
        capture_registered = capture.as_ref() == Ok(&true);
        if (playback?, capture?) == (true, true) {
            Ok(Evidence::Registered)
        } else {
            Ok(Evidence::Bound)
        }
    };
    let evidence = inspect().unwrap_or_else(|state| state);
    Audio {
        evidence,
        playback_registered,
        capture_registered,
    }
}

fn wifi_registration(tree: &Tree<'_>, pci: &Bus<'_>, phys: &Class<'_>) -> Wifi {
    let mut interface_count = 0;
    let mut inspect = || -> Result<Evidence, Evidence> {
        let of = declaration(tree, "soc@0/pcie@1c00000/pcie@0/wifi@0", b"pci17cb,1101")?;
        let device = pci.binding(of, "ath11k_pci")?;
        let vendor = tree
            .read(&format!("{device}/vendor"))
            .map_err(|_| Evidence::Unavailable)?;
        let chip = tree
            .read(&format!("{device}/device"))
            .map_err(|_| Evidence::Unavailable)?;
        if vendor != b"0x17cb\n" || chip != b"0x1101\n" {
            return Err(Evidence::Mismatch);
        }
        let phy = phys.unique(device)?;
        interface_count = wifi_interfaces(tree, device, phy)?;
        if interface_count == 0 {
            Ok(Evidence::Bound)
        } else {
            Ok(Evidence::Registered)
        }
    };
    let evidence = inspect().unwrap_or_else(|state| state);
    Wifi {
        evidence,
        interface_count,
    }
}

fn wifi_interfaces(tree: &Tree<'_>, device: &str, phy: &str) -> Result<usize, Evidence> {
    let pci_id = tree.id(device).map_err(|_| Evidence::Unavailable)?;
    let phy_id = tree.id(phy).map_err(|_| Evidence::Unavailable)?;
    let mut interfaces = HashSet::new();
    for name in tree
        .entries("class/net")
        .map_err(|_| Evidence::Unavailable)?
    {
        let path = format!("class/net/{name}");
        let interface = tree.linked_id(&path).map_err(|_| Evidence::Unavailable)?;
        // mac80211 parents a netdev to wiphy_dev(), the PCI device for ath11k.
        // cfg80211 independently links the netdev's phy80211 to the wiphy.
        let parent = tree.linked_id(&format!("{path}/device"));
        let wireless = tree.linked_id(&format!("{path}/phy80211"));
        match (parent, wireless) {
            (Ok(parent), Ok(wireless)) if parent == pci_id && wireless == phy_id => {
                if !interfaces.insert(interface) {
                    return Err(Evidence::Ambiguous);
                }
            }
            (Ok(parent), Ok(wireless)) if parent == pci_id || wireless == phy_id => {
                return Err(Evidence::Mismatch);
            }
            (Err(Lookup::Missing), Ok(wireless)) if wireless == phy_id => {
                return Err(Evidence::Unavailable);
            }
            (Err(Lookup::Unavailable), _) | (_, Err(Lookup::Unavailable)) => {
                return Err(Evidence::Unavailable);
            }
            // A PCI-parent match without phy80211 could be a non-wireless netdev.
            _ => {}
        }
    }
    Ok(interfaces.len())
}
