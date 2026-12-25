// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, open};

use super::{Event, History, Peer, Sample, Side, State};
use crate::common::FricoError;

const MAX_INTERFACES: usize = 64;
const MAX_CHILDREN: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Port(String);

impl Port {
    pub(super) fn parse(text: &str) -> Result<Self, &'static str> {
        const ERROR: &str = "Expected a Linux USB device port name.";
        let (bus, branches) = text.split_once('-').ok_or(ERROR)?;
        if !decimal(bus, 999)
            || branches.split('.').count() > 7
            || !branches.split('.').all(|branch| decimal(branch, 255))
        {
            return Err(ERROR);
        }
        Ok(Self(text.into()))
    }

    fn interface(&self, name: &str) -> Option<(u8, u8)> {
        let (prefix, suffix) = name.split_once(':')?;
        if prefix != self.0 {
            return None;
        }
        let (configuration, interface) = suffix.split_once('.')?;
        Some((configuration.parse().ok()?, interface.parse().ok()?))
    }
}

fn decimal(text: &str, max: u16) -> bool {
    !text.starts_with('0')
        && text.len() <= 3
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && text.parse::<u16>().is_ok_and(|value| value <= max)
}

struct Location {
    port: Port,
    device: PathBuf,
    event_path: Vec<u8>,
}

impl Location {
    fn new(root: &Path, port: Port, device: PathBuf) -> Option<Self> {
        // USB bus entries are symlinks; DEVPATH always uses the real /devices tree.
        let relative = device.strip_prefix(root.join("devices")).ok()?;
        if device.file_name() != Some(OsStr::new(&port.0)) {
            return None;
        }
        let mut event_path = b"/devices/".to_vec();
        event_path.extend_from_slice(relative.as_os_str().as_encoded_bytes());
        if event_path.len() > 1024 {
            return None;
        }
        Some(Self {
            port,
            device,
            event_path,
        })
    }

    fn scope(&self, path: &[u8]) -> Option<bool> {
        let remainder = path.strip_prefix(self.event_path.as_slice())?;
        if remainder.is_empty() {
            return Some(false);
        }
        let child = std::str::from_utf8(remainder.strip_prefix(b"/")?).ok()?;
        self.port.interface(child).map(|_| true)
    }

    fn sample(&self) -> Sample {
        let node = match fs::symlink_metadata(&self.device) {
            Ok(node) if node.is_dir() => node,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Sample::Absent,
            _ => return Sample::Unreadable,
        };
        let state = self
            .read_interfaces(&node)
            .unwrap_or(State::IncompleteOrUnreadable);
        Sample::Attached(node.ino(), state)
    }

    fn read_interfaces(&self, original: &Metadata) -> Option<State> {
        let config = active_config(&self.device)?;
        let mut found = [false; 256];
        let mut count = 0;
        let mut adb = false;
        let mut fastboot = false;
        for (index, child) in fs::read_dir(&self.device).ok()?.enumerate() {
            if index >= MAX_CHILDREN {
                return None;
            }
            let child = child.ok()?;
            let file_name = child.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if !name
                .strip_prefix(&self.port.0)
                .is_some_and(|suffix| suffix.starts_with(':'))
            {
                continue;
            }
            let (configuration, interface) = self.port.interface(name)?;
            if configuration != config.0
                || found[usize::from(interface)]
                || !child.file_type().ok()?.is_dir()
            {
                return None;
            }
            found[usize::from(interface)] = true;
            count += 1;
            if count > config.1 {
                return None;
            }
            let path = child.path();
            let class = byte_attr(&path, "bInterfaceClass", 16)?;
            let subclass = byte_attr(&path, "bInterfaceSubClass", 16)?;
            let protocol = byte_attr(&path, "bInterfaceProtocol", 16)?;
            if (class, subclass) == (0xff, 0x42) {
                adb |= protocol == 0x01;
                fastboot |= protocol == 0x03;
            }
        }
        if count != config.1
            || active_config(&self.device) != Some(config)
            || fs::symlink_metadata(&self.device).ok()?.ino() != original.ino()
        {
            return None;
        }
        Some(match (adb, fastboot) {
            (true, true) => State::AdbAndFastboot,
            (true, false) => State::Adb,
            (false, true) => State::Fastboot,
            (false, false) => State::OtherInterface,
        })
    }
}

fn active_config(device: &Path) -> Option<(u8, usize)> {
    let configuration = byte_attr(device, "bConfigurationValue", 10)?;
    let interfaces = usize::from(byte_attr(device, "bNumInterfaces", 10)?);
    (1..=MAX_INTERFACES)
        .contains(&interfaces)
        .then_some((configuration, interfaces))
}

fn byte_attr(parent: &Path, name: &str, radix: u32) -> Option<u8> {
    let path = parent.join(name);
    if !fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let fd = open(
        &path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .ok()?;
    let mut bytes = [0; 17];
    let mut len = 0;
    let mut file = File::from(fd);
    while len < bytes.len() {
        let size = file.read(&mut bytes[len..]).ok()?;
        if size == 0 {
            let text = std::str::from_utf8(&bytes[..len]).ok()?.trim_ascii();
            if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            return u8::from_str_radix(text, radix).ok();
        }
        len += size;
    }
    None
}

struct PeerLink {
    original_port: PathBuf,
    peer_port: PathBuf,
    location: Location,
}

impl PeerLink {
    fn intact(&self) -> bool {
        link_matches(&self.original_port.join("peer"), &self.peer_port)
            && link_matches(&self.peer_port.join("peer"), &self.original_port)
    }
}

fn link_matches(link: &Path, expected: &Path) -> bool {
    link.is_symlink() && link.canonicalize().is_ok_and(|actual| actual == expected)
}

fn port_topology(port_node: &Path) -> Option<(Port, &Path)> {
    // usbcore parents the port under the hub interface, not the hub itself.
    let (hub_name, index) = port_node.file_name()?.to_str()?.rsplit_once("-port")?;
    let hub_interface = port_node.parent()?;
    let hub = hub_interface.parent()?;
    if hub.file_name()?.to_str()? != hub_name || !decimal(index, 255) {
        return None;
    }
    let interface = hub_interface.file_name()?.to_str()?;
    let port = if let Some(bus) = hub_name.strip_prefix("usb") {
        // The root-hub interface is named <bus>-0:<configuration>.<interface>.
        let (prefix, suffix) = interface.split_once(':')?;
        if prefix != format!("{bus}-0") {
            return None;
        }
        let (configuration, number) = suffix.split_once('.')?;
        configuration.parse::<u8>().ok()?;
        number.parse::<u8>().ok()?;
        Port::parse(&format!("{bus}-{index}")).ok()?
    } else {
        Port::parse(hub_name).ok()?.interface(interface)?;
        Port::parse(&format!("{hub_name}.{index}")).ok()?
    };
    Some((port, hub))
}

fn find_peer(root: &Path, location: &Location) -> Result<PeerLink, Peer> {
    let port = location.device.join("port");
    if !port.is_symlink() {
        return Err(Peer::Unverified);
    }
    let original_port = port.canonicalize().map_err(|_| Peer::Unverified)?;
    let (port_name, hub) = port_topology(&original_port).ok_or(Peer::Unverified)?;
    if port_name != location.port
        || location.device.parent() != Some(hub)
        || !link_matches(&original_port.join("device"), &location.device)
    {
        return Err(Peer::Unverified);
    }
    let link = original_port.join("peer");
    match fs::symlink_metadata(&link) {
        Ok(node) if node.is_symlink() => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(Peer::NotFound),
        _ => return Err(Peer::Unverified),
    }
    let peer_port = link.canonicalize().map_err(|_| Peer::Unverified)?;
    let (peer_name, hub) = port_topology(&peer_port).ok_or(Peer::Unverified)?;
    if peer_name.0.split_once('-').map(|(bus, _)| bus)
        == location.port.0.split_once('-').map(|(bus, _)| bus)
    {
        return Err(Peer::Unverified);
    }
    let peer_device = hub.join(&peer_name.0);
    let location = Location::new(root, peer_name, peer_device).ok_or(Peer::Unverified)?;
    let peer = PeerLink {
        original_port,
        peer_port,
        location,
    };
    if !peer.intact() {
        return Err(Peer::Unverified);
    }
    Ok(peer)
}

pub(super) struct Connector {
    primary: Location,
    companion: Option<PeerLink>,
    pub(super) peer: Peer,
}

impl Connector {
    pub(super) fn find(root: &Path, port: &Port) -> Result<Self, FricoError> {
        let unavailable = || {
            FricoError::new(
                "USB_PORT_UNAVAILABLE",
                "The explicit port could not be resolved in the Linux USB device tree.",
            )
        };
        let entry = root.join("bus/usb/devices").join(&port.0);
        if !entry.is_symlink() {
            return Err(unavailable());
        }
        let device = entry.canonicalize().map_err(|_| unavailable())?;
        let primary = Location::new(root, port.clone(), device).ok_or_else(unavailable)?;
        let (companion, peer) = match find_peer(root, &primary) {
            Ok(link) => (Some(link), Peer::Confirmed),
            Err(peer) => (None, peer),
        };
        Ok(Self {
            primary,
            companion,
            peer,
        })
    }

    pub(super) fn sample(&mut self, side: Side) -> Sample {
        match side {
            Side::SamePort => self.primary.sample(),
            Side::ConfirmedPeer => match self.companion.as_ref() {
                Some(peer) if peer.intact() => peer.location.sample(),
                _ => {
                    self.companion = None;
                    self.peer = Peer::Lost;
                    Sample::Unreadable
                }
            },
        }
    }

    pub(super) fn event_scope(&self, path: &[u8]) -> Option<(Side, bool)> {
        self.primary
            .scope(path)
            .map(|interface| (Side::SamePort, interface))
            .or_else(|| {
                self.companion
                    .as_ref()?
                    .location
                    .scope(path)
                    .map(|interface| (Side::ConfirmedPeer, interface))
            })
    }

    pub(super) fn apply_event(&mut self, history: &mut History, event: Event) {
        if matches!(
            event,
            Event::Add(Side::ConfirmedPeer) | Event::Remove(Side::ConfirmedPeer)
        ) && !self.companion.as_ref().is_some_and(PeerLink::intact)
        {
            self.companion = None;
            self.peer = Peer::Lost;
            history.sample(Side::ConfirmedPeer, Sample::Unreadable);
        } else {
            history.event(event);
        }
    }

    pub(super) fn reconcile(&mut self, history: &mut History) {
        history.sample(Side::SamePort, self.sample(Side::SamePort));
        if self.companion.is_some() {
            history.sample(Side::ConfirmedPeer, self.sample(Side::ConfirmedPeer));
        }
    }
}
