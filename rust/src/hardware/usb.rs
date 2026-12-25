// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Observe one Linux USB connector without opening a device or sending commands.

use std::fmt::Write as _;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType, bind, recvfrom, socket_with};
use serde::Serialize;

use crate::common::{FricoError, TextRender};

mod sysfs;
#[cfg(test)]
mod tests;

const SETTLE: Duration = Duration::from_millis(120);
const MAX_MESSAGES: usize = 16_384;
const MAX_OBSERVATIONS: usize = 64;

#[derive(Debug, Clone, clap::Args)]
pub struct Args {
    /// Locally known Linux USB device port name, e.g. 1-2.3 (no serial or path).
    #[arg(long, value_parser = sysfs::Port::parse)]
    port: sysfs::Port,
    /// Observation window in seconds (1–120).
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=120))]
    seconds: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Side {
    SamePort,
    ConfirmedPeer,
}

impl Side {
    fn index(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    NoAttachment,
    IncompleteOrUnreadable,
    OtherInterface,
    Adb,
    Fastboot,
    AdbAndFastboot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Peer {
    NotFound,
    Unverified,
    Confirmed,
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum End {
    Deadline,
    EventStreamIncomplete,
    ObservationLimit,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    NoTransitionObserved,
    NoAttachmentObservedAfterDeparture,
    TransitionObserved,
    ObservationIncomplete,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Observation {
    side: Side,
    state: State,
}

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    outcome: Outcome,
    end: End,
    peer: Peer,
    observations: Vec<Observation>,
}

impl TextRender for Report {
    fn render_text(&self) -> String {
        let mut text = format!(
            "USB observation: {:?}\nEnd: {:?}\nPeer: {:?}",
            self.outcome, self.end, self.peer
        );
        for entry in &self.observations {
            let _ = write!(text, "\n  {:?}: {:?}", entry.side, entry.state);
        }
        text
    }

    fn exit_code(&self) -> u8 {
        if self.outcome == Outcome::ObservationIncomplete {
            2
        } else {
            0
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Add(Side),
    Remove(Side),
    Resample,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sample {
    Absent,
    Unreadable,
    Attached(u64, State),
}

struct History {
    entries: Vec<Observation>,
    attached: [bool; 2],
    last: [State; 2],
    inode: [Option<u64>; 2],
    departed: bool,
    attached_after_departure: bool,
    transition: bool,
}

impl History {
    fn new(inode: u64) -> Self {
        Self {
            entries: vec![Observation {
                side: Side::SamePort,
                state: State::Adb,
            }],
            attached: [true, false],
            last: [State::Adb, State::NoAttachment],
            inode: [Some(inode), None],
            departed: false,
            attached_after_departure: false,
            transition: false,
        }
    }

    fn record(&mut self, side: Side, state: State) {
        if self.last[side.index()] != state && self.entries.len() < MAX_OBSERVATIONS {
            self.last[side.index()] = state;
            self.entries.push(Observation { side, state });
        }
    }

    fn detach(&mut self, side: Side) {
        let index = side.index();
        if self.attached[index] {
            self.transition = true;
            self.departed |= side == Side::SamePort;
        }
        self.attached[index] = false;
        self.inode[index] = None;
        self.record(side, State::NoAttachment);
    }

    fn attach(&mut self, side: Side, state: State) {
        self.transition |= !self.attached[side.index()]
            || !matches!(state, State::Adb | State::IncompleteOrUnreadable);
        self.attached[side.index()] = true;
        self.attached_after_departure |= self.departed;
        self.record(side, state);
    }

    fn event(&mut self, event: Event) {
        match event {
            Event::Add(side) if !self.attached[side.index()] => {
                // A short-lived attachment can be gone by the time sysfs settles.
                self.attach(side, State::IncompleteOrUnreadable);
            }
            Event::Remove(side) => self.detach(side),
            _ => {}
        }
    }

    fn sample(&mut self, side: Side, sample: Sample) {
        match sample {
            Sample::Absent => self.detach(side),
            Sample::Unreadable => self.record(side, State::IncompleteOrUnreadable),
            Sample::Attached(inode, state) => {
                let index = side.index();
                if self.inode[index].is_some_and(|previous| previous != inode) {
                    self.detach(side);
                }
                self.inode[index] = Some(inode);
                self.attach(side, state);
            }
        }
    }

    fn finish(self, mut end: End, peer: Peer) -> Report {
        if self.entries.len() >= MAX_OBSERVATIONS {
            end = End::ObservationLimit;
        }
        let outcome = if end != End::Deadline
            || peer == Peer::Lost
            || self.attached == [true, true]
            || self.last.contains(&State::IncompleteOrUnreadable)
            || (!self.transition && self.entries.len() > 1)
        {
            Outcome::ObservationIncomplete
        } else if self.departed && !self.attached_after_departure {
            Outcome::NoAttachmentObservedAfterDeparture
        } else if self.transition {
            Outcome::TransitionObserved
        } else {
            Outcome::NoTransitionObserved
        };
        Report {
            schema: "frico.usb-observation.v1",
            outcome,
            end,
            peer,
            observations: self.entries,
        }
    }
}

struct Uevents(OwnedFd);

impl Uevents {
    fn open() -> io::Result<Self> {
        // Kernel multicast group 1. This socket only receives local notifications.
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            Some(netlink::KOBJECT_UEVENT),
        )?;
        bind(&fd, &SocketAddrNetlink::new(0, 1))?;
        Ok(Self(fd))
    }

    fn wait(&self, duration: Duration) -> Result<bool, Errno> {
        let mut fds = [PollFd::new(&self.0, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: duration.as_secs() as i64,
            tv_nsec: duration.subsec_nanos().into(),
        };
        poll(&mut fds, Some(&timeout))?;
        let flags = fds[0].revents();
        if flags.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL) {
            return Err(Errno::IO);
        }
        Ok(flags.contains(PollFlags::IN))
    }

    fn receive(&self, buffer: &mut [u8]) -> Result<Option<usize>, Errno> {
        let (_, len, sender) = recvfrom(&self.0, &mut *buffer, RecvFlags::TRUNC)?;
        if !sender
            .and_then(|addr| SocketAddrNetlink::try_from(addr).ok())
            .is_some_and(|addr| addr.pid() == 0 && addr.groups() == 1)
        {
            return Ok(None);
        }
        if len == 0 || len > buffer.len() || buffer[len - 1] != 0 {
            return Err(Errno::MSGSIZE);
        }
        Ok(Some(len))
    }
}

fn event_from_packet(packet: &[u8], connector: &sysfs::Connector) -> Result<Option<Event>, ()> {
    let mut fields = packet.split(|byte| *byte == 0);
    let Some(header) = fields.next() else {
        return Ok(None);
    };
    let Some(separator) = header.iter().position(|byte| *byte == b'@') else {
        return Err(());
    };
    let action = &header[..separator];
    let path = &header[separator + 1..];
    let Some((side, interface)) = connector.event_scope(path) else {
        return Ok(None);
    };
    let kind = if interface {
        b"usb_interface".as_slice()
    } else {
        b"usb_device"
    };
    let mut subsystem = None;
    let mut devtype = None;
    let mut event_action = None;
    let mut event_path = None;
    for field in fields {
        for (key, slot) in [
            (b"SUBSYSTEM=".as_slice(), &mut subsystem),
            (b"DEVTYPE=", &mut devtype),
            (b"ACTION=", &mut event_action),
            (b"DEVPATH=", &mut event_path),
        ] {
            if let Some(value) = field.strip_prefix(key)
                && slot.replace(value).is_some()
            {
                return Err(());
            }
        }
    }
    if (subsystem, devtype, event_action, event_path)
        != (Some(b"usb"), Some(kind), Some(action), Some(path))
    {
        return Err(());
    }
    Ok(match (interface, action) {
        (false, b"add") => Some(Event::Add(side)),
        (false, b"remove") => Some(Event::Remove(side)),
        (_, b"add" | b"remove" | b"change" | b"bind" | b"unbind") => Some(Event::Resample),
        _ => None,
    })
}

fn run(root: &Path, args: &Args, ready: impl FnOnce()) -> Result<Report, FricoError> {
    let events = Uevents::open().map_err(|_| {
        FricoError::new(
            "USB_EVENTS_UNAVAILABLE",
            "Cannot subscribe to local kernel USB events.",
        )
    })?;
    let mut connector = sysfs::Connector::find(root, &args.port)?;
    let Sample::Attached(inode, State::Adb) = connector.sample(Side::SamePort) else {
        return Err(FricoError::new(
            "USB_ADB_BASELINE_REQUIRED",
            "A complete active configuration with ADB and without Fastboot is required at the explicit port.",
        ));
    };
    if connector.peer == Peer::Confirmed && connector.sample(Side::ConfirmedPeer) != Sample::Absent
    {
        return Err(FricoError::new(
            "USB_PEER_BASELINE_AMBIGUOUS",
            "The kernel-confirmed peer was occupied or unreadable at baseline.",
        ));
    }
    let mut history = History::new(inode);
    let deadline = Instant::now() + Duration::from_secs(args.seconds);
    let mut settle_at: Option<Instant> = None;
    let mut buffer = [0u8; 8192];
    let mut messages = 0;
    ready();
    let end = loop {
        let now = Instant::now();
        let wake_at = settle_at.map_or(deadline, |settle| deadline.min(settle));
        match events.wait(wake_at.saturating_duration_since(now)) {
            Ok(false) => {
                if Instant::now() >= deadline {
                    if settle_at.is_some_and(|settle| settle > deadline) {
                        break End::EventStreamIncomplete;
                    }
                    // The deadline also reconciles a quiet or lost topology link.
                    connector.reconcile(&mut history);
                    break End::Deadline;
                }
                if settle_at.is_some_and(|settle| Instant::now() >= settle) {
                    connector.reconcile(&mut history);
                    settle_at = None;
                }
            }
            Ok(true) => {
                if now >= deadline {
                    break End::EventStreamIncomplete;
                }
                messages += 1;
                if messages > MAX_MESSAGES {
                    break End::ObservationLimit;
                }
                let size = match events.receive(&mut buffer) {
                    Ok(Some(size)) => size,
                    Ok(None) | Err(Errno::INTR | Errno::AGAIN) => continue,
                    _ => break End::EventStreamIncomplete,
                };
                match event_from_packet(&buffer[..size], &connector) {
                    Ok(Some(event)) => {
                        connector.apply_event(&mut history, event);
                        settle_at = Some(Instant::now() + SETTLE);
                    }
                    Ok(None) => {}
                    Err(()) => break End::EventStreamIncomplete,
                }
            }
            Err(Errno::INTR) if now < deadline => continue,
            Err(_) => break End::EventStreamIncomplete,
        }
        if history.entries.len() >= MAX_OBSERVATIONS {
            break End::ObservationLimit;
        }
    };
    Ok(history.finish(end, connector.peer))
}

/// Exclusively observes the fixed Linux host sysfs tree; no caller-supplied root.
pub fn observe(args: &Args, ready: impl FnOnce()) -> Result<Report, FricoError> {
    run(Path::new("/sys"), args, ready)
}
