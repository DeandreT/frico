// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use clap::Parser;
use tempfile::TempDir;

use super::sysfs::{Connector, Port};
use super::*;

const SAME: &str = "/devices/pci-test/controller/usb4/4-2/4-2.3";
const PEER: &str = "/devices/pci-test/controller/usb1/1-5";

struct Fixture {
    dir: TempDir,
    same_port: PathBuf,
    peer_port: PathBuf,
}

impl Fixture {
    fn new(peer: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let same_port = root.join("devices/pci-test/controller/usb4/4-2/4-2:2.1/4-2-port3");
        let peer_port = root.join("devices/pci-test/controller/usb1/1-0:1.0/usb1-port5");
        fs::create_dir_all(&same_port).unwrap();
        fs::create_dir_all(&peer_port).unwrap();
        fs::create_dir_all(root.join("bus/usb/devices")).unwrap();
        fs::create_dir(root.join(&SAME[1..])).unwrap();
        symlink(
            "../../../devices/pci-test/controller/usb4/4-2/4-2.3",
            root.join("bus/usb/devices/4-2.3"),
        )
        .unwrap();
        symlink("../4-2:2.1/4-2-port3", root.join(&SAME[1..]).join("port")).unwrap();
        symlink("../../4-2.3", same_port.join("device")).unwrap();
        if peer {
            symlink(&peer_port, same_port.join("peer")).unwrap();
            symlink(&same_port, peer_port.join("peer")).unwrap();
        }
        let fixture = Self {
            dir,
            same_port,
            peer_port,
        };
        fixture.interfaces(SAME, &[("FF", "42", "1"), ("06", "01", "01")]);
        fixture
    }

    fn path(&self, path: &str) -> PathBuf {
        self.dir.path().join(path.trim_start_matches('/'))
    }

    fn interfaces(&self, path: &str, rows: &[(&str, &str, &str)]) {
        let device = self.path(path);
        let port = device.file_name().unwrap().to_str().unwrap();
        fs::create_dir_all(&device).unwrap();
        fs::write(device.join("bConfigurationValue"), "1\n").unwrap();
        fs::write(device.join("bNumInterfaces"), format!("{:2}\n", rows.len())).unwrap();
        for (index, (class, subclass, protocol)) in rows.iter().enumerate() {
            // Interface numbers need not be contiguous.
            let iface = device.join(format!("{port}:1.{}", index * 2));
            fs::create_dir_all(&iface).unwrap();
            for (name, value) in [
                ("Class", class),
                ("SubClass", subclass),
                ("Protocol", protocol),
            ] {
                fs::write(
                    iface.join(format!("bInterface{name}")),
                    format!("{value}\n"),
                )
                .unwrap();
            }
        }
    }

    fn connector(&self) -> Connector {
        Connector::find(self.dir.path(), &Port::parse("4-2.3").unwrap()).unwrap()
    }

    fn started(&self) -> (Connector, History) {
        let mut connector = self.connector();
        let Sample::Attached(inode, State::Adb) = connector.sample(Side::SamePort) else {
            panic!("missing synthetic ADB baseline");
        };
        (connector, History::new(inode))
    }
}

fn packet(action: &str, path: &str, kind: &str) -> Vec<u8> {
    format!("{action}@{path}\0ACTION={action}\0DEVPATH={path}\0SUBSYSTEM=usb\0DEVTYPE={kind}\0")
        .into_bytes()
}

fn apply(connector: &mut Connector, history: &mut History, action: &str, path: &str) {
    let message = packet(action, path, "usb_device");
    let event = event_from_packet(&message, connector).unwrap().unwrap();
    connector.apply_event(history, event);
}

#[test]
fn port_and_event_scope_fail_closed() {
    for invalid in [
        "",
        "/",
        "usb:1-2",
        "1-02",
        "0-1",
        "01-1",
        "1-0",
        "1-256",
        "1-2.3:1.0",
        "1-2/../3",
        "1-2..3",
        "1-2.3\n",
        "1-2.3.4.5.6.7.8.9",
    ] {
        assert!(Port::parse(invalid).is_err(), "{invalid:?}");
    }
    assert!(Port::parse("42-2.12.3").is_ok());
    let fixture = Fixture::new(true);
    let connector = fixture.connector();
    assert_eq!(connector.peer, Peer::Confirmed);
    assert_eq!(
        event_from_packet(&packet("add", PEER, "usb_device"), &connector),
        Ok(Some(Event::Add(Side::ConfirmedPeer)))
    );
    assert_eq!(
        event_from_packet(
            &packet("add", &format!("{SAME}/4-2.3:1.2"), "usb_interface"),
            &connector
        ),
        Ok(Some(Event::Resample))
    );
    for unrelated in [
        format!("{SAME}.1"),
        format!("{SAME}/4-2.3.9"),
        "/devices/elsewhere".into(),
    ] {
        assert_eq!(
            event_from_packet(&packet("add", &unrelated, "usb_device"), &connector),
            Ok(None)
        );
    }
    assert!(event_from_packet(&packet("remove", SAME, "usb_interface"), &connector).is_err());
    let mut duplicate = packet("remove", SAME, "usb_device");
    duplicate.extend(b"ACTION=add\0");
    assert!(event_from_packet(&duplicate, &connector).is_err());
}

#[test]
fn rapid_departure_companion_fastboot_and_adb_return() {
    let fixture = Fixture::new(true);
    let (mut connector, mut history) = fixture.started();
    // The remove and add can both be queued before the observer reads sysfs.
    fs::remove_dir_all(fixture.path(SAME)).unwrap();
    fixture.interfaces(PEER, &[("00FF", "0042", "0003")]);
    apply(&mut connector, &mut history, "remove", SAME);
    apply(&mut connector, &mut history, "add", PEER);
    connector.reconcile(&mut history);
    fs::remove_dir_all(fixture.path(PEER)).unwrap();
    fixture.interfaces(SAME, &[("ff", "42", "01")]);
    apply(&mut connector, &mut history, "remove", PEER);
    apply(&mut connector, &mut history, "add", SAME);
    connector.reconcile(&mut history);
    let report = history.finish(End::Deadline, connector.peer);
    assert_eq!(report.outcome, Outcome::TransitionObserved);
    assert_eq!(report.peer, Peer::Confirmed);
    assert_eq!(
        report
            .observations
            .iter()
            .map(|item| (item.side, item.state))
            .collect::<Vec<_>>(),
        [
            (Side::SamePort, State::Adb),
            (Side::SamePort, State::NoAttachment),
            (Side::ConfirmedPeer, State::IncompleteOrUnreadable),
            (Side::ConfirmedPeer, State::Fastboot),
            (Side::ConfirmedPeer, State::NoAttachment),
            (Side::SamePort, State::IncompleteOrUnreadable),
            (Side::SamePort, State::Adb),
        ],
    );
    for output in [
        serde_json::to_string(&report).unwrap(),
        report.render_text(),
    ] {
        for private in [
            SAME,
            PEER,
            "4-2.3",
            "1-5",
            fixture.dir.path().to_str().unwrap(),
        ] {
            assert!(!output.contains(private));
        }
    }
}

#[test]
fn complete_other_partial_and_unreadable_do_not_fake_departure() {
    let fixture = Fixture::new(false);
    let (mut connector, mut history) = fixture.started();
    let inode = history.inode[0].unwrap();
    let interface = fixture.path(SAME).join("4-2.3:1.0");
    fs::write(interface.join("bInterfaceProtocol"), "03\n").unwrap();
    let attr = interface.join("bInterfaceClass");
    fs::remove_file(&attr).unwrap();
    assert_eq!(
        connector.sample(Side::SamePort),
        Sample::Attached(inode, State::IncompleteOrUnreadable)
    );
    symlink("../bNumInterfaces", &attr).unwrap();
    connector.reconcile(&mut history);
    assert!(!history.departed);
    // A readable Fastboot interface is not a complete configuration.
    fs::remove_file(&attr).unwrap();
    fs::write(&attr, "FF\n").unwrap();
    fs::remove_dir_all(fixture.path(SAME).join("4-2.3:1.2")).unwrap();
    assert_eq!(
        connector.sample(Side::SamePort),
        Sample::Attached(inode, State::IncompleteOrUnreadable)
    );
    fs::write(fixture.path(SAME).join("bNumInterfaces"), "1\n").unwrap();
    fs::write(interface.join("bInterfaceProtocol"), "00\n").unwrap();
    connector.reconcile(&mut history);
    let report = history.finish(End::Deadline, connector.peer);
    assert_eq!(report.peer, Peer::NotFound);
    assert_eq!(report.outcome, Outcome::TransitionObserved);
    assert_eq!(
        report.observations.last().unwrap().state,
        State::OtherInterface
    );
    assert!(
        !report
            .observations
            .iter()
            .any(|entry| entry.state == State::NoAttachment)
    );
}

#[test]
fn no_transition_no_return_and_lost_event_stream_are_distinct() {
    let fixture = Fixture::new(false);
    let (mut connector, mut history) = fixture.started();
    connector.reconcile(&mut history);
    assert_eq!(
        history.finish(End::Deadline, connector.peer).outcome,
        Outcome::NoTransitionObserved
    );
    let (mut connector, mut history) = fixture.started();
    fs::remove_dir_all(fixture.path(SAME)).unwrap();
    apply(&mut connector, &mut history, "remove", SAME);
    connector.reconcile(&mut history);
    assert_eq!(
        history.finish(End::Deadline, connector.peer).outcome,
        Outcome::NoAttachmentObservedAfterDeparture
    );
    let mut history = History::new(1);
    history.event(Event::Remove(Side::SamePort));
    assert_eq!(
        history
            .finish(End::EventStreamIncomplete, Peer::NotFound)
            .exit_code(),
        2
    );
    let mut history = History::new(1);
    history.event(Event::Remove(Side::SamePort));
    history.event(Event::Add(Side::SamePort));
    history.event(Event::Remove(Side::SamePort));
    let report = history.finish(End::Deadline, Peer::NotFound);
    assert_eq!(report.outcome, Outcome::TransitionObserved);
    assert_eq!(report.observations[2].state, State::IncompleteOrUnreadable);
    assert_eq!(report.observations[3].state, State::NoAttachment);
}

#[test]
fn one_way_and_lost_peer_do_not_supply_evidence() {
    let fixture = Fixture::new(true);
    let (mut connector, mut history) = fixture.started();
    fs::remove_file(fixture.peer_port.join("peer")).unwrap();
    assert_eq!(fixture.connector().peer, Peer::Unverified);
    fixture.interfaces(PEER, &[("ff", "42", "03")]);
    apply(&mut connector, &mut history, "add", PEER);
    assert_eq!(connector.peer, Peer::Lost);
    assert_eq!(
        event_from_packet(&packet("remove", PEER, "usb_device"), &connector),
        Ok(None)
    );
    let report = history.finish(End::Deadline, connector.peer);
    assert_eq!(report.outcome, Outcome::ObservationIncomplete);
    assert_eq!(
        report.observations.last().unwrap().state,
        State::IncompleteOrUnreadable
    );
    assert!(fixture.same_port.join("peer").is_symlink());
}

#[test]
fn same_port_mixed_interfaces_and_timeline_bound() {
    let fixture = Fixture::new(false);
    let (mut connector, mut history) = fixture.started();
    fixture.interfaces(SAME, &[("ff", "42", "03"), ("ff", "42", "01")]);
    connector.reconcile(&mut history);
    assert_eq!(history.entries.last().unwrap().state, State::AdbAndFastboot);
    let fastboot = fixture.path(SAME).join("4-2.3:1.0");
    fs::remove_dir_all(fixture.path(SAME).join("4-2.3:1.2")).unwrap();
    fs::write(fixture.path(SAME).join("bNumInterfaces"), "1\n").unwrap();
    connector.reconcile(&mut history);
    assert_eq!(history.entries.last().unwrap().state, State::Fastboot);
    fs::write(fastboot.join("bInterfaceProtocol"), "0x01 extra\n").unwrap();
    connector.reconcile(&mut history);
    assert_eq!(
        history.entries.last().unwrap().state,
        State::IncompleteOrUnreadable
    );
    for _ in 0..MAX_OBSERVATIONS {
        history.event(Event::Remove(Side::SamePort));
        history.event(Event::Add(Side::SamePort));
    }
    let report = history.finish(End::Deadline, Peer::NotFound);
    assert_eq!(report.observations.len(), MAX_OBSERVATIONS);
    assert_eq!(report.end, End::ObservationLimit);
    assert_eq!(report.exit_code(), 2);
}

#[derive(Parser)]
struct CliArgs {
    #[command(flatten)]
    usb: Args,
}

#[test]
fn fixture_cli_arguments_are_bounded() {
    for seconds in ["0", "121", "-1", "not-a-number"] {
        assert!(
            CliArgs::try_parse_from(["fixture", "--port", "4-2.3", "--seconds", seconds]).is_err()
        );
    }
    assert!(CliArgs::try_parse_from(["fixture", "--port", "4-2.3", "--root", "/other"]).is_err());
    let options =
        CliArgs::try_parse_from(["fixture", "--port", "4-2.3", "--seconds", "1"]).unwrap();
    assert_eq!(options.usb.seconds, 1);
}
