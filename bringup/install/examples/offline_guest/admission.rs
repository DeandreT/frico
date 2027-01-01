// SPDX-License-Identifier: MIT
//! Generated local expectations only.
use crate::frame_admission::{Trusted, admit};
use crate::frame_receive::{Phase, receive};
use crate::plan::hash;
use crate::reader::Expected;
use crate::{guest, require};
use std::io::Write;
use std::{fs, io};

pub(super) fn exercise(case: &str) -> io::Result<()> {
    let raw = fs::read("/frame.plan")?;
    let binding = fs::read("/frame.binding")?;
    let local = Trusted {
        operation: fs::read("/frame.pin")?
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
        geometry: hash(&fs::read("/geometry")?),
        binding: &binding,
        candidate: Expected {
            size: 4096,
            sha256: hash(&[b'C'; 4096]),
            measurement: fs::read("/candidate.measurement")?
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        },
        installed_length: if case == "admit-length" { 65535 } else { 65536 },
    };
    if let Some(mode) = case.strip_prefix("receive-") {
        let result = receive(
            &raw,
            local,
            guest::setup,
            || {
                let mut tty = crate::transport::raw_tty("/dev/hvc0")?;
                tty.write_all(b"READY\n")?;
                Ok(tty)
            },
            &hash(b"Frame wire fixture only"),
            |phase| {
                require(
                    *phase != Phase::FilePublished || mode != "linked",
                    "stop after link",
                )
            },
        );
        let (phase, error) = match result {
            Ok(()) => return require(mode == "ok", "unexpected delivery"),
            Err(failure) => failure,
        };
        eprintln!("RECEIVE {phase:?}: {error}");
        if mode == "ack" {
            // Withholding the byte expires raw_tty's VTIME. read_exact
            // sees EOF; a wrong byte would be a different failure.
            return require(
                phase == Phase::ReceiptOrAck && error.kind() == io::ErrorKind::UnexpectedEof,
                "expected missing ACK",
            );
        }
        let (wanted, reason) = match mode {
            "dirty" => (Phase::Admission, "unclean ext4"),
            "conflict" => (Phase::Admission, "existing Frame delivery"),
            "unsupported" => (Phase::Admission, "unsupported offline state"),
            "same-sha" | "same-measurement" => (Phase::Admission, "Frame matches installed root"),
            "damage" => (Phase::Staging, "Frame chunk digest"),
            "linked" => (Phase::FilePublished, "stop after link"),
            _ => return Err(error),
        };
        return require(
            phase == wanted && error.to_string() == reason,
            "wrong receive outcome",
        );
    }
    let expected = match case {
        "admit-prefix" | "admit-suffix" => None,
        "admit-table" => Some("unapproved Frame operation"),
        "admit-receipt" => Some("Frame binding"),
        "admit-geometry" => Some("Frame geometry"),
        "admit-placement" => Some("Frame placement"),
        "admit-capacity" => Some("Frame capacity"),
        "admit-guard" => Some("state guard mismatch"),
        "admit-uuid" => Some("guarded state extent or identity"),
        "admit-measurement" => Some("root measurement"),
        "admit-length" => Some("root attributes"),
        "admit-tail" | "admit-recovery" | "admit-dtbo" | "admit-vbmeta" => {
            Some("installed context mismatch")
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut entered = false;
    let result = admit(
        &raw,
        local,
        guest::setup,
        |_| Ok(()),
        |_, _, _| {
            entered = true;
            Ok(())
        },
    );
    match expected {
        None => {
            result?;
            require(entered, "missing admission")
        }
        Some(why) => {
            let error = result.unwrap_err();
            require(!entered, "premature admission")?;
            if error.to_string() != why {
                return Err(error);
            }
            Ok(())
        }
    }
}
