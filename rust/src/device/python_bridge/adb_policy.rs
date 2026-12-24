// SPDX-License-Identifier: MIT
//! Local ADB environment and USB selection policy over identifier-free evidence.

use serde::{Deserialize, Serialize};

use super::invalid_request;
use crate::common::FricoError;

#[cfg(test)]
mod tests;

const REQUEST_LIMIT: usize = 1024 * 1024;
// At least two one-byte tokens and a separator per row, plus the line separator,
// in the existing 64 KiB ADB listing limit.
const MAX_ROWS: usize = 16_384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Port {
    /// Saturated bit width of a decimal value; no port number crosses the bridge.
    bits: Option<u8>,
}

impl Port {
    fn in_range(&self) -> bool {
        matches!(self.bits, Some(1..=16))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Socket {
    loopback: bool,
    port: Port,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Transport {
    ListedUsb,
    Unverified,
    NonUsb,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Device,
    Unauthorized,
    Offline,
    Recovery,
    Sideload,
    Bootloader,
    Fastboot,
    Rescue,
    Authorizing,
    Connecting,
    NoPermissions,
    Unknown,
}

/// The group is the index of the first row with the same private selector.
#[derive(Deserialize)]
struct Row(usize, Transport, State);

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Selection {
    Single,
    Explicit { group: Option<usize> },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PathEvidence {
    Absent,
    Unlisted,
    Matches,
    Conflicts,
}

#[derive(Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
enum Evidence {
    Environment {
        socket: Option<Socket>,
        remote_host: bool,
        server_port: Option<Port>,
    },
    Select {
        rows: Vec<Row>,
        selection: Selection,
    },
    Devpath {
        evidence: PathEvidence,
    },
    HostFeatures {
        libusb: bool,
    },
    UsbConfirmation {
        exact_match: bool,
    },
    StateRecheck {
        authorized: bool,
    },
}

#[derive(Deserialize)]
#[serde(transparent)]
pub(super) struct Input(Evidence);

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Refusal {
    SocketEndpoint,
    SocketPort,
    RemoteHost,
    ServerPort,
    TargetNotFound,
    DuplicateExplicit,
    DuplicateSingle,
    NonUsb,
    NoUsbTarget,
    AmbiguousUsb,
    ConflictingDevpath,
    UnverifiedUsb,
    StateRecheck,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Next {
    RecheckState,
    QueryDevpath,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Decision {
    AllowEnvironment,
    Target { index: usize, next: Next },
    Stop { reason: Refusal },
    UnsafeState { state: State },
    QueryHostFeatures,
    ConfirmUsbSerial,
    RecheckState,
    Verified,
}

#[derive(Serialize)]
pub(super) struct Report {
    schema: &'static str,
    decision: Decision,
}

impl Input {
    pub(super) fn evaluate(self, request_size: usize) -> Result<Report, FricoError> {
        if request_size > REQUEST_LIMIT {
            return Err(invalid_request());
        }
        let decision = match self.0 {
            Evidence::Environment {
                socket,
                remote_host,
                server_port,
            } => environment(socket, remote_host, server_port),
            Evidence::Select { rows, selection } => select(&rows, selection)?,
            Evidence::Devpath { evidence } => match evidence {
                PathEvidence::Absent => Decision::QueryHostFeatures,
                PathEvidence::Unlisted | PathEvidence::Matches => Decision::RecheckState,
                PathEvidence::Conflicts => stop(Refusal::ConflictingDevpath),
            },
            Evidence::HostFeatures { libusb: true } => Decision::ConfirmUsbSerial,
            Evidence::UsbConfirmation { exact_match: true } => Decision::RecheckState,
            Evidence::HostFeatures { libusb: false }
            | Evidence::UsbConfirmation { exact_match: false } => stop(Refusal::UnverifiedUsb),
            Evidence::StateRecheck { authorized: true } => Decision::Verified,
            Evidence::StateRecheck { authorized: false } => stop(Refusal::StateRecheck),
        };
        Ok(Report {
            schema: "frico.adb-policy.v1",
            decision,
        })
    }
}

fn environment(socket: Option<Socket>, remote_host: bool, server_port: Option<Port>) -> Decision {
    if let Some(socket) = socket {
        if !socket.loopback || socket.port.bits.is_none() {
            return stop(Refusal::SocketEndpoint);
        }
        if !socket.port.in_range() {
            return stop(Refusal::SocketPort);
        }
    }
    if remote_host {
        return stop(Refusal::RemoteHost);
    }
    if server_port.is_some_and(|port| !port.in_range()) {
        return stop(Refusal::ServerPort);
    }
    Decision::AllowEnvironment
}

fn select(rows: &[Row], selection: Selection) -> Result<Decision, FricoError> {
    if rows.len() > MAX_ROWS
        || rows
            .iter()
            .enumerate()
            .any(|(index, row)| row.0 > index || rows[row.0].0 != row.0)
    {
        return Err(invalid_request());
    }
    let (index, row) = match selection {
        Selection::Explicit { group: None } => return Ok(stop(Refusal::TargetNotFound)),
        Selection::Explicit { group: Some(group) } => {
            let Some(row) = rows.get(group).filter(|row| row.0 == group) else {
                return Err(invalid_request());
            };
            if rows[group + 1..].iter().any(|other| other.0 == group) {
                return Ok(stop(Refusal::DuplicateExplicit));
            }
            if matches!(row.1, Transport::NonUsb) {
                return Ok(stop(Refusal::NonUsb));
            }
            (group, row)
        }
        Selection::Single => {
            let mut candidates = rows
                .iter()
                .enumerate()
                .filter(|(_, row)| !matches!(row.1, Transport::NonUsb));
            let Some((index, row)) = candidates.next() else {
                return Ok(stop(Refusal::NoUsbTarget));
            };
            if candidates.next().is_some() {
                return Ok(stop(Refusal::AmbiguousUsb));
            }
            if rows.iter().filter(|other| other.0 == row.0).take(2).count() > 1 {
                return Ok(stop(Refusal::DuplicateSingle));
            }
            (index, row)
        }
    };
    if !matches!(row.2, State::Device) {
        return Ok(Decision::UnsafeState { state: row.2 });
    }
    let next = match row.1 {
        Transport::ListedUsb => Next::RecheckState,
        Transport::Unverified => Next::QueryDevpath,
        Transport::NonUsb => return Ok(stop(Refusal::NonUsb)),
    };
    Ok(Decision::Target { index, next })
}

const fn stop(reason: Refusal) -> Decision {
    Decision::Stop { reason }
}
