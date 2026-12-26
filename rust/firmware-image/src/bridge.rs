// SPDX-License-Identifier: MIT
//! Private Python protocol. No local path, trust reference, or MDT bytes travel in argv.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ComponentSet, Mode, Verification, mdt};

const PROTOCOL: &str = "frico.firmware-image.bridge.v1";
const MAX_JSON: usize = 24 * 1024;
const MAX_PATH_BYTES: usize = 4096;
const MAX_REQUEST: usize = 4 + MAX_JSON + mdt::HEADER + mdt::MAX_TABLE;

#[derive(Deserialize)]
enum Protocol {
    #[serde(rename = "frico.firmware-image.bridge.v1")]
    V1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(rename = "protocol")]
    _protocol: Protocol,
    command: Command,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum Command {
    Inventory {
        input: Input,
    },
    Stage {
        input: Input,
        output_hex: String,
    },
    Compare {
        input: Input,
        firmware_stage_hex: String,
    },
    StageSqe {
        length: usize,
    },
    StageBoard {
        length: usize,
    },
    MdtLayout {
        length: usize,
    },
    MdtSegments {
        length: usize,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    ota_hex: String,
    target: String,
    version: String,
    bluetooth: bool,
    verification: Pin,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Pin {
    WholeArchive { sha256: String },
    ComponentSet { set: Set },
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Set {
    B10102,
    B10113,
}

#[derive(Clone, Copy)]
enum Refusal {
    Request,
    Firmware,
    Mdt,
}

impl Refusal {
    const fn code(self) -> &'static str {
        match self {
            Self::Request => "INVALID_REQUEST",
            Self::Firmware => "FIRMWARE_REFUSED",
            Self::Mdt => "INVALID_MDT",
        }
    }

    const fn exit(self) -> u8 {
        if matches!(self, Self::Request) { 2 } else { 1 }
    }
}

fn path(encoded: &str) -> Result<PathBuf, Refusal> {
    if encoded.is_empty()
        || encoded.len() > MAX_PATH_BYTES * 2
        || !encoded
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Refusal::Request);
    }
    let bytes = hex::decode(encoded).map_err(|_| Refusal::Request)?;
    if bytes.contains(&0) {
        return Err(Refusal::Request);
    }
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

fn frame(bytes: &[u8]) -> Result<(Command, &[u8]), Refusal> {
    let width: [u8; 4] = bytes
        .get(..4)
        .ok_or(Refusal::Request)?
        .try_into()
        .map_err(|_| Refusal::Request)?;
    let length = u32::from_be_bytes(width) as usize;
    if !(1..=MAX_JSON).contains(&length) || bytes.len() > MAX_REQUEST {
        return Err(Refusal::Request);
    }
    let end = 4 + length;
    let header = bytes.get(4..end).ok_or(Refusal::Request)?;
    let request: Request = serde_json::from_slice(header).map_err(|_| Refusal::Request)?;
    Ok((request.command, &bytes[end..]))
}

fn stage(input: Input, mode: Mode<'_>, evidence: &[u8]) -> Result<Value, Refusal> {
    if !evidence.is_empty() || input.target.len() > 64 || input.version.len() > 64 {
        return Err(Refusal::Request);
    }
    let ota = path(&input.ota_hex)?;
    let pin = match input.verification {
        Pin::WholeArchive { sha256 } => {
            Verification::whole_archive(&sha256).map_err(|_| Refusal::Request)?
        }
        Pin::ComponentSet { set } => Verification::Components(match set {
            Set::B10102 => ComponentSet::B10102,
            Set::B10113 => ComponentSet::B10113,
        }),
    };
    let bytes = crate::run(
        &ota,
        &input.target,
        &input.version,
        pin,
        input.bluetooth,
        mode,
    )
    .map_err(|_| Refusal::Firmware)?;
    serde_json::from_slice(&bytes).map_err(|_| Refusal::Firmware)
}

fn handle(bytes: &[u8]) -> Result<Value, Refusal> {
    let (command, evidence) = frame(bytes)?;
    match command {
        Command::Inventory { input } => stage(input, Mode::Inventory, evidence),
        Command::Compare {
            input,
            firmware_stage_hex,
        } => stage(input, Mode::Compare(&path(&firmware_stage_hex)?), evidence),
        Command::Stage { input, output_hex } => {
            stage(input, Mode::Stage(&path(&output_hex)?), evidence)
        }
        Command::StageSqe { length } => {
            // Phoenix adreno_fw_create_bo skips the first dword; a6xx_ucode_check_version
            // checks the low 12 bits of the next one.
            if length < 8 || evidence.len() != 8 {
                return Err(Refusal::Request);
            }
            Ok(json!({"compatible": (crate::le32(evidence, 4) & 0xfff) >= 0x095}))
        }
        Command::StageBoard { length } => {
            // QCA6390 API 1: QMI sends min(board_size, bd.len), even for ELF.
            if length < 4 || evidence.len() != 4 {
                return Err(Refusal::Request);
            }
            Ok(json!({"compatible": evidence == b"\x7fELF" && length <= 256 * 1024}))
        }
        Command::MdtLayout { length } => {
            if evidence.len() != mdt::HEADER {
                return Err(Refusal::Request);
            }
            let range = mdt::table_range(evidence, length).map_err(|_| Refusal::Mdt)?;
            Ok(json!({"offset": range.start, "length": range.len()}))
        }
        Command::MdtSegments { length } => {
            if !(mdt::HEADER..=mdt::HEADER + mdt::MAX_TABLE).contains(&evidence.len()) {
                return Err(Refusal::Request);
            }
            let (header, table) = evidence.split_at(mdt::HEADER);
            let segments =
                mdt::segments_from_table(header, table, length).map_err(|_| Refusal::Mdt)?;
            Ok(json!({"segments": segments}))
        }
    }
}

/// Serve one capped request frame, emitting only the stable result or a redacted stop code.
pub fn serve(input: impl Read, mut output: impl Write) -> u8 {
    let mut frame = Vec::new();
    let result = input
        .take((MAX_REQUEST + 1) as u64)
        .read_to_end(&mut frame)
        .map_err(|_| Refusal::Request)
        .and_then(|_| handle(&frame));
    let (status, envelope) = match result {
        Ok(value) => (0, json!({"protocol": PROTOCOL, "result": value})),
        Err(failure) => (
            failure.exit(),
            json!({"protocol": PROTOCOL, "stop_code": failure.code()}),
        ),
    };
    if serde_json::to_writer(&mut output, &envelope).is_err() || writeln!(output).is_err() {
        return 1;
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(header: &str, evidence: &[u8]) -> (u8, Value) {
        let mut bytes = (header.len() as u32).to_be_bytes().to_vec();
        bytes.extend(header.as_bytes());
        bytes.extend(evidence);
        let mut output = Vec::new();
        let code = serve(bytes.as_slice(), &mut output);
        (
            code,
            serde_json::from_slice(&output).expect("redacted bridge response"),
        )
    }

    #[test]
    fn staged_headers_require_exact_evidence() {
        for (op, width) in [("stage-sqe", 8), ("stage-board", 4)] {
            for (length, count) in [(width - 1, width), (width, width - 1), (width, width + 1)] {
                let header =
                    json!({"protocol": PROTOCOL, "command": {"operation": op, "length": length}});
                assert_eq!(
                    reply(&header.to_string(), &[0; 9][..count]),
                    (
                        2,
                        json!({"protocol": PROTOCOL, "stop_code": "INVALID_REQUEST"})
                    )
                );
            }
        }
    }

    #[test]
    fn only_one_versioned_operation_and_exact_evidence_are_accepted() {
        for header in [
            r#"{"protocol":"wrong","command":{"operation":"mdt-layout","length":52}}"#,
            r#"{"protocol":"frico.firmware-image.bridge.v1","command":{"operation":"mdt-layout","length":52,"length":64}}"#,
            r#"{"protocol":"frico.firmware-image.bridge.v1","command":{"operation":"mdt-layout","length":52,"fd":9}}"#,
        ] {
            let (status, output) = reply(header, &[0; 52]);
            assert_eq!(
                (status, output["stop_code"].as_str()),
                (2, Some("INVALID_REQUEST"))
            );
        }
        let good = r#"{"protocol":"frico.firmware-image.bridge.v1","command":{"operation":"mdt-layout","length":84}}"#;
        assert_eq!(reply(good, &[0; 53]).0, 2);
        assert_eq!(reply(good, &[0; 52]).1["stop_code"], "INVALID_MDT");
        let mut header = [0; 52];
        header[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        header[28] = 52;
        header[42] = 32;
        header[44] = 1;
        assert_eq!(
            reply(good, &header).1["result"],
            json!({"offset":52,"length":32})
        );
    }
}
