// SPDX-License-Identifier: MIT
//! Private, bounded stdio transport for the paired Python adapter.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::engine::{Action, KernelAudit, KernelFormat, Options, Report, run_audited};
use crate::{Error, Result, require};

const PROTOCOL: &str = "frico.boot-image.bridge.v1";
const MAX_REQUEST: u64 = 128 * 1024;
const MAX_PATH: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: String,
    kernel_bundle: Vec<u8>,
    receipt: KernelAudit,
    init: Vec<u8>,
    init_sha256: String,
    kernel_format: KernelFormat,
    layout: Option<Vec<u8>>,
    #[serde(default)]
    phoenix_stock_header: bool,
    cmdline: String,
    action: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
enum Operation {
    Pack {
        output: Vec<u8>,
    },
    Verify {
        boot_image: Vec<u8>,
        extract_to: Option<Vec<u8>>,
        handoff_evidence: Option<Vec<u8>>,
        handoff_dtb: Option<Vec<u8>>,
    },
}

fn local_path(raw: Vec<u8>) -> Result<PathBuf> {
    require(
        !raw.is_empty() && raw.len() <= MAX_PATH && !raw.contains(&0),
        "invalid Python bridge request",
    )?;
    Ok(PathBuf::from(OsString::from_vec(raw)))
}

fn request(data: &[u8]) -> Result<Report> {
    let request: Request =
        serde_json::from_slice(data).map_err(|_| Error("invalid Python bridge request"))?;
    require(
        request.protocol == PROTOCOL,
        "invalid Python bridge request",
    )?;
    let action = match request.action {
        Operation::Pack { output } => Action::Pack {
            output: local_path(output)?,
        },
        Operation::Verify {
            boot_image,
            extract_to,
            handoff_evidence,
            handoff_dtb,
        } => Action::Verify {
            boot_image: local_path(boot_image)?,
            extract_to: extract_to.map(local_path).transpose()?,
            handoff_evidence: handoff_evidence.map(local_path).transpose()?,
            handoff_dtb: handoff_dtb.map(local_path).transpose()?,
        },
    };
    run_audited(Options {
        kernel_bundle: local_path(request.kernel_bundle)?,
        kernel_audit: request.receipt,
        init: local_path(request.init)?,
        init_sha256: request.init_sha256,
        kernel_format: request.kernel_format,
        layout: request.layout.map(local_path).transpose()?,
        phoenix_stock_header: request.phoenix_stock_header,
        cmdline: request.cmdline,
        action,
    })
}

fn stop_code(error: Error) -> &'static str {
    let message = error.0;
    match message {
        "invalid Python bridge request" => "BRIDGE_REQUEST",
        "DTB: expected one complete v17 FDT with bounded blocks" => "DTB_STRUCTURE",
        "DTB: invalid /chosen bootargs" => "DTB_ARGUMENT_TEXT",
        "init: SHA-256 must match the explicit production digest"
        | "init: expected an explicit lowercase SHA-256 digest" => "INIT_DIGEST",
        "init: QEMU fixture marker is forbidden" => "INIT_FIXTURE",
        "output already exists or cannot be safely inspected" => "OUTPUT_EXISTS",
        "output parent must be caller-owned with mode 0700" => "OUTPUT_PRIVATE",
        "output path must be absolute" => "OUTPUT_ABSOLUTE",
        "output must be outside Git worktrees" | "output must be outside the repository" => {
            "OUTPUT_REPOSITORY"
        }
        "kernel audit: component digest mismatch" => "AUDIT_DIGEST",
        "init: AArch64 entry point must be four-byte aligned" => "INIT_ENTRY_ALIGNMENT",
        "init: entry point needs four file-backed executable bytes" => "INIT_ENTRY_BACKING",
        "layout: DTB memory contradicts the reference (reserved overlap or outside DT RAM)" => {
            "LAYOUT_DTB_CONFLICT"
        }
        "kernel address must equal a 2 MiB base plus ARM64 text_offset" => "LAYOUT_POLICY",
        "expected a bounded nonempty regular file" => "INPUT_REGULAR",
        "path must use existing non-symlink directories" => "PATH_DIRECTORY",
        "ramdisk newc differs from the exact six-entry production archive" => "ARCHIVE_CONTENT",
        "ramdisk gzip differs from the deterministic encoding" => "ARCHIVE_ENCODING",
        "handoff DTB: requires --handoff-evidence in read-only verify without extraction" => {
            "HANDOFF_DTB_FLAGS"
        }
        "handoff DTB: expected a readable bounded regular file" => "HANDOFF_DTB_FILE",
        "handoff DTB: expected one complete v17 FDT with bounded blocks"
        | "handoff DTB: invalid size"
        | "handoff DTB: unterminated reservation map"
        | "handoff DTB: reservation map limit exceeded"
        | "handoff DTB: node nesting too deep"
        | "handoff DTB: invalid name or terminator"
        | "handoff DTB: non-ASCII name"
        | "handoff DTB: invalid node name"
        | "handoff DTB: expected a single unnamed root"
        | "handoff DTB: duplicate node"
        | "handoff DTB: property outside a node"
        | "handoff DTB: invalid property name offset"
        | "handoff DTB: invalid property name"
        | "handoff DTB: duplicate property"
        | "handoff DTB: invalid structure token or unexpected end"
        | "handoff DTB: missing FDT_END" => "HANDOFF_DTB_STRUCTURE",
        "handoff DTB: final DTB length does not match evidence dtb_span"
        | "handoff DTB: /chosen initrd range does not match evidence or verified gzip ramdisk"
        | "handoff DTB: boot footprint outside final DTB RAM banks"
        | "handoff DTB: evidence ram_banks contradict final DTB RAM"
        | "handoff DTB: boot footprint overlaps final DTB static reservation"
        | "handoff DTB: evidence reserved_ranges contradict final DTB static exclusions"
        | "handoff DTB: final DTB omits a packaged DT static reservation" => "HANDOFF_DTB_CONFLICT",
        crate::fdt::SHUTDOWN_ERROR => "HANDOFF_DTB_SHUTDOWN",
        crate::fdt::THERMAL_ERROR => "HANDOFF_DTB_THERMAL",
        _ if message.starts_with("handoff DTB:") => "HANDOFF_DTB_POLICY",
        _ if message.starts_with("handoff evidence") => "HANDOFF_RANGES",
        _ if message.starts_with("kernel audit") || message.starts_with("kernel bundle") => {
            "AUDIT_RECEIPT"
        }
        _ if message.contains("boot args") || message == "duplicate boot argument" => "BOOT_ARGS",
        _ if message.starts_with("DTB:") => "DTB_POLICY",
        _ if message.starts_with("init:") => "INIT_ELF",
        _ if message.starts_with("config:") => "CONFIG_POLICY",
        _ if message.starts_with("layout:") || message.starts_with("load region") => {
            "LAYOUT_POLICY"
        }
        _ if message.starts_with("gzip:") || message.starts_with("Image.gz") => "GZIP_POLICY",
        _ if message.starts_with("Image:") => "KERNEL_POLICY",
        _ if message.starts_with("boot image")
            || message.starts_with("boot header")
            || message.starts_with("boot component")
            || message.starts_with("nonzero padding")
            || message.starts_with("unexpected ")
            || message.starts_with("Android v2")
            || message == "boot kernel or DTB differs from the audited exact bytes" =>
        {
            "CONTAINER_POLICY"
        }
        _ => "FILE_REFUSED",
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum Reply<'a> {
    Passed {
        protocol: &'static str,
        result: &'a Report,
    },
    Refused {
        protocol: &'static str,
        stop_code: &'static str,
    },
}

/// Read and write a single private bridge message. No raw error or input bytes are logged.
pub fn python_v1(input: impl Read, mut output: impl Write) -> u8 {
    let mut data = Vec::new();
    let answer = input
        .take(MAX_REQUEST + 1)
        .read_to_end(&mut data)
        .map_err(|_| Error("invalid Python bridge request"))
        .and_then(|size| {
            require(size as u64 <= MAX_REQUEST, "invalid Python bridge request")?;
            request(&data)
        });
    let (status, reply) = match &answer {
        Ok(report) => (
            0,
            Reply::Passed {
                protocol: PROTOCOL,
                result: report,
            },
        ),
        Err(error) => (
            1,
            Reply::Refused {
                protocol: PROTOCOL,
                stop_code: stop_code(*error),
            },
        ),
    };
    if serde_json::to_writer(&mut output, &reply).is_ok() && output.write_all(b"\n").is_ok() {
        status
    } else {
        1
    }
}
