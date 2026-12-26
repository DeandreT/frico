// SPDX-License-Identifier: MIT
//! Trusted audit receipt binding and the pack/verify operations.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};

use artifact_integrity::digest::Sha256Digest;
use clap::ValueEnum;
use rustix::fs::Dir;
use serde::{Deserialize, Serialize};

use crate::arm64::{check_init, kernel_header};
use crate::container::{self, Expected, MAX_BOOT, Sections};
use crate::fdt::{check_dtb, check_handoff_dtb};
use crate::filesystem::{open_directory, read_file, read_member, write_extracted, write_fresh};
use crate::layout::{
    HandoffReport, Layout, LayoutReport, MAX_EVIDENCE, check_layout, compare_handoff,
};
use crate::payload::{boot_args, check_config, check_gzip, ramdisk};
use crate::{DTB_NAME, Error, MAX_CONFIG, MAX_DTB, MAX_IMAGE, MAX_INIT, PAGE, Result, require};

const MAX_AUDIT: usize = 64 * 1024;
const RAMDISK_NAME: &str = "initramfs.cpio.gz";
const BUNDLE_NAMES: &[&[u8]] = &[
    b"Image",
    b"Image.gz",
    DTB_NAME.as_bytes(),
    b"config",
    b"artifacts.json",
];

/// The encoding stored in Android's kernel section.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum KernelFormat {
    Raw,
    Gzip,
}

/// An offline operation on caller-selected files.
pub enum Action {
    Pack {
        output: PathBuf,
    },
    Verify {
        boot_image: PathBuf,
        extract_to: Option<PathBuf>,
        handoff_evidence: Option<PathBuf>,
        handoff_dtb: Option<PathBuf>,
    },
}

/// Paths and independent pins established by the caller.
pub struct Options<Audit = PathBuf> {
    pub kernel_bundle: PathBuf,
    /// Independently issued audit receipt; the caller establishes its provenance.
    pub kernel_audit: Audit,
    pub init: PathBuf,
    pub init_sha256: String,
    pub kernel_format: KernelFormat,
    pub layout: Option<PathBuf>,
    pub phoenix_stock_header: bool,
    pub cmdline: String,
    pub action: Action,
}

/// Result of successful offline file verification. This is not boot authorization.
#[derive(Serialize)]
pub struct Report {
    verified: bool,
    offline_only: bool,
    header_version: u8,
    boot_size: usize,
    boot_sha256: Sha256Digest,
    kernel_format: KernelFormat,
    kernel_arm64_image_size: u64,
    kernel_efi_image_size: Option<u64>,
    layout: LayoutReport,
    kernel_bundle_sha256: BTreeMap<&'static str, Sha256Digest>,
    init_sha256: Sha256Digest,
    payload_sha256: BTreeMap<&'static str, Sha256Digest>,
    cmdline: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handoff_comparison: Option<HandoffReport>,
}

#[derive(Deserialize)]
pub(crate) struct KernelAudit {
    verified: bool,
    sha256: AuditedHashes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditedHashes {
    #[serde(rename = "Image")]
    image: String,
    #[serde(rename = "Image.gz")]
    gzip: String,
    #[serde(rename = "sm8250-pico4-phoenix.dtb")]
    dtb: String,
    config: String,
}

struct Bundle {
    image: Vec<u8>,
    gzip: Vec<u8>,
    dtb: Vec<u8>,
    config: Vec<u8>,
    hashes: BTreeMap<&'static str, Sha256Digest>,
}

fn checked_member(
    dir: BorrowedFd<'_>,
    name: &'static str,
    limit: usize,
    expected: &str,
    hashes: &mut BTreeMap<&'static str, Sha256Digest>,
) -> Result<Vec<u8>> {
    let pin = Sha256Digest::parse_strict(expected)
        .map_err(|_| Error("kernel audit: invalid component digest"))?;
    let bytes = read_member(dir, OsStr::new(name), limit)?;
    let actual = Sha256Digest::of(&bytes);
    require(
        actual.ct_eq(&pin),
        "kernel audit: component digest mismatch",
    )?;
    hashes.insert(name, actual);
    Ok(bytes)
}

fn read_bundle(bundle_path: &Path, audit: KernelAudit) -> Result<Bundle> {
    require(audit.verified, "kernel audit did not verify the bundle")?;
    let dir = open_directory(bundle_path)?;
    let entries = Dir::read_from(&dir).map_err(|_| Error("could not list kernel bundle"))?;
    let mut count = 0;
    for entry in entries {
        let entry = entry.map_err(|_| Error("could not list kernel bundle"))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        count += 1;
        require(
            BUNDLE_NAMES.contains(&name) && count <= BUNDLE_NAMES.len(),
            "kernel bundle contains unexpected members",
        )?;
    }
    require(
        count == BUNDLE_NAMES.len(),
        "kernel bundle is missing required members",
    )?;
    // The build record is a bounded regular member, not a substitute for the trusted audit.
    read_member(dir.as_fd(), OsStr::new("artifacts.json"), MAX_AUDIT)?;
    let mut hashes = BTreeMap::new();
    let fd = dir.as_fd();
    Ok(Bundle {
        image: checked_member(fd, "Image", MAX_IMAGE, &audit.sha256.image, &mut hashes)?,
        gzip: checked_member(fd, "Image.gz", MAX_IMAGE, &audit.sha256.gzip, &mut hashes)?,
        dtb: checked_member(fd, DTB_NAME, MAX_DTB, &audit.sha256.dtb, &mut hashes)?,
        config: checked_member(fd, "config", MAX_CONFIG, &audit.sha256.config, &mut hashes)?,
        hashes,
    })
}

fn payload_files<'a>(
    sections: Sections<'a>,
    raw: &'a [u8],
    format: KernelFormat,
) -> Vec<(&'static str, &'a [u8])> {
    let mut files = vec![(RAMDISK_NAME, sections.ramdisk), (DTB_NAME, sections.dtb)];
    match format {
        KernelFormat::Raw => files.push(("Image", sections.kernel)),
        KernelFormat::Gzip => {
            files.push(("Image.gz", sections.kernel));
            // The exact gzip section was matched against the audited stream and its checked
            // decompression against `raw` before either was packaged or extracted.
            files.push(("Image", raw));
        }
    }
    files
}

/// Pack or verify independently pinned local bytes without contacting a device or external service.
/// The caller must establish the provenance of the independently issued audit receipt.
pub fn run(options: Options) -> Result<Report> {
    run_inner(options, |audit_path| {
        let raw = read_file(&audit_path, MAX_AUDIT)?;
        serde_json::from_slice(&raw)
            .map_err(|_| Error("kernel audit: invalid or missing verified digest bindings"))
    })
}

pub(crate) fn run_audited(options: Options<KernelAudit>) -> Result<Report> {
    run_inner(options, Ok)
}

fn run_inner<Audit>(
    options: Options<Audit>,
    read_audit: impl FnOnce(Audit) -> Result<KernelAudit>,
) -> Result<Report> {
    require(
        !matches!(
            &options.action,
            Action::Verify {
                extract_to: Some(_),
                handoff_evidence: Some(_),
                ..
            }
        ),
        "handoff evidence requires read-only verify without extraction",
    )?;
    require(
        !matches!(
            &options.action,
            Action::Verify {
                handoff_dtb: Some(_),
                extract_to: Some(_),
                ..
            } | Action::Verify {
                handoff_dtb: Some(_),
                handoff_evidence: None,
                ..
            }
        ),
        "handoff DTB: requires --handoff-evidence in read-only verify without extraction",
    )?;
    boot_args(&options.cmdline, true)?;
    let init_pin = Sha256Digest::parse_strict(&options.init_sha256)
        .map_err(|_| Error("init: expected an explicit lowercase SHA-256 digest"))?;
    let bundle = read_bundle(&options.kernel_bundle, read_audit(options.kernel_audit)?)?;
    let init = read_file(&options.init, MAX_INIT)?;
    check_init(&init, init_pin)?;
    check_config(&bundle.config)?;
    check_gzip(
        &bundle.gzip,
        &bundle.image,
        "Image.gz does not expand to the audited Image",
    )?;
    let kernel = kernel_header(&bundle.image)?;
    let compare_final = matches!(
        &options.action,
        Action::Verify {
            handoff_dtb: Some(_),
            ..
        }
    );
    let dtb = check_dtb(&bundle.dtb, compare_final)?;
    let (cpio, ramdisk) = ramdisk(&init)?;
    let stored = match options.kernel_format {
        KernelFormat::Raw => &bundle.image,
        KernelFormat::Gzip => &bundle.gzip,
    };
    let expected = Expected {
        kernel: stored,
        dtb: &bundle.dtb,
        ramdisk: &ramdisk,
        cpio: &cpio,
    };
    let layout = if options.phoenix_stock_header {
        require(
            options.layout.is_none(),
            "layout: Phoenix stock header conflicts with numeric layout",
        )?;
        LayoutReport::phoenix(&dtb)
    } else {
        let reference = options
            .layout
            .as_ref()
            .map(|path| read_file(path, PAGE))
            .transpose()?;
        check_layout(
            Layout::read(reference.as_deref(), kernel.text_offset)?,
            &kernel,
            stored.len(),
            ramdisk.len(),
            &dtb,
            bundle.dtb.len(),
            reference.is_some(),
        )?
    };
    let header = layout.header();
    let verify = |data| container::verify(data, &expected, &header, &options.cmdline);
    let (image, extraction, evidence, handoff_dtb) = match &options.action {
        Action::Pack { output } => {
            let image = container::pack(&expected, &header, &options.cmdline)?;
            write_fresh(output, &image, |data| {
                container::verify(data, &expected, &header, &options.cmdline).map(|_| ())
            })?;
            (image, None, None, None)
        }
        Action::Verify {
            boot_image,
            extract_to,
            handoff_evidence,
            handoff_dtb,
        } => (
            read_file(boot_image, MAX_BOOT)?,
            extract_to.as_ref(),
            handoff_evidence.as_ref(),
            handoff_dtb.as_ref(),
        ),
    };
    let files = payload_files(verify(&image)?, &bundle.image, options.kernel_format);
    let handoff_comparison = evidence
        .map(|path| {
            let evidence = read_file(path, MAX_EVIDENCE)
                .map_err(|_| Error("handoff evidence: expected a readable bounded regular file"))?;
            let final_dtb = handoff_dtb
                .map(|dtb_path| {
                    let raw = read_file(dtb_path, MAX_DTB).map_err(|error| match error.0 {
                        "expected a bounded nonempty regular file"
                        | "path must use existing non-symlink directories" => error,
                        _ => Error("handoff DTB: expected a readable bounded regular file"),
                    })?;
                    check_handoff_dtb(&raw)
                })
                .transpose()?;
            compare_handoff(&evidence, final_dtb.as_ref(), &kernel, ramdisk.len(), &dtb).map_err(
                |error| match error.0 {
                    "kernel address must equal a 2 MiB base plus ARM64 text_offset" => {
                        Error("handoff evidence: kernel address must use a 2 MiB base")
                    }
                    "load region overlaps another component"
                    | "load region outside the 48-bit physical address space"
                    | "kernel and initramfs exceed the ARM64 joint 32 GiB window" => {
                        Error("handoff evidence: invalid or overlapping load ranges")
                    }
                    _ => error,
                },
            )
        })
        .transpose()?;
    if let Some(path) = extraction {
        write_extracted(path, &files)?;
    }
    Ok(Report {
        verified: true,
        offline_only: true,
        header_version: 2,
        boot_size: image.len(),
        boot_sha256: Sha256Digest::of(&image),
        kernel_format: options.kernel_format,
        kernel_arm64_image_size: kernel.image_size,
        kernel_efi_image_size: kernel.efi_size,
        layout,
        kernel_bundle_sha256: bundle.hashes,
        init_sha256: init_pin,
        payload_sha256: files
            .into_iter()
            .map(|(name, bytes)| (name, Sha256Digest::of(bytes)))
            .collect(),
        cmdline: options.cmdline,
        handoff_comparison,
    })
}
