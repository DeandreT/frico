// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;

use crate::BootResult;

const UNIT_DIR: &str = "systemd/system";
const SCRIPT_DIR: &str = "frico-native-check";
pub const TARGET: &str = "frico-native-check.target";
pub const PROBE: &str = "frico-native-check/probe";
pub const REPORT: &str = "frico-native-check/report";
pub const STANDALONE_CHECK: &str = "frico-native-check/standalone-unpriv";
const SERVICES: [&str; 4] = [
    "frico-native-ok.service",
    "frico-native-deliberate-fail.service",
    "frico-native-probe.service",
    "frico-native-report.service",
];
const UNPRIV: &str = "frico-native-standalone-unpriv.service";
const MAX_TEXT: u64 = 64 * 1024;
const MAX_INIT: u64 = 2 * 1024 * 1024;
const MAX_PROBE: u64 = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootDevice {
    #[cfg(feature = "usb-root")]
    Usb,
    Whole,
    Gpt,
}

impl RootDevice {
    pub fn source(self) -> &'static CStr {
        match self {
            #[cfg(feature = "usb-root")]
            Self::Usb => c"/dev/sda",
            Self::Whole => c"/dev/nvme0n1",
            Self::Gpt => c"/dev/nvme0n1p2",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub overlay: bool,
    pub vendor_default: bool,
    xr: bool,
    driver: bool,
    unprivileged: bool,
    pico_lifecycle: bool,
    #[cfg(feature = "stock-user")]
    pub stock_user: bool,
    #[cfg(feature = "stock-wifi")]
    pub stock_wifi: bool,
}

impl Options {
    fn parse(bytes: &[u8]) -> BootResult<Self> {
        match bytes {
            [flags]
                if matches!(*flags, 17 | 49)
                    || (cfg!(feature = "stock-user") && *flags == 81)
                    || (cfg!(feature = "stock-wifi") && *flags == 209)
                    || (*flags < 16 && (flags & 8 == 0 || flags & 1 != 0)) =>
            {
                Ok(Self {
                    overlay: flags & 1 != 0,
                    vendor_default: flags & 16 != 0,
                    pico_lifecycle: *flags == 49,
                    #[cfg(feature = "stock-user")]
                    stock_user: matches!(*flags, 81 | 209),
                    #[cfg(feature = "stock-wifi")]
                    stock_wifi: *flags == 209,
                    xr: flags & 2 != 0,
                    driver: flags & 4 != 0,
                    unprivileged: flags & 8 != 0,
                })
            }
            _ => Err("invalid_bootstrap_options"),
        }
    }

    pub fn read() -> BootResult<Self> {
        Self::parse(
            &read_bounded("/native-boot-options-v1", 1).map_err(|_| "invalid_bootstrap_options")?,
        )
    }

    pub fn root_device(self) -> BootResult<RootDevice> {
        self.select_storage(
            read_bounded("/native-boot-gpt-root-v1", 2),
            read_bounded("/native-boot-usb-root-v1", 2),
        )
    }

    fn select_storage(
        self,
        gpt: io::Result<Vec<u8>>,
        usb: io::Result<Vec<u8>>,
    ) -> BootResult<RootDevice> {
        let device = self.select_root(gpt)?;
        match usb {
            #[cfg(feature = "usb-root")]
            Ok(bytes)
                if bytes == b"1\n"
                    && device == RootDevice::Whole
                    && self.stock_user
                    && !cfg!(feature = "stock-wifi") =>
            {
                Ok(RootDevice::Usb)
            }
            Err(e) if !cfg!(feature = "usb-root") && e.kind() == io::ErrorKind::NotFound => {
                Ok(device)
            }
            _ => Err("invalid_usb_root_profile"),
        }
    }

    fn select_root(self, marker: io::Result<Vec<u8>>) -> BootResult<RootDevice> {
        match marker {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(RootDevice::Whole),
            Ok(bytes) if bytes == b"1\n" && !self.overlay && !self.xr && !self.driver => {
                Ok(RootDevice::Gpt)
            }
            _ => Err("invalid_gpt_root_profile"),
        }
    }
}

fn open_regular(path: impl AsRef<Path>) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(file)
}

pub fn read_bounded(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input exceeds cap",
        ));
    }
    Ok(bytes)
}

fn copy(relative: &str, mode: u32, limit: u64, failure: &'static str) -> BootResult {
    copy_from(
        &Path::new("/ephemeral-run").join(relative),
        relative,
        mode,
        limit,
        failure,
    )
}

fn copy_from(
    source: &Path,
    relative: &str,
    mode: u32,
    limit: u64,
    failure: &'static str,
) -> BootResult {
    let source = open_regular(source).map_err(|_| failure)?;
    let size = source.metadata().map_err(|_| failure)?.len();
    if size == 0 || size > limit {
        return Err(failure);
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(Path::new("/run").join(relative))
        .map_err(|_| failure)?;
    if io::copy(&mut source.take(size + 1), &mut output).map_err(|_| failure)? != size {
        return Err(failure);
    }
    output
        .set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|_| failure)
}

pub fn stage(options: Options) -> BootResult {
    let target = if options.vendor_default {
        "graphical.target"
    } else {
        TARGET
    };
    let wants = format!("/run/{UNIT_DIR}/{target}.wants");
    fs::create_dir_all(&wants).map_err(|_| "stage_unit_directory_failed")?;
    fs::create_dir_all(format!("/run/{SCRIPT_DIR}/tmp"))
        .map_err(|_| "stage_script_directory_failed")?;
    if !options.vendor_default {
        copy(
            &format!("{UNIT_DIR}/{TARGET}"),
            0o644,
            MAX_TEXT,
            "stage_target_failed",
        )?;
    }
    for service in SERVICES
        .into_iter()
        .chain(options.unprivileged.then_some(UNPRIV))
        .chain(
            options
                .pico_lifecycle
                .then_some("frico-pico-lifecycle.service"),
        )
    {
        copy(
            &format!("{UNIT_DIR}/{service}"),
            0o644,
            MAX_TEXT,
            "stage_service_failed",
        )?;
        symlink(format!("../{service}"), Path::new(&wants).join(service))
            .map_err(|_| "stage_wants_link_failed")?;
    }

    // Stage the same verified static ELF under its fixed non-PID-1 entrypoints.
    #[cfg(feature = "wifi-authorization")]
    copy_from(
        Path::new("/wifi-authorization"),
        "wifi-authorization",
        0o755,
        4 << 20,
        "stage_authorization_failed",
    )?;
    copy_from(
        Path::new("/init"),
        PROBE,
        0o755,
        MAX_INIT,
        "stage_probe_failed",
    )?;
    copy_from(
        Path::new("/init"),
        REPORT,
        0o755,
        MAX_INIT,
        "stage_report_failed",
    )?;
    if options.unprivileged {
        // Stage the same verified static ELF for the unprivileged DynamicUser wrapper.
        copy_from(
            Path::new("/init"),
            STANDALONE_CHECK,
            0o755,
            MAX_INIT,
            "stage_standalone_check_failed",
        )?;
    }
    if options.pico_lifecycle {
        // systemd binds the guest's own /usr and /etc read-only here. Leave
        // /sys, /mnt and device trees absent for the lifecycle sandbox.
        let view = "/run/frico-native-check/view";
        fs::create_dir(view).map_err(|_| "stage_view_failed")?;
        symlink("usr/lib", format!("{view}/lib")).map_err(|_| "stage_loader_failed")?;
        for name in ["lifecycle", "check.py", "schema.py"] {
            copy(
                &format!("{SCRIPT_DIR}/view/{name}"),
                if name == "lifecycle" { 0o755 } else { 0o644 },
                MAX_PROBE,
                "stage_lifecycle_failed",
            )?;
        }
    }
    if options.xr || options.driver {
        fs::create_dir(format!("/run/{SCRIPT_DIR}/bin"))
            .map_err(|_| "stage_bin_directory_failed")?;
    }
    if options.xr {
        copy(
            &format!("{SCRIPT_DIR}/bin/frico-xr-probe"),
            0o755,
            MAX_PROBE,
            "stage_xr_probe_failed",
        )?;
    }
    if options.driver {
        copy(
            &format!("{SCRIPT_DIR}/bin/frico-driver-smoke"),
            0o755,
            MAX_PROBE,
            "stage_driver_probe_failed",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_admit_only_defined_combinations() {
        let defaults = Options::parse(&[0]).unwrap();
        assert!(!defaults.overlay && !defaults.xr && !defaults.driver && !defaults.unprivileged);
        let all = Options::parse(&[15]).unwrap();
        assert!(all.overlay && all.xr && all.driver && all.unprivileged);
        for flags in 0_u8..=255 {
            assert_eq!(
                Options::parse(&[flags]).is_ok(),
                matches!(flags, 17 | 49)
                    || (cfg!(feature = "stock-user") && flags == 81)
                    || (cfg!(feature = "stock-wifi") && flags == 209)
                    || (flags < 16 && (flags & 8 == 0 || flags & 1 != 0))
            );
        }
        assert!(Options::parse(&[]).is_err());
        assert!(Options::parse(&[0, 0]).is_err());
    }

    #[test]
    fn usb_requires_its_own_feature_and_marker() {
        let absent = || Err(io::ErrorKind::NotFound.into());
        let present = || Ok(b"1\n".to_vec());
        let direct = Options::parse(&[0]).unwrap();
        assert!(direct.select_storage(present(), present()).is_err());
        assert!(direct.select_storage(absent(), present()).is_err());
        assert_eq!(
            direct.select_storage(absent(), absent()).is_ok(),
            !cfg!(feature = "usb-root")
        );
        #[cfg(feature = "usb-root")]
        {
            let stock = Options::parse(&[81]).unwrap();
            assert!(stock.select_storage(absent(), absent()).is_err());
            assert!(stock.select_storage(present(), present()).is_err());
            assert!(stock.select_storage(absent(), Ok(b"1".to_vec())).is_err());
            if !cfg!(feature = "stock-wifi") {
                assert_eq!(
                    stock.select_storage(absent(), present()).unwrap().source(),
                    c"/dev/sda"
                );
            }
        }
    }

    #[test]
    fn root_profile_selects_only_the_fixed_device() {
        for flags in [0, 1, 2, 4, 15, 17, 49] {
            let options = Options::parse(&[flags]).unwrap();
            let whole = options.select_root(Err(io::ErrorKind::NotFound.into()));
            assert_eq!(whole.unwrap().source(), c"/dev/nvme0n1");
            let gpt = options.select_root(Ok(b"1\n".to_vec()));
            if flags == 0 {
                assert_eq!(gpt.unwrap().source(), c"/dev/nvme0n1p2");
            } else {
                assert_eq!(gpt, Err("invalid_gpt_root_profile"));
            }
        }

        let options = Options::parse(&[0]).unwrap();
        for invalid in [b"".as_slice(), b"1", b"0\n", b"/dev/nvme0n1p1", b"1\n\n"] {
            assert_eq!(
                options.select_root(Ok(invalid.to_vec())),
                Err("invalid_gpt_root_profile")
            );
        }
        assert_eq!(
            options.select_root(Err(io::ErrorKind::PermissionDenied.into())),
            Err("invalid_gpt_root_profile")
        );
    }
}
