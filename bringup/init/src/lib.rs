// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

#![deny(unsafe_op_in_unsafe_fn)]

pub mod policy;

// Exercise the production reporter with ordinary files on a Linux host.
#[cfg(all(test, target_os = "linux"))]
extern crate self as diag_init;
#[cfg(all(test, target_os = "linux"))]
const BOOTLOADER_TRIAL: bool = false;
#[cfg(all(test, target_os = "linux"))]
pub mod gadget;
#[cfg(all(test, target_os = "linux"))]
pub mod physical;

#[cfg(all(test, target_os = "linux"))]
use gadget::udc;
#[cfg(all(test, not(target_os = "linux")))]
#[path = "gadget/udc.rs"]
mod udc;

#[cfg(all(
    target_os = "linux",
    any(test, all(target_arch = "aarch64", target_endian = "little"))
))]
pub mod early;

#[cfg(all(
    target_os = "linux",
    any(test, all(target_arch = "aarch64", target_endian = "little"))
))]
pub mod sensors;
#[cfg(all(
    target_os = "linux",
    any(test, all(target_arch = "aarch64", target_endian = "little"))
))]
mod sysfs;

#[cfg(test)]
mod udc_tests {
    use crate::policy::gadget_window;
    use crate::udc::bind;
    use std::cell::Cell;
    use std::io;
    use std::time::Duration;

    #[test]
    fn expires_during_open_without_writing() {
        let now = Cell::new(Duration::from_millis(749));
        let allowed = || gadget_window(now.get(), Some(Duration::ZERO), false);
        let mut sink = Vec::new();
        assert!(allowed());
        let bound = bind(
            || {
                now.set(Duration::from_millis(750));
                Ok(&mut sink)
            },
            allowed,
            b"dummy_udc.0",
        )
        .unwrap();
        assert!(!bound);
        assert!(sink.is_empty());
    }

    #[test]
    fn single_exact_write_or_error() {
        let mut sink = Vec::new();
        assert!(bind(|| Ok(&mut sink), || true, b"dummy_udc.0").unwrap());
        assert_eq!(sink, b"dummy_udc.0");
        let mut short = [0; 2];
        let error = bind(|| Ok(&mut short[..]), || true, b"dummy_udc.0").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert_eq!(&short, b"du");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod reporter_tests {
    use crate::gadget::report_link;
    use crate::physical::RECEIPT;
    use crate::policy::Stop;

    #[test]
    fn late_attach_and_reconnect_get_the_selected_receipt() {
        let mut output = Vec::new();
        let mut last = None;
        let mut report = |link| {
            report_link(&mut output, None, &mut last, link, "registered_down").unwrap();
            String::from_utf8(std::mem::take(&mut output)).unwrap()
        };
        assert!(!report("unavailable").contains("PID1"));
        assert!(!report("enumerating").contains("PID1"));
        assert!(report("configured").ends_with(RECEIPT));
        assert_eq!(report("configured"), RECEIPT);
        assert!(!report("not_attached").contains("PID1"));
        assert!(report("configured").ends_with(RECEIPT));
    }

    #[test]
    fn unexpected_ncm_up_stops_before_any_receipt() {
        let mut output = Vec::new();
        assert_eq!(
            report_link(&mut output, None, &mut None, "configured", "unexpected_up"),
            Err(Stop::Gadget)
        );
        assert!(output.is_empty());
    }
}
