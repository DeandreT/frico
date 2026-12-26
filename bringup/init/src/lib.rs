// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

#![deny(unsafe_op_in_unsafe_fn)]

pub mod policy;

#[cfg(test)]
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
