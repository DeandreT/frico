// SPDX-License-Identifier: MIT

use std::io::{Seek, Write};
use std::os::fd::AsFd;

use artifact_integrity::confined::{
    BoundedReadError, hash_regular_bounded, hash_regular_from_start, read_regular_bounded,
    read_regular_from_start,
};
use artifact_integrity::digest::Sha256Digest;
use tempfile::tempfile;

#[test]
fn positioned_checks_preserve_the_callers_descriptor_offset() {
    let mut file = tempfile().unwrap();
    file.write_all(b"abc").unwrap();
    file.seek(std::io::SeekFrom::Start(1)).unwrap();
    assert_eq!(
        hash_regular_from_start(file.as_fd(), 3).unwrap(),
        (Sha256Digest::of(b"abc"), 3)
    );
    assert_eq!(read_regular_from_start(file.as_fd(), 3).unwrap(), b"abc");
    assert_eq!(file.stream_position().unwrap(), 1);
    assert_eq!(
        hash_regular_bounded(file.as_fd(), 3).unwrap(),
        (Sha256Digest::of(b"bc"), 2)
    );
    assert_eq!(file.stream_position().unwrap(), 3);
    assert_eq!(
        read_regular_bounded(file.as_fd(), 2),
        Err(BoundedReadError::TooLarge { size: 3 })
    );
}

#[test]
fn digest_policies_remain_distinct() {
    let lower = "a".repeat(64);
    let upper = lower.to_ascii_uppercase();
    let expected = Sha256Digest::parse_strict(&lower).unwrap();
    assert!(Sha256Digest::parse_strict(&upper).is_err());
    assert_eq!(Sha256Digest::parse_hex(&upper), Ok(expected));
    assert!(Sha256Digest::parse_hex(&format!(" {upper}")).is_err());
    assert_eq!(
        Sha256Digest::parse_pin(&format!("\u{1c}{upper}\u{00a0}")),
        Ok(expected)
    );
}
