// SPDX-License-Identifier: MIT
use super::*;
use crate::plan::Plan;
use std::io::Cursor;

#[test]
fn final_hole_extends_the_sink() {
    let mut file = tempfile::tempfile().unwrap();
    let mut input = vec![0; BLOCK + 4096];
    input[0] = 1;
    copy_file(&input[..], &mut file, input.len() as u64).unwrap();
    file.rewind().unwrap();
    let mut actual = Vec::new();
    file.read_to_end(&mut actual).unwrap();
    assert_eq!(actual, input);
}

#[test]
fn disjoint_roles_and_exact_local_binding() {
    let raw = operation(SMALL);
    assert!(Plan::parse(&raw).is_err());
    let tail = 65 + 4 * 32;
    for offset in [
        0,
        8,
        9,
        17,
        49,
        tail,
        tail + 32,
        tail + 64,
        tail + 96,
        tail + 128,
        tail + 160,
        tail + 192,
        tail + 224,
        tail + 256,
        tail + 288,
        tail + 296,
        tail + 302,
        tail + 303,
        raw.len() - 1,
    ] {
        let mut bad = raw.clone();
        bad[offset] ^= 1;
        assert!(parse(&bad, SMALL).is_err(), "{offset}");
    }
    for role in [0, 1] {
        let mut bad = raw.clone();
        bad[8] = role;
        assert!(parse(&bad, SMALL).is_err());
        assert!(Plan::parse(&bad).is_err());
        for magic in [b"FRICOI01", b"FRICOI02", b"FRICOR01", b"FRICOR02"] {
            bad[..8].copy_from_slice(magic);
            assert!(parse(&bad, SMALL).is_err());
        }
    }
    for end in [0, 8, 64, 65, tail - 1, raw.len() - 1] {
        assert!(parse(&raw[..end], SMALL).is_err());
    }
    assert!(parse(&[&raw[..], b"x"].concat(), SMALL).is_err());
}

#[test]
fn matching_but_invalid_guarded_context_is_rejected() {
    let raw = operation(SMALL);
    let start = raw.len() - binding().len();
    // Truncate capacity to its low word, duplicate a LUN, change mode or break the marker.
    for (offset, value) in [(228, 0), (233, 0), (238, 2), (239, b'!')] {
        let mut bad = raw.clone();
        bad[start + offset] = value;
        assert!(
            Frame::parse(
                &bad,
                expected(SMALL),
                hash(b"fixture geometry"),
                &bad[start..]
            )
            .is_err()
        );
    }
}

#[test]
fn no_unverified_byte_even_on_retry() {
    let raw = operation(SMALL);
    let frame = parse(&raw, SMALL).unwrap();
    for length in [0, BLOCK - 1, BLOCK] {
        let mut bytes = vec![b'A'; length];
        if length == BLOCK {
            bytes[BLOCK - 1] ^= 1;
        }
        let mut wire = Cursor::new(bytes);
        let mut reader = frame.reader(&mut wire);
        let mut out = [77];
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        assert!(reader.read(&mut out).is_err());
        assert!(reader.read(&mut out).is_err());
        assert_eq!(out, [77]);
    }
}

#[test]
fn finite_eof_leaves_control_bytes_unread() {
    let raw = operation(SMALL);
    let frame = parse(&raw, SMALL).unwrap();
    let mut input = vec![b'A'; BLOCK];
    input.extend(vec![b'B'; BLOCK]);
    input.extend([b'D'; 4096]);
    input.extend([b'.', b'!']);
    let mut wire = Cursor::new(input);
    let mut reader = frame.reader(&mut wire);
    let mut bytes = Vec::new();
    assert_eq!(reader.read_to_end(&mut bytes).unwrap() as u64, SMALL);
    assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    assert_eq!(hash(&bytes), frame.expected.sha256);
    assert_eq!(&wire.get_ref()[wire.position() as usize..], b".!");
}

#[test]
fn high_offsets_and_low_word_are_distinct() {
    let raw = operation(MAX);
    assert_eq!(raw.len(), 65 + 2560 * 32 + 64 + binding().len());
    for length in [MAX & 0xffff_ffff, MAX + 4096, MAX - 1, 0, u64::MAX] {
        let mut bad = raw.clone();
        bad[9..17].copy_from_slice(&length.to_le_bytes());
        let mut trusted = expected(MAX);
        trusted.size = length;
        assert!(Frame::parse(&bad, trusted, hash(b"fixture geometry"), &binding()).is_err());
    }
    let frame = parse(&raw, MAX).unwrap();
    for n in [BLOCK - 1, BLOCK] {
        let mut wire = Cursor::new([vec![b'A'; BLOCK], vec![b'B'; BLOCK], vec![b'X'; n]].concat());
        let mut reader = frame.reader(&mut wire);
        let offset = (4u64 << 30) + BLOCK as u64;
        let mut prefix = (&mut reader).take(offset);
        assert_eq!(io::copy(&mut prefix, &mut io::sink()).unwrap(), offset);
        let mut byte = [99];
        assert!(reader.read(&mut byte).is_err());
        assert_eq!(byte, [99]);
    }
}
