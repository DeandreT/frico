// SPDX-License-Identifier: MIT

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use artifact_integrity::digest::Sha256Digest;
use rustix::{fs as unix, net};
use system_volume::{Filesystem, Selector, select};

const SMALL: u64 = 72 << 20;
const PICKED_NAME: &str = "demo-system";
const FABRICATED_DISK: u64 = 6 << 30;
const FABRICATED_OFFSET: u64 = (384 << 20) + 11 * 4096;
const SELECTOR_CEILING: u64 = 5 << 30;
const FABRICATED_INCOMPAT: u64 = (1 << 0) | (1 << 4) | (1 << 6) | (1 << 8);
// Invented partition placements; only the selected length comes from the policy ceiling.
const FABRICATED_LAYOUT: [(u64, u64, &str); 5] = [
    (2 << 20, 16 << 20, "demo-bootstrap"),
    (64 << 20, 24 << 20, "demo-assets"),
    (FABRICATED_OFFSET, SELECTOR_CEILING, PICKED_NAME),
    (SELECTOR_CEILING + (640 << 20), 32 << 20, "demo-journal"),
    (SELECTOR_CEILING + (832 << 20), 48 << 20, "demo-scratch"),
];

fn put(out: &mut [u8], at: usize, value: u64, size: usize) {
    out[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
}

fn checksum(file: File) -> Sha256Digest {
    artifact_integrity::confined::hash_regular_bounded(file.as_fd(), 8 << 30)
        .unwrap()
        .0
}

fn gpt(file: &File, disk: u64, entries: &[(u64, u64, &str)]) {
    let last = disk / 512 - 1;
    file.set_len(disk).unwrap();
    let mut mbr = [0; 512];
    mbr[450] = 0xee;
    put(&mut mbr, 454, 1, 4);
    put(&mut mbr, 458, last, 4);
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    file.write_all_at(&mbr, 0).unwrap();
    let mut table = [0; 16_384];
    for (index, &(offset, length, name)) in entries.iter().enumerate() {
        let part = &mut table[index * 128..][..128];
        part[0] = 1;
        part[16] = index as u8 + 1;
        put(part, 32, offset / 512, 8);
        put(part, 40, (offset + length) / 512 - 1, 8);
        for (i, unit) in name.encode_utf16().enumerate() {
            put(part, 56 + 2 * i, u64::from(unit), 2);
        }
    }
    for (here, there, at) in [(1, last, 2), (last, 1, last - 32)] {
        let mut header = [0; 512];
        header[..8].copy_from_slice(b"EFI PART");
        header[56] = 1;
        for (offset, value, length) in [
            (8, 65536, 4),
            (12, 92, 4),
            (24, here, 8),
            (32, there, 8),
            (40, 34, 8),
            (48, last - 33, 8),
            (72, at, 8),
            (80, 128, 4),
            (84, 128, 4),
            (88, u64::from(crc32fast::hash(&table)), 4),
        ] {
            put(&mut header, offset, value, length);
        }
        let crc = crc32fast::hash(&header[..92]);
        put(&mut header, 16, u64::from(crc), 4);
        file.write_all_at(&header, here * 512).unwrap();
        file.write_all_at(&table, at * 512).unwrap();
    }
}

fn superblock(offset: u64, length: u64, flags: u64) -> [u8; 4096] {
    let mut b = [0; 4096];
    b[32] = 11;
    b[64..72].copy_from_slice(b"_BHRfS_M");
    b[267] = 22;
    b[283] = 11;
    b[819] = 228;
    b[892] = 22;
    for (at, value, width) in [
        (48, offset, 8),
        (56, 1, 8),
        (72, 3, 8),
        (80, 1 << 20, 8),
        (88, 2 << 20, 8),
        (112, length, 8),
        (136, 1, 8),
        (144, 4096, 4),
        (148, 16_384, 4),
        (156, 4096, 4),
        (160, 97, 4),
        (164, 3, 8),
        (180, 3, 8),
        (188, flags, 8),
        (201, 1, 8),
        (209, length, 8),
        (233, 4096, 4),
        (811, 256, 8),
        (820, 2 << 20, 8),
        (828, 1 << 20, 8),
        (836, 2, 8),
        (844, 65_536, 8),
        (852, 2, 8),
        (868, 4096, 4),
        (872, 1, 2),
        (876, 1, 8),
        (884, 4 << 20, 8),
    ] {
        put(&mut b, at, value, width);
    }
    // Independent, non-reflected CRC32C, reflecting bytes before/after processing.
    let mut crc = u32::MAX;
    for &byte in &b[32..] {
        crc ^= u32::from(byte.reverse_bits()) << 24;
        for _ in 0..8 {
            crc = (crc << 1) ^ if crc >> 31 != 0 { 0x1edc_6f41 } else { 0 };
        }
    }
    put(&mut b, 0, u64::from(!crc.reverse_bits()), 4);
    b
}

fn fixture(file: &File, disk: u64, entries: &[(u64, u64, &str)], selector: &Selector) {
    gpt(file, disk, entries);
    for mirror in [64 << 10, 64 << 20] {
        file.write_all_at(
            &superblock(mirror, selector.volume_bytes, FABRICATED_INCOMPAT),
            selector.offset_bytes + mirror,
        )
        .unwrap();
    }
}

fn selector(offset: u64, length: u64) -> Selector {
    Selector {
        name: PICKED_NAME.to_owned(),
        offset_bytes: offset,
        volume_bytes: length,
        filesystem: Filesystem::Btrfs,
    }
}

fn create(path: &Path) -> File {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap()
}

#[test]
fn large_disk_geometry_with_independent_synthetic_features() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("geometry.img");
    let choice = selector(FABRICATED_OFFSET, SELECTOR_CEILING);
    fixture(&create(&path), FABRICATED_DISK, &FABRICATED_LAYOUT, &choice);
    let result = select(&path, checksum(File::open(&path).unwrap()), &choice).unwrap();
    let report = serde_json::to_value(result.into_parts().1).unwrap();
    assert_eq!(report["volume_bytes"], SELECTOR_CEILING);
    assert_eq!(report["geometry"]["incompat"], FABRICATED_INCOMPAT);
}

#[test]
fn rejects_structure_corruption_before_handoff() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("negative.img");
    let choice = selector(1 << 20, SMALL);
    let size = SMALL + (2 << 20);
    let file = create(&path);
    let root = (choice.offset_bytes, SMALL, PICKED_NAME);
    let wrong_pin = Sha256Digest::of(b"not the image");
    let reject = |expected: &str| {
        let error = select(&path, wrong_pin, &choice).err().unwrap();
        assert!(error.to_string().contains(expected), "{error}");
    };
    for (extras, error) in [
        (
            vec![(SMALL + (1 << 20), 512, PICKED_NAME)],
            "duplicate GPT name",
        ),
        (
            vec![(choice.offset_bytes + 512, 512, "other")],
            "overlapping",
        ),
        (
            vec![(size, 512, "outside")],
            "invalid or duplicate GPT entry",
        ),
    ] {
        let mut entries = vec![root];
        entries.extend(extras);
        fixture(&file, size, &entries, &choice);
        reject(error);
    }
    fixture(&file, size, &[(root.0, root.1, "demo-other")], &choice);
    reject("not found");
    fixture(&file, size, &[(root.0 + 512, root.1, root.2)], &choice);
    reject("geometry");
    for (offset, error) in [
        (512 + 16, "invalid GPT header"),
        (1024 + 16, "primary GPT table CRC"),
        (size - 512 + 16, "invalid GPT header"),
        (size - 512 - 16_384, "GPT backup"),
        (choice.offset_bytes + (64 << 10) + 44, "Btrfs superblock"),
        (choice.offset_bytes + (64 << 20) + 44, "Btrfs superblock"),
    ] {
        fixture(&file, size, &[root], &choice);
        let mut byte = [0];
        file.read_exact_at(&mut byte, offset).unwrap();
        file.write_all_at(&[byte[0] ^ 1], offset).unwrap();
        reject(error);
    }
    fixture(&file, size, &[root], &choice);
    file.write_all_at(&superblock(64 << 20, SMALL, 1 << 63), root.0 + (64 << 20))
        .unwrap();
    reject("unsupported Btrfs");
    fixture(&file, size, &[root], &choice);
    file.set_len(size + 1).unwrap();
    reject("trailing bytes");
    file.set_len(size - 1).unwrap();
    reject("fill whole buffer");
    file.set_len(size).unwrap();
    fixture(&file, size, &[root], &choice);
    reject("SHA-256 pin");
    let link = |name, target: &Path| {
        let link = temp.path().join(name);
        std::os::unix::fs::symlink(target, &link).unwrap();
        link
    };
    let pin = checksum(File::open(&path).unwrap());
    let alias = link("alias", temp.path()).join("negative.img");
    let dir = temp.path().join("nonregular.img");
    fs::create_dir(&dir).unwrap();
    for denied in [
        link("link.img", &path),
        alias,
        dir.join("../negative.img"),
        dir,
    ] {
        assert!(select(&denied, pin, &choice).is_err(), "{denied:?}");
    }
}

fn run_cli(cwd: &Path, path: &Path, choice: &Selector) -> (serde_json::Value, File) {
    let (receiver, sender) = net::socketpair(
        net::AddressFamily::UNIX,
        net::SocketType::SEQPACKET,
        net::SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let fd = sender.as_raw_fd();
    let pin = checksum(File::open(cwd.join(path)).unwrap());
    let mut command = Command::new(env!("CARGO_BIN_EXE_system-volume"));
    command.current_dir(cwd).args(["--image"]).arg(path).args([
        "--image-sha256",
        &pin.to_string(),
        "--partition-name",
        &choice.name,
        "--partition-offset-bytes",
        &choice.offset_bytes.to_string(),
        "--volume-bytes",
        &choice.volume_bytes.to_string(),
        "--filesystem",
        "btrfs",
    ]);
    // Only the dedicated test socket is made inheritable in the child.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(fd, 3) == 3 && libc::fcntl(3, libc::F_SETFD, 0) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        })
    };
    assert!(command.status().unwrap().success());
    drop(sender);
    let mut bytes = [0; 1024];
    let mut storage = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = net::RecvAncillaryBuffer::new(&mut storage);
    let msg = net::recvmsg(
        &receiver,
        &mut [io::IoSliceMut::new(&mut bytes)],
        &mut control,
        net::RecvFlags::CMSG_CLOEXEC,
    )
    .unwrap();
    assert!(
        !msg.flags
            .intersects(net::ReturnFlags::TRUNC | net::ReturnFlags::CTRUNC)
    );
    let Some(net::RecvAncillaryMessage::ScmRights(mut fds)) = control.drain().next() else {
        panic!("no volume FD")
    };
    let fd = fds.next().unwrap();
    assert!(fds.next().is_none());
    assert_eq!(
        unix::fcntl_getfl(&fd).unwrap() & unix::OFlags::ACCMODE,
        unix::OFlags::RDONLY
    );
    assert!(unix::fcntl_get_seals(&fd).unwrap().contains(
        unix::SealFlags::WRITE
            | unix::SealFlags::GROW
            | unix::SealFlags::SHRINK
            | unix::SealFlags::SEAL
    ));
    let volume = File::from(fd);
    let metadata = volume.metadata().unwrap();
    assert!(metadata.is_file() && metadata.len() == choice.volume_bytes);
    (serde_json::from_slice(&bytes[..msg.bytes]).unwrap(), volume)
}

#[test]
fn real_btrfs_raw_and_compressed_cli_and_stable_fd() {
    let mkfs = Path::new("/usr/bin/mkfs.btrfs");
    if !mkfs.is_file() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let volume_path = temp.path().join("mkfs.raw");
    let length = 128 << 20;
    let volume = create(&volume_path);
    volume.set_len(length).unwrap();
    assert!(
        Command::new(mkfs)
            .args([
                "-f", "-q", "-K", "--csum", "crc32c", "-s", "4096", "-n", "16384"
            ])
            .arg(&volume_path)
            .status()
            .unwrap()
            .success()
    );
    let raw = temp.path().join("fixture.img");
    let choice = selector(1 << 20, length);
    let image = create(&raw);
    gpt(
        &image,
        length + (2 << 20),
        &[(choice.offset_bytes, length, PICKED_NAME)],
    );
    for offset in (0..length).step_by(1024 * 1024) {
        let mut data = vec![0; 1024 * 1024];
        volume.read_exact_at(&mut data, offset).unwrap();
        if data.iter().any(|&b| b != 0) {
            image
                .write_all_at(&data, choice.offset_bytes + offset)
                .unwrap();
        }
    }
    let expected = checksum(volume);
    let (raw_report, read_only) = run_cli(temp.path(), &raw, &choice);
    assert_eq!(raw_report["volume_sha256"], expected.to_string());
    assert_eq!(raw_report["geometry"]["node_bytes"], 16_384);
    let bz = temp.path().join("fixture.img.bz2");
    assert!(
        Command::new("/usr/bin/bzip2")
            .arg("-c")
            .arg(&raw)
            .stdout(Stdio::from(create(&bz)))
            .status()
            .unwrap()
            .success()
    );
    let (bz_report, _) = run_cli(temp.path(), Path::new("./fixture.img.bz2"), &choice);
    assert_eq!(bz_report["volume_sha256"], raw_report["volume_sha256"]);
    let encoded = fs::read(&bz).unwrap();
    for altered in [
        &encoded[..encoded.len() - 1],
        &[&encoded[..], b"tail"].concat(),
        &[&encoded[..], &encoded[..]].concat(),
    ] {
        fs::write(&bz, altered).unwrap();
        assert!(select(&bz, Sha256Digest::of(altered), &choice).is_err());
    }
    fs::rename(&raw, temp.path().join("orig.img")).unwrap();
    fs::write(&raw, b"replacement").unwrap();
    assert!(
        select(
            &raw,
            Sha256Digest::parse_pin(raw_report["source_sha256"].as_str().unwrap()).unwrap(),
            &choice
        )
        .is_err()
    );
    assert_eq!(checksum(read_only), expected);
}
