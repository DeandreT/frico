// SPDX-License-Identifier: MIT
use super::*;

fn header() -> [u8; 48] {
    let mut bytes = [0; 48];
    bytes[..8].copy_from_slice(b"PCO4FED7");
    bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&7u32.to_le_bytes());
    bytes[16..24].copy_from_slice(&23u64.to_le_bytes());
    bytes[24..32].copy_from_slice(&12u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&4098u64.to_le_bytes());
    bytes[40..].copy_from_slice(&900_000_000u64.to_le_bytes());
    bytes
}

fn generated(churn: bool) -> Option<Sample> {
    let mut h = header();
    snapshot((1, 2), |at, buf| {
        match (at, buf.len()) {
            (0, 48) => buf.copy_from_slice(&h),
            (0, 40) => {
                if churn {
                    h[12] += 1;
                }
                buf.copy_from_slice(&h[..40]);
            }
            (328008, 8) => buf.copy_from_slice(&800_000_000i64.to_le_bytes()),
            (328120, 4) => buf.copy_from_slice(&1u32.to_le_bytes()),
            _ => panic!("unexpected read"),
        }
        Some(())
    })
}

#[test]
fn fixed_ranges_and_discontinuities() {
    assert!(generated(true).is_none());
    let mut s = generated(false).unwrap();
    assert_eq!(s.counts, [12, 23, 4098]);
    let mut h = History::default();
    assert_eq!(
        h.project(Ok(s), 900_000_000),
        "initialized baseline unknown unknown unknown unknown unknown recent"
    );
    s.counts = [13, 23, 4099];
    assert_eq!(
        h.project(Ok(s), 950_000_000),
        "initialized same advancing stationary unknown unknown unknown recent"
    );
    s.pose = Some((950_000_000, 0));
    s.counts[2] += 1;
    assert_eq!(
        h.project(Ok(s), 1_149_999_999),
        "initialized same stationary stationary advancing fresh zero recent"
    );
    s.pose = Some((950_000_000, 1));
    s.counts[2] += 1;
    assert_eq!(
        h.project(Ok(s), 1_150_000_000),
        "initialized same stationary stationary advancing stale positive recent"
    );
    s.generation += 1;
    assert!(h.project(Ok(s), 1_200_000_000).contains("changed unknown"));
    // A result still in flight from the old generation arrives after attachment.
    s.pose = Some((1_199_999_999, 1));
    s.counts[2] += 1;
    assert_eq!(
        h.project(Ok(s), 1_300_000_000),
        "initialized same stationary stationary unknown unknown unknown recent"
    );
    s.pose = Some((1_310_000_000, 1));
    s.counts[2] += 1;
    assert_eq!(
        h.project(Ok(s), 1_320_000_000),
        "initialized same stationary stationary advancing fresh positive recent"
    );
    s.pose = Some((2_000_000_000, 1));
    s.counts[2] += 1;
    assert!(
        h.project(Ok(s), 1_400_000_000)
            .ends_with("unknown unknown unknown recent")
    );
    s.identity.1 += 1;
    assert!(h.project(Ok(s), 1_500_000_000).contains("replaced unknown"));
    s.counts[1] = 0;
    assert!(h.project(Ok(s), 1_600_000_000).contains("reset unknown"));
    assert!(
        h.project(Err("absent"), 1_700_000_000)
            .starts_with("absent unknown")
    );
    assert!(h.project(Ok(s), 1_900_000_000).ends_with("unknown old"));
    s.generation = 0;
    assert!(h.project(Ok(s), 2_000_000_000).contains("waiting unknown"));
}

#[test]
fn short_or_changing_read_is_unknown() {
    for field in [0, 8, 12, 16, 24, 32] {
        assert!(
            snapshot((1, 1), |at, b| {
                if at == 0 {
                    b.copy_from_slice(&header()[..b.len()]);
                    if field < 12 || b.len() == 40 {
                        b[field] ^= 1;
                    }
                }
                Some(())
            })
            .is_none()
        );
    }
    for fail in 0..4 {
        let mut index = 0;
        assert!(
            snapshot((1, 1), |at, b| {
                if index == fail {
                    return None;
                }
                index += 1;
                if at == 0 {
                    b.copy_from_slice(&header()[..b.len()]);
                }
                Some(())
            })
            .is_none()
        );
    }
}

#[test]
fn generated_tmpfs_only() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = std::env::temp_dir().join(format!("frico-stock-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("synthetic");
    let m = dir.metadata().unwrap();
    let read = || feed(&path, m.uid(), m.gid());
    assert_eq!(read().err(), Some("absent"));
    let f = File::create_new(&path).unwrap();
    f.set_permissions(fs::Permissions::from_mode(0o660))
        .unwrap();
    f.set_len(SIZE).unwrap();
    f.write_all_at(&header(), 0).unwrap();
    assert_eq!(read().unwrap().counts, [12, 23, 4098]);
    f.set_len(12).unwrap();
    assert_eq!(read().err(), Some("invalid"));
    fs::remove_file(&path).unwrap();
    symlink("missing", &path).unwrap();
    assert_eq!(read().err(), Some("invalid"));
    fs::remove_file(&path).unwrap();
    assert_eq!(cdsp(&dir), Some("absent"));
    let node = dir.join("remoteproc3");
    fs::create_dir(&node).unwrap();
    fs::write(node.join("name"), "cdsp\n").unwrap();
    fs::write(node.join("state"), "crashed\n").unwrap();
    assert_eq!(cdsp(&dir), Some("crashed"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unit_order_and_failures() {
    let data = b"Id=pico4-slamd.service\nLoadState=loaded\nActiveState=activating\nSubState=auto-restart\n\nId=pico4-cdsp.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\n\nId=pico4-cdsprpcd.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nConditionResult=no\nConditionTimestampMonotonic=12\n";
    assert_eq!(services(data).unwrap(), "failed skipped restarting");
    assert!(services(&data[..70]).is_none());
}
