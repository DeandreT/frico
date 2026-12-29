// SPDX-License-Identifier: MIT
use super::*;
use std::cell::Cell;
use std::path::PathBuf;

const MAIN: Main = Main {
    pid: 42,
    start_us: 900,
    restarts: 2,
    process_ticks: 10,
    exe: (1, 2),
};
const UNKNOWN: &str = "unavailable";

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn event(root: &Path, index: u32, up: bool) {
    let dir = root.join(format!("sys/class/input/event{index}"));
    let input = dir.join("device");
    fs::create_dir_all(input.join("id")).unwrap();
    fs::create_dir(input.join("capabilities")).unwrap();
    let (name, ids, key) = if up {
        ("pm8941_resin", ["0000"; 4], "8000000000000 0")
    } else {
        (
            "gpio-keys",
            ["0019", "0001", "0001", "0100"],
            "4000000000000 0",
        )
    };
    fs::write(dir.join("dev"), format!("13:{}\n", index + 64)).unwrap();
    fs::write(input.join("name"), format!("{name}\n")).unwrap();
    fs::write(input.join("capabilities/key"), format!("{key}\n")).unwrap();
    for (field, value) in ["bustype", "vendor", "product", "version"]
        .into_iter()
        .zip(ids)
    {
        fs::write(input.join("id").join(field), format!("{value}\n")).unwrap();
    }
}

fn fixture() -> Fixture {
    let root = std::env::temp_dir().join(format!(
        "v-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::create_dir(&root).unwrap();
    let f = Fixture(root);
    event(&f.0, 7, true);
    event(&f.0, 2, false);
    let dir = f.0.join("proc/42/fd");
    fs::create_dir_all(&dir).unwrap();
    for fd in 0..5 {
        fs::write(dir.join(fd.to_string()), []).unwrap();
    }
    f
}

fn character(path: &Path) -> Option<Option<Node>> {
    let index = match path.file_name()?.to_str()? {
        "event7" | "1" | "3" => 7,
        "event2" | "2" => 2,
        "event5" => 5,
        "0" => return Some(None),
        "4" => 9,
        _ => return None,
    };
    Some(Some(Node {
        fs: 8,
        inode: index as u64 + 900,
        rdev: libc::makedev(13, index + 64),
    }))
}

#[test]
fn split_keys_duplicates_and_unrelated_descriptors() {
    let f = fixture();
    assert_eq!(observe(&f.0, &character, || Some(MAIN)), "same 2 1");
    let other_inode = |path: &Path| {
        let mut node = character(path)?;
        if path.ends_with("fd/2") {
            node.as_mut()?.inode += 1;
        }
        Some(node)
    };
    assert_eq!(observe(&f.0, &other_inode, || Some(MAIN)), UNKNOWN);
    fs::remove_file(f.0.join("proc/42/fd/2")).unwrap();
    assert_eq!(observe(&f.0, &character, || Some(MAIN)), "same 2 0");
    fs::remove_dir_all(f.0.join("sys/class/input/event2")).unwrap();
    assert_eq!(observe(&f.0, &character, || Some(MAIN)), "same 2 missing");
}

#[test]
fn uncertain_identity_suppresses_counts() {
    let f = fixture();
    let dir = f.0.join("sys/class/input/event7");
    for (field, bad) in [
        ("dev", "13:66"),
        ("device/id/bustype", "0006"),
        ("device/capabilities/key", "4000000000000 0"),
        ("device/capabilities/key", "c000000000000 0"),
        ("device/capabilities/key", "8000000000000 1"),
        ("device/capabilities/key", "private-data"),
    ] {
        let path = dir.join(field);
        let good = fs::read(&path).unwrap();
        fs::write(&path, bad).unwrap();
        assert_eq!(observe(&f.0, &character, || Some(MAIN)), UNKNOWN);
        fs::write(path, good).unwrap();
    }
    event(&f.0, 5, true);
    assert_eq!(observe(&f.0, &character, || Some(MAIN)), UNKNOWN);
}

#[test]
fn replacement_or_partial_scan_is_never_zero() {
    let f = fixture();
    for new in [
        Main { pid: 43, ..MAIN },
        Main {
            process_ticks: 11,
            ..MAIN
        },
        Main {
            restarts: 3,
            ..MAIN
        },
        Main {
            start_us: 901,
            ..MAIN
        },
    ] {
        let mut pair = [MAIN, new].into_iter();
        assert_eq!(observe(&f.0, &character, || pair.next()), "changed");
    }
    assert_eq!(observe(&f.0, &character, || None), UNKNOWN);
    let partial = |p: &Path| {
        if p.ends_with("fd/4") {
            None
        } else {
            character(p)
        }
    };
    assert_eq!(observe(&f.0, &partial, || Some(MAIN)), UNKNOWN);
    let seen = Cell::new(false);
    let change = |p: &Path| {
        let mut node = character(p)?;
        if p.ends_with("event7") && seen.replace(true) {
            node.as_mut()?.inode += 1;
        }
        Some(node)
    };
    assert_eq!(observe(&f.0, &change, || Some(MAIN)), UNKNOWN);
}

const UNIT_DATA: &str = "Names=gamescope-session.service\nLoadState=loaded\nType=notify\nActiveState=active\nSubState=running\nMainPID=42\nNRestarts=2\nExecMainStartTimestampMonotonic=900\n";

pub(crate) fn paired() -> String {
    let f = fixture();
    let proc = f.0.join("proc/42");
    let uid = fs::metadata(&proc).unwrap().uid();
    fs::create_dir_all(f.0.join("usr/bin")).unwrap();
    let exe = f.0.join("usr/bin/gamescope");
    fs::write(&exe, []).unwrap();
    std::os::unix::fs::symlink(&exe, proc.join("exe")).unwrap();
    fs::write(
        proc.join("stat"),
        format!("42 (a ) b) S {}10 0\n", "0 ".repeat(18)),
    )
    .unwrap();
    let manager = UNIT_DATA.replace(UNIT, MANAGER);
    assert!(sample_at(&f.0, uid, &manager, || panic!()).is_none());
    let dir = f.0.join("run/user/1000/systemd");
    fs::create_dir_all(&dir).unwrap();
    let _socket = std::os::unix::net::UnixDatagram::bind(dir.join("private")).unwrap();
    assert!(sample_at(&f.0, uid, "", || panic!()).is_none());
    assert!(sample_at(&f.0, uid ^ 1, &manager, || panic!()).is_none());
    let id = || sample_at(&f.0, uid, &manager, || UNIT_DATA.into());
    let sample = id().unwrap();
    assert_eq!(
        (sample.process_ticks, sample.start_us, sample.restarts),
        (10, 900, 2)
    );
    assert!(character_node(&exe) == Some(None));
    assert!(character_node(&proc.join("absent")).is_none());
    let report = observe(&f.0, &character, id);
    validated(format!("{report}\n").as_bytes()).unwrap()
}

#[test]
fn checked_metadata_and_reply() {
    assert_eq!(paired(), "same 2 1");
    assert!(running(&UNIT_DATA.replace(UNIT, MANAGER), MANAGER).is_some());
    for bad in [
        "same 2 1",
        "same 0 01\n",
        "same 1 4096\n",
        "same 1 1\nextra\n",
        "same private 1\n",
    ] {
        assert!(validated(bad.as_bytes()).is_none());
    }
    let f = fixture();
    let proc = f.0.join("proc/42");
    let uid = fs::metadata(&proc).unwrap().uid();
    fs::create_dir_all(f.0.join("usr/bin")).unwrap();
    let exe = f.0.join("usr/bin/gamescope");
    fs::write(&exe, []).unwrap();
    fs::hard_link(&exe, proc.join("exe")).unwrap();
    fs::write(
        proc.join("stat"),
        format!("42 (task) R {}10 0\n", "0 ".repeat(18)),
    )
    .unwrap();
    assert!(identity(&f.0, UNIT_DATA, uid).is_some());
    assert!(identity(&f.0, UNIT_DATA, uid ^ 1).is_none());
    for (from, to) in [
        ("notify", "simple"),
        ("loaded", "error"),
        ("running", "dead"),
        ("MainPID=42", "MainPID=42\nMainPID=42"),
        ("NRestarts=2", ""),
        ("900", "0"),
        (UNIT, "other"),
    ] {
        assert!(identity(&f.0, &UNIT_DATA.replace(from, to), uid).is_none());
    }
    fs::write(proc.join("stat"), "42 (task) R 0").unwrap();
    assert!(identity(&f.0, UNIT_DATA, uid).is_none());
    let seen = Cell::new(false);
    let raced = |p: &Path| {
        if p.ends_with("fd/2") && seen.replace(true) {
            return Some(None);
        }
        character(p)
    };
    assert_eq!(observe(&f.0, &raced, || Some(MAIN)), UNKNOWN);
}
