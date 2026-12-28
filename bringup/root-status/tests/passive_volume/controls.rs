// SPDX-License-Identifier: MIT
use super::*;
use std::cell::Cell;
use std::path::PathBuf;

const MAIN: Main = Main {
    pid: 42,
    start_us: 900,
    restarts: 2,
    process_ticks: 10,
};
const UNKNOWN: &str = "main=same up=unknown down=unknown up_fds=? down_fds=?";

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
        "frico-volume-{}-{:?}",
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
    assert_eq!(
        observe(&f.0, &character, || Some(MAIN)),
        "main=same up=expected down=expected up_fds=2 down_fds=1"
    );
    let other_inode = |path: &Path| {
        let mut node = character(path)?;
        if path.ends_with("fd/2") {
            node.as_mut()?.inode += 1;
        }
        Some(node)
    };
    assert_eq!(
        observe(&f.0, &other_inode, || Some(MAIN)),
        "main=same up=expected down=expected up_fds=2 down_fds=0"
    );
    fs::remove_dir_all(f.0.join("sys/class/input/event2")).unwrap();
    assert_eq!(
        observe(&f.0, &character, || Some(MAIN)),
        "main=same up=expected down=missing up_fds=2 down_fds=?"
    );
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
        assert_eq!(
            observe(&f.0, &character, || pair.next()),
            "main=changed up=expected down=expected up_fds=? down_fds=?"
        );
    }
    assert_eq!(
        observe(&f.0, &character, || None),
        "main=unknown up=expected down=expected up_fds=? down_fds=?"
    );
    let partial = |p: &Path| {
        if p.ends_with("fd/4") {
            None
        } else {
            character(p)
        }
    };
    assert_eq!(
        observe(&f.0, &partial, || Some(MAIN)),
        "main=same up=expected down=expected up_fds=? down_fds=?"
    );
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
