// SPDX-License-Identifier: MIT
//! Fixed local adapter only. No discovery or ObjectManager enumeration.
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::Stdio;

const OWNER: &[&str] = &[
    "org.freedesktop.DBus",
    "/org/freedesktop/DBus",
    "org.freedesktop.DBus",
    "NameHasOwner",
    "s",
    "org.bluez",
];
const POWER: &[&str] = &[
    "org.bluez",
    "/org/bluez/hci0",
    "org.freedesktop.DBus.Properties",
    "Get",
    "ss",
    "org.bluez.Adapter1",
    "Powered",
];

fn call(args: &[&str]) -> Option<Vec<u8>> {
    let mut child = crate::probes::user_command()?
        .args([
            "-k",
            "1",
            "2",
            "/usr/bin/busctl",
            "--system",
            "--no-pager",
            "--auto-start=no",
            "--allow-interactive-authorization=no",
            "--timeout=1s",
            "call",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut data = Vec::new();
    let read = child.stdout.take()?.take(32).read_to_end(&mut data);
    let status = child.wait().ok()?;
    read.ok()?;
    status.success().then_some(data)
}

fn blocks(adapter: &Path) -> Option<[char; 2]> {
    // Only the rfkill child of this controller can establish its block state.
    let switches = adapter.parent()?.parent()?.join("rfkill");
    let controller = adapter.canonicalize().ok()?;
    let mut found = None;
    for (i, entry) in fs::read_dir(switches).ok()?.enumerate() {
        if i >= 64 {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(index) = name.to_str()?.strip_prefix("rfkill") else {
            continue;
        };
        if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        if fs::read(path.join("type")).ok()? != b"bluetooth\n" {
            continue;
        }
        if found.is_some() || path.canonicalize().ok()?.parent()? != controller {
            return None;
        }
        found = Some(
            ["soft", "hard"].map(|field| match fs::read(path.join(field)).as_deref() {
                Ok(b"1\n") => '1',
                Ok(b"0\n") => '0',
                _ => '?',
            }),
        );
    }
    found
}

fn observe(class: &Path, mut query: impl FnMut(&[&str]) -> Option<Vec<u8>>) -> String {
    let adapter = class.join("hci0");
    let mut bits = ['?'; 5];
    match adapter.try_exists() {
        Ok(true) if adapter.is_dir() => {
            bits[0] = '1';
            if let Some([soft, hard]) = blocks(&adapter) {
                bits[3] = soft;
                bits[4] = hard;
            }
        }
        Ok(false)
            if class.is_dir()
                && fs::symlink_metadata(&adapter)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            bits[0] = '0'
        }
        _ => {}
    }
    match query(OWNER).as_deref() {
        Some(b"b false\n") => bits[1] = '0',
        Some(b"b true\n") => {
            bits[1] = '1';
            if bits[0] == '1' {
                bits[2] = match query(POWER).as_deref() {
                    Some(b"v b true\n") => '1',
                    Some(b"v b false\n") => '0',
                    _ => '?',
                };
            }
        }
        _ => {}
    }
    bits.into_iter().collect()
}

pub(super) fn snapshot() -> String {
    observe(Path::new("/sys/class/bluetooth"), call)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_adapter_and_independent_blocks() {
        let base = std::env::temp_dir().join(format!("frico-bt-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let root = base.join("bluetooth");
        let owner = |args: &[&str]| {
            assert_eq!(args, OWNER);
            Some(b"b true\n".to_vec())
        };
        assert_eq!(observe(&root, owner), "?1???");
        fs::create_dir(&root).unwrap();
        assert_eq!(observe(&root, owner), "01???");
        let rf = root.join("hci0/rfkill5");
        fs::create_dir_all(&rf).unwrap();
        fs::create_dir(base.join("rfkill")).unwrap();
        std::os::unix::fs::symlink(&rf, base.join("rfkill/rfkill5")).unwrap();
        fs::write(rf.join("type"), "bluetooth\n").unwrap();
        fs::write(rf.join("soft"), "0\n").unwrap();
        assert_eq!(observe(&root, |_| None), "1??0?");
        fs::write(rf.join("hard"), "1\n").unwrap();
        assert_eq!(
            observe(&root, |args| {
                assert_eq!(args, OWNER);
                Some(b"b false\n".to_vec())
            }),
            "10?01"
        );
        for (reply, expected) in [
            ("v b true\n", "11101"),
            ("v b false\n", "11001"),
            ("b true\n", "11?01"),
            ("v b true\nextra", "11?01"),
        ] {
            let mut calls = [OWNER, POWER].into_iter();
            assert_eq!(
                observe(&root, |args| {
                    assert_eq!(Some(args), calls.next());
                    Some(
                        if args == OWNER { "b true\n" } else { reply }
                            .as_bytes()
                            .to_vec(),
                    )
                }),
                expected
            );
            assert!(calls.next().is_none());
        }
        fs::write(rf.join("soft"), "other\n").unwrap();
        assert_eq!(observe(&root, |_| None), "1???1");
        std::os::unix::fs::symlink(&rf, base.join("rfkill/rfkill6")).unwrap();
        assert_eq!(observe(&root, |_| None), "1????");
        fs::remove_dir_all(base).unwrap();
    }
}
