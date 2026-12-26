// SPDX-License-Identifier: MIT
use super::*;
use std::os::unix::fs::symlink;

struct Sys(PathBuf);

impl Sys {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "frico-wifi-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let sys = Self(root);
        fs::create_dir_all(sys.0.join("class/net")).unwrap();
        fs::create_dir(sys.0.join("class/ieee80211")).unwrap();
        sys.link("lo", &[("type", "772\n"), ("flags", "0x9\n")]);
        sys
    }
    fn link(&self, name: &str, attrs: &[(&str, &str)]) -> PathBuf {
        let dir = self.0.join("devices/virtual/net").join(name);
        fs::create_dir_all(&dir).unwrap();
        symlink(
            format!("../../devices/virtual/net/{name}"),
            self.0.join("class/net").join(name),
        )
        .unwrap();
        for (key, value) in attrs {
            fs::write(dir.join(key), value).unwrap();
        }
        dir
    }
    fn teql(&self) -> PathBuf {
        self.link(
            "teql0",
            &[
                ("type", "65535\n"),
                ("flags", "0x80\n"),
                ("operstate", "down\n"),
                ("addr_len", "0\n"),
                ("carrier_up_count", "0\n"),
                ("carrier", "0\n"),
            ],
        )
    }
    fn inspect(&self) -> Check<bool> {
        check(&self.0, "test", &mut Vec::new())
    }
}
impl Drop for Sys {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn inventory_requires_enabled_loopback_and_readable_empty_phy() {
    let sys = Sys::new();
    assert_eq!(sys.inspect(), Ok(false));
    sys.teql();
    let mut out = Vec::new();
    assert_eq!(check(&sys.0, "before", &mut out), Ok(true));
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("interfaces=Ok(2) lo=true teql0=true phys=Ok(0) guard=ok")
    );
    let phy = sys.0.join("class/ieee80211");
    fs::create_dir(phy.join("phy0")).unwrap();
    assert_eq!(sys.inspect(), Err("wifi_phy_present"));
    fs::remove_dir_all(&phy).unwrap();
    assert_eq!(sys.inspect(), Err("wifi_phy_read"));
    fs::create_dir(phy).unwrap();
    for other in ["teql1", "eth0", "wlan0", "dummy0"] {
        let path = sys.0.join("class/net").join(other);
        fs::create_dir(&path).unwrap();
        assert_eq!(sys.inspect(), Err("wifi_extra_interface"));
        fs::remove_dir(path).unwrap();
    }
    fs::write(sys.0.join("devices/virtual/net/lo/flags"), "0x8\n").unwrap();
    assert_eq!(sys.inspect(), Err("wifi_lo_flags"));
    fs::remove_file(sys.0.join("class/net/lo")).unwrap();
    assert_eq!(sys.inspect(), Err("wifi_missing_lo"));
    fs::remove_dir_all(sys.0.join("class/net")).unwrap();
    assert_eq!(sys.inspect(), Err("wifi_net_read"));
}

#[test]
fn inert_means_no_backend_no_link_and_no_carrier_history() {
    let sys = Sys::new();
    let dir = sys.teql();
    for (key, bad) in [
        ("type", "1\n"),
        ("flags", "0x0\n"),
        ("flags", "0x81\n"),
        ("flags", "0xc0\n"),
        ("flags", "0x10080\n"),
        ("flags", "0x80"),
        ("operstate", "up\n"),
        ("addr_len", "6\n"),
        ("carrier_up_count", "1\n"),
        ("carrier", "1\n"),
        ("carrier", ""),
    ] {
        let path = dir.join(key);
        let old = fs::read(&path).unwrap();
        fs::write(&path, bad).unwrap();
        assert!(sys.inspect().is_err(), "{key}: {bad}");
        fs::write(path, old).unwrap();
    }
    symlink("missing", dir.join("device")).unwrap();
    assert_eq!(sys.inspect(), Err("wifi_device_backing"));
    fs::remove_file(dir.join("device")).unwrap();
    fs::remove_file(dir.join("carrier")).unwrap();
    assert_eq!(sys.inspect(), Err("wifi_teql_carrier_open"));
    symlink("addr_len", dir.join("carrier")).unwrap();
    assert!(sys.inspect().is_err());
    fs::remove_file(dir.join("carrier")).unwrap();
    fs::write(dir.join("carrier"), "0\n").unwrap();
    assert_eq!(sys.inspect(), Ok(true));
    fs::rename(&dir, sys.0.join("physical")).unwrap();
    symlink(sys.0.join("physical"), dir).unwrap();
    assert_eq!(sys.inspect(), Err("wifi_link"));
}

#[test]
fn only_down_link_einval_is_inactive() {
    struct Fault(i32);
    impl Read for Fault {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(self.0))
        }
    }
    assert_eq!(inactive(Fault(libc::EINVAL)), Ok(()));
    for code in [libc::EACCES, libc::EIO, libc::ENOENT] {
        assert!(inactive(Fault(code)).is_err());
    }
}

#[test]
fn network_manager_must_agree_with_kernel() {
    let one = "ao 1 \"/org/freedesktop/NetworkManager/Devices/1\"\n";
    let both = "ao 2 \"/org/freedesktop/NetworkManager/Devices/1\" \"/org/freedesktop/NetworkManager/Devices/2\"\n";
    let run = |list: &str, teql, override_key: &str, value: &str| {
        nm_devices(list, teql, &mut Vec::new(), |path, key| {
            Ok(match (path.ends_with("/1"), key) {
                (true, "Interface") => "s \"lo\"\n",
                (true, "DeviceType") => "u 32\n",
                (false, k) if k == override_key => value,
                (false, "Interface") => "s \"teql0\"\n",
                (false, "DeviceType") => "u 14\n",
                (false, "Managed") => "b false\n",
                (false, "State") => "u 10\n",
                (false, "ActiveConnection") => "o \"/\"\n",
                _ => return Err("unexpected_property"),
            }
            .to_owned())
        })
    };
    assert_eq!(run(one, true, "", ""), Ok(()));
    assert_eq!(run(both, true, "", ""), Ok(()));
    assert!(run(both, false, "", "").is_err());
    for (key, value) in [
        ("Interface", "s \"wlan0\"\n"),
        ("Interface", "s \"lo\"\n"),
        ("DeviceType", "u 2\n"),
        ("DeviceType", "u 0\n"),
        ("Managed", "b true\n"),
        ("State", "u 100\n"),
        ("ActiveConnection", "o \"/active\"\n"),
    ] {
        assert!(run(both, true, key, value).is_err());
    }
    for bad in [
        "ao 3\n",
        "ao 0 extra\n",
        "ao 1\n",
        &both.replace("/2", "/1"),
    ] {
        assert!(run(bad, true, "", "").is_err());
    }
}
