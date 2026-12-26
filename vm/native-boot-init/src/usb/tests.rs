// SPDX-License-Identifier: MIT
use super::*;
use std::os::unix::fs::symlink;

#[test]
fn only_a_complete_unique_bot_chain_matches() {
    let sys = std::env::temp_dir().join(format!("usb-sys-{}", std::process::id()));
    fs::create_dir(&sys).unwrap();
    let sys = fs::canonicalize(sys).unwrap();
    let pci = sys.join("devices/pci0000:00/0000:00:01.0");
    let device = pci.join("usb2/2-1");
    let interface = device.join("2-1:1.0");
    let scsi = interface.join("host0/target0:0:0/0:0:0:0");
    let disk = scsi.join("block/sda");
    let bus = sys.join("bus/usb/devices");
    for dir in [
        &disk,
        &bus,
        &sys.join("class/block"),
        &sys.join("dev/block"),
        &sys.join("block"),
    ] {
        fs::create_dir_all(dir).unwrap();
    }
    assert_eq!(inspect(&sys, Err(io::ErrorKind::NotFound.into())), Ok(None));
    assert!(inspect(&sys, fs::metadata(&sys)).is_err());
    assert!(topology(&sys).is_err());
    for (src, dst) in [
        (&disk, sys.join("block/sda")),
        (&disk, sys.join("class/block/sda")),
        (&disk, sys.join("dev/block/8:0")),
        (&scsi, disk.join("device")),
        (&device, bus.join("2-1")),
        (&interface, bus.join("2-1:1.0")),
    ] {
        symlink(src, dst).unwrap();
    }
    let drivers = [
        (&pci, "bus/pci/drivers/xhci_hcd"),
        (&interface, "bus/usb/drivers/usb-storage"),
        (&scsi, "bus/scsi/drivers/sd"),
    ];
    for (parent, driver) in drivers {
        fs::create_dir_all(sys.join(driver)).unwrap();
        symlink(sys.join(driver), parent.join("driver")).unwrap();
    }
    let attrs = [
        (&disk, "dev", "8:0", "8:1"),
        (&disk, "size", "774144", "774145"),
        (&disk, "ro", "1", "0"),
        (&disk, "removable", "1", "0"),
        (&device, "serial", "FRICO-USB-ROOT-1", "FRICO-USB-ROOT-10"),
        (&interface, "bInterfaceClass", "08", "03"),
        (&interface, "bInterfaceSubClass", "06", "01"),
        (&interface, "bInterfaceProtocol", "50", "62"),
        (&scsi, "type", "0", "5"),
    ];
    for (dir, key, value, _) in attrs {
        fs::write(dir.join(key), format!("{value}\n")).unwrap();
    }
    topology(&sys).unwrap();
    for (dir, key, value, bad) in attrs {
        let file = dir.join(key);
        fs::write(&file, format!("{bad}\n")).unwrap();
        assert!(topology(&sys).is_err(), "{key}");
        fs::remove_file(&file).unwrap();
        assert!(topology(&sys).is_err(), "missing {key}");
        fs::write(file, format!("{value}\n")).unwrap();
    }
    for (dir, driver) in drivers {
        let file = dir.join("driver");
        fs::remove_file(&file).unwrap();
        symlink(&sys, &file).unwrap();
        assert!(topology(&sys).is_err());
        fs::remove_file(&file).unwrap();
        symlink(sys.join(driver), file).unwrap();
    }
    for alias in [
        bus.join("2-2"),
        sys.join("class/block/sdb"),
        sys.join("class/block/sda1"),
        sys.join("class/block/nvme0n1"),
    ] {
        symlink(&disk, &alias).unwrap();
        assert!(topology(&sys).is_err());
        fs::remove_file(alias).unwrap();
    }
    topology(&sys).unwrap();
    let alias = sys.join("dev/block/8:0");
    fs::remove_file(&alias).unwrap();
    symlink(&scsi, &alias).unwrap();
    assert!(topology(&sys).is_err());
    fs::remove_file(&alias).unwrap();
    symlink(&disk, alias).unwrap();
    fs::write(disk.join("partition"), "1\n").unwrap();
    assert!(topology(&sys).is_err());
    fs::remove_dir_all(sys).unwrap();
}

#[test]
fn retained_upper_must_be_writable_tmpfs() {
    let row = "35 1 0:13 / /run/frico-native-state rw,nosuid,nodev - tmpfs tmpfs rw,size=131072k\n";
    let dev = libc::makedev(0, 13);
    backing(row, dev).unwrap();
    assert!(backing(row, DEV).is_err());
    assert!(backing(&row.replace("tmpfs", "ext4"), dev).is_err());
    assert!(backing(&row.replace("rw", "ro"), dev).is_err());
}

#[test]
fn mounted_lower_is_the_same_whole_read_only_device() {
    let row = "32 1 8:0 / /run/frico-native-lower ro,relatime - ext4 /dev/sda ro,norecovery\n";
    lower(row, DEV).unwrap();
    lower(&row.replace("norecovery", "noload"), DEV).unwrap();
    assert!(lower(row, libc::makedev(8, 1)).is_err());
    assert!(lower(&row.repeat(2), DEV).is_err());
    for (key, bad) in [
        ("8:0", "8:1"),
        ("sda", "sda1"),
        ("ro,", "rw,"),
        ("norecovery", "sync"),
        ("ext4", "tmpfs"),
        (" / ", " /subdir "),
    ] {
        assert!(lower(&row.replace(key, bad), DEV).is_err());
    }
}
