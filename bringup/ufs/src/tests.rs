// SPDX-License-Identifier: MIT
use super::*;
use std::os::unix::fs::symlink;
use std::process::Command;

mod preservation;

fn fixture(sys: &Path) -> io::Result<()> {
    let dt = sys.join("firmware/devicetree/base");
    let host = sys.join("devices/platform/1d84000.ufshc");
    fs::create_dir_all(dt.join("soc@0/ufshc@1d84000"))?;
    fs::write(dt.join("compatible"), b"pico,phoenix\0qcom,sm8250\0")?;
    fs::create_dir_all(&host)?;
    fs::create_dir_all(sys.join("bus/platform/devices"))?;
    fs::create_dir_all(sys.join("class/block"))?;
    symlink(&host, sys.join("bus/platform/devices/1d84000.ufshc"))?;
    symlink(dt.join("soc@0/ufshc@1d84000"), host.join("of_node"))?;
    for (i, role) in [
        "persist", "boot", "recovery", "dtbo", "vbmeta", "userdata", "boot",
    ]
    .iter()
    .enumerate()
    {
        let disk = if i == 6 {
            sys.join("usb/sdz")
        } else {
            host.join("host0/target0/block/sda")
        };
        let node = format!("{}{}", disk.file_name().unwrap().to_str().unwrap(), i + 1);
        let part = disk.join(&node);
        fs::create_dir_all(&part)?;
        fs::write(disk.join("size"), "500000")?;
        fs::write(part.join("partition"), (i + 1).to_string())?;
        fs::write(part.join("start"), ((i + 1) * 8192).to_string())?;
        fs::write(part.join("size"), "2051")?;
        fs::write(part.join("dev"), format!("8:{}", i + 1))?;
        fs::write(
            part.join("uevent"),
            format!("DEVTYPE=partition\nPARTNAME={role}\n"),
        )?;
        symlink(part, sys.join("class/block").join(node))?;
    }
    Ok(())
}

#[test]
fn rejects_ambiguous_missing_overlapping_and_wrong_board() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let sys = dir.path();
    fixture(sys)?;
    let mut rows = inventory(sys)?;
    assert_eq!(rows.len(), 6);
    assert_eq!(select(&rows)?[0].node, "sda2");
    rows[0].role = "boot".into();
    assert!(select(&rows).is_err());
    rows[0].role = "other".into();
    rows[0].start = rows[1].start;
    assert!(select(&rows).is_err());
    fs::remove_file(sys.join("class/block/sda2"))?;
    assert!(select(&inventory(sys)?).is_err());
    fs::write(sys.join("firmware/devicetree/base/compatible"), b"other\0")?;
    assert!(inventory(sys).is_err());
    Ok(())
}

#[test]
fn encrypted_roundtrip() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let base = dir.path();
    let run = |mode: &str| {
        assert!(
            Command::new("python3")
                .args(["-B", "fixture.py", mode])
                .arg(base)
                .status()
                .unwrap()
                .success()
        )
    };
    run("prepare");
    let key = RsaPublicKey::from_public_key_der(&fs::read(
        base.join("overlay/usr/lib/frico/ufs-recipient.der"),
    )?)
    .unwrap();
    fixture(base)?;
    let rows = inventory(base)?;
    let source = base.join("synthetic");
    fs::write(&source, vec![0x51; 2051 * 512])?;
    let open = |p: &Partition| {
        assert!(ROLES.contains(&p.role.as_str()));
        File::open(&source)
    };
    export(
        File::create(base.join("stream"))?,
        &key,
        &rows,
        open,
        || Ok(()),
    )?;
    export(
        File::create(base.join("missing"))?,
        &key,
        &rows,
        |_| Err(invalid()),
        || Ok(()),
    )?;
    fs::write(&source, b"interrupted")?;
    assert!(
        export(File::create(base.join("short"))?, &key, &rows, open, || Ok(
            ()
        ))
        .is_err()
    );
    run("verify");
    Ok(())
}
