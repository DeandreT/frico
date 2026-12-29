// SPDX-License-Identifier: MIT
//! Compare authenticated boot extents with the full guarded return context.
use super::*;

#[test]
#[ignore = "generated ext4 and Android boot tools; see tests/BOOT-SUCCESSOR.md"]
fn boot_successor() -> io::Result<()> {
    let scratch = tempfile::tempdir()?;
    let dir = scratch.path();
    let rows = backings(dir)?;
    let host = || {
        let mut cmd = Command::new("python3");
        cmd.current_dir(dir).env("PYTHONPATH", python_path()).args([
            "-B",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/prefix/successor.py"),
        ]);
        cmd
    };
    assert!(host().arg("generate").status()?.success());
    let read = |name: &str| fs::read(dir.join(name));
    let pin = hash(&read("state.spec")?);
    let capture = hash(&read("images/installed.json")?);
    let used = read("userdata")?;
    assert!(used[..END] != read("state.ext4")?[..END]);
    assert!(used[END..SIZE] == [b'G'; PAGE] && used[SIZE..].iter().all(|&b| b == 0xab));
    let stock = read("images/boot.img")?;
    let short = read("short.boot.img")?;
    let long = read("long.boot.img")?;
    assert!(short.len() < long.len() && long.len() < stock.len());
    assert!(read("short.initramfs.gz")? != read("long.initramfs.gz")?);

    let install = |name: &str| -> io::Result<Vec<u8>> {
        for (source, dest) in [
            ("boot.img", "boot.img"),
            ("initramfs.gz", "initramfs.gz"),
            ("plan", "final.plan"),
        ] {
            fs::copy(dir.join(format!("{name}.{source}")), dir.join(dest))?;
        }
        assert!(!dir.join("completed").exists());
        attempt(dir, &pin, &rows, true, Commit, || Ok(()))?;
        let receipt = read("completed")?;
        assert_eq!(receipt, hash(&read("final.plan")?));
        Ok(receipt)
    };
    let returning = |previous: &[u8]| -> io::Result<Plan> {
        assert!(
            host()
                .args([hex(&capture), hex(&pin), hex(previous)])
                .status()?
                .success()
        );
        fs::remove_file(dir.join("completed"))?;
        Plan::parse(&read("guarded.plan")?)
    };
    let first = install("short")?;
    fs::remove_file(dir.join("completed"))?;
    let second = install("long")?;
    let padded = [long.as_slice(), &stock[long.len()..]].concat();
    assert!(read("boot")? == padded);
    let restore = returning(&first)?;
    let saved_return = read("guarded.plan")?;
    let boot = File::open(dir.join("boot"))?;
    let state = File::open(dir.join("userdata"))?;
    restore.admit_boot(&rows, &boot, &state)?;
    for role in &ROLES[1..] {
        assert!(read(role)? == read(&format!("images/{role}.img"))?);
    }
    assert!(read("userdata")? == used);
    for (role, at) in [
        ("boot", long.len() / 2),
        ("boot", long.len()),
        ("recovery", 0),
        ("dtbo", 0),
        ("vbmeta", 0),
    ] {
        let file = File::options().write(true).open(dir.join(role))?;
        let old = read(role)?[at];
        file.write_all_at(&[old ^ 1], at as u64)?;
        assert_eq!(
            restore
                .admit_boot(&rows, &boot, &state)
                .unwrap_err()
                .to_string(),
            "installed context mismatch"
        );
        file.write_all_at(&[old], at as u64)?;
    }

    // A shorter payload can verify while leaving the longer image's suffix.
    assert_eq!(install("short")?, first);
    let shorter = returning(&second)?;
    assert!(read("boot")? == [short.as_slice(), &padded[short.len()..]].concat());
    assert!(read("boot")?[short.len()..] != stock[short.len()..]);
    assert_eq!(
        shorter
            .admit_boot(&rows, &boot, &state)
            .unwrap_err()
            .to_string(),
        "installed context mismatch"
    );
    attempt(dir, &pin, &rows, false, Early, || Ok(()))?;
    assert!(read("boot")? == [short.as_slice(), &padded[short.len()..]].concat());

    // Resume the saved longer-successor case for a full authenticated return.
    fs::write(dir.join("boot"), &padded)?;
    fs::write(dir.join("guarded.plan"), saved_return)?;
    attempt(dir, &pin, &rows, false, Commit, || Ok(()))?;
    for role in ROLES {
        assert!(read(role)? == read(&format!("images/{role}.img"))?);
    }
    assert!(read("userdata")? == used);
    Ok(())
}
