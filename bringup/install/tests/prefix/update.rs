// SPDX-License-Identifier: MIT
//! Full-extent update and return, using the real terminal feeders.
use super::*;
use std::os::fd::FromRawFd;

fn peer(dir: &Path, action: &str) -> Command {
    let mut cmd = Command::new("python3");
    cmd.current_dir(dir).env("PYTHONPATH", python_path()).args([
        "-B",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/prefix/update.py"),
        action,
    ]);
    cmd
}

fn exchange(dir: &Path, rows: &[Partition], kit: &str, action: &str) -> io::Result<String> {
    let raw = fs::read(dir.join(kit).join("install.plan"))?;
    let key = fs::read(dir.join(kit).join("install.key"))?
        .try_into()
        .unwrap();
    let plan = Plan::parse(&raw)?;
    let mut disk = File::options()
        .read(true)
        .write(true)
        .open(dir.join("boot"))?;
    let state = File::open(dir.join("userdata"))?;
    assert_eq!(plan.bytes, disk.metadata()?.len());
    assert!(plan.guarded() && plan.boot);
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty supplies two owned descriptors on success. No name buffer.
    let (mut wire, input) = unsafe {
        if libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        (File::from_raw_fd(master), File::from_raw_fd(slave))
    };
    let host = peer(dir, action)
        .stdin(input)
        .stdout(Stdio::piped())
        .spawn()?;
    protocol::session(&mut wire, &key, &raw, |input| {
        plan.admit_boot(rows, &disk, &state)?;
        plan.deliver_checked(
            &mut disk,
            |_, block| input.read_exact(block),
            |d| plan.admit_boot(rows, d, &state),
        )?;
        disk.sync_all()?;
        plan.verify(&mut File::open(dir.join("boot"))?)
    })?;
    let output = host.wait_with_output()?;
    assert!(output.status.success());
    let line = String::from_utf8(output.stdout).unwrap();
    let result = line
        .trim_end()
        .strip_prefix("Verified on target: boot ")
        .unwrap();
    assert_eq!(result, hex(&hash(&raw)));
    Ok(result.to_owned())
}

#[test]
#[ignore = "generated ext4, Android boot tools and PTYs; see tests/BOOT-SUCCESSOR.md"]
fn direct_update() -> io::Result<()> {
    let scratch = tempfile::tempdir()?;
    let dir = scratch.path();
    let rows = backings(dir)?;
    let read = |name: &str| fs::read(dir.join(name));
    let mut stock = read("images/boot.img")?;
    getrandom::getrandom(&mut stock[8..]).unwrap();
    fs::write(dir.join("images/boot.img"), &stock)?;
    fs::write(dir.join("boot"), &stock)?;
    assert!(peer(dir, "generate").status()?.success());
    let pin = hash(&read("state.spec")?);
    let used = read("userdata")?;
    assert!(used[..END] != read("state.ext4")?[..END]);
    assert!(used[END..SIZE] == [b'G'; PAGE] && used[SIZE..].iter().all(|&b| b == 0xab));
    attempt(dir, &pin, &rows, true, Commit, || Ok(()))?;
    let long = read("long.boot.img")?;
    let short = read("short.boot.img")?;
    assert!(short.len() < long.len() && long.len() < stock.len());
    assert!(peer(dir, "prepare").status()?.success());
    let full = [short.as_slice(), &stock[short.len()..]].concat();
    assert!(read("boot")? == [long.as_slice(), &stock[long.len()..]].concat());
    assert!(read("boot")?[short.len()..] != full[short.len()..]);
    assert!(read("boot.img")? == short && read("kit/boot.payload")? == full);
    let result = exchange(dir, &rows, "kit", "feed")?;
    assert!(read("boot")? == full && read("userdata")? == used);
    fs::write(dir.join("result"), result)?;
    assert!(peer(dir, "return").status()?.success());
    let plan = Plan::parse(&read("guarded.plan")?)?;
    let boot = File::open(dir.join("boot"))?;
    let state = File::open(dir.join("userdata"))?;
    for (role, at) in [
        ("boot", short.len()),
        ("recovery", 0),
        ("dtbo", 0),
        ("vbmeta", 0),
    ] {
        let f = File::options().write(true).open(dir.join(role))?;
        let old = read(role)?[at];
        f.write_all_at(&[old ^ 1], at as u64)?;
        assert_eq!(
            plan.admit_boot(&rows, &boot, &state)
                .unwrap_err()
                .to_string(),
            "installed context mismatch"
        );
        f.write_all_at(&[old], at as u64)?;
    }
    exchange(dir, &rows, "return", "restore")?;
    for role in ROLES {
        assert!(read(role)? == read(&format!("images/{role}.img"))?);
    }
    assert!(read("userdata")? == used);
    Ok(())
}
