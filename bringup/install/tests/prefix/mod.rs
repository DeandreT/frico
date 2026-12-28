// SPDX-License-Identifier: MIT
//! Small generated return admission only. Never send a return payload.
use super::*;

const SIZE: usize = 64 << 20;
const PAGE: usize = 4096;
const END: usize = SIZE - PAGE;
const TAIL: usize = 1 << 20;

mod versioned;

fn backings(dir: &Path) -> io::Result<Vec<Partition>> {
    let images = dir.join("images");
    fs::create_dir(&images)?;
    fs::write(dir.join("fixture-only"), [])?;
    let mut rows = vec![];
    for (i, role) in ROLES.into_iter().chain(["userdata"]).enumerate() {
        let path = dir.join(role);
        let len = if role == "userdata" {
            SIZE + TAIL
        } else {
            128 << 10
        };
        let mut fill = vec![0xab; len];
        if role == "boot" {
            fill[..8].copy_from_slice(b"ANDROID!");
        }
        fs::write(&path, fill)?;
        if role != "userdata" {
            fs::copy(&path, images.join(format!("{role}.img")))?;
        }
        rows.push(Partition {
            disk: "sda".into(),
            index: (i + 1) as u64,
            start: 2048 * (i + 1) as u64,
            sectors: (len / 512) as u64,
            dev: format!("8:{}", i + 1),
            node: path.to_str().unwrap().into(),
            role: role.into(),
        });
    }
    fs::write(images.join("geometry.txt"), inventory::geometry(&rows)?)?;
    Ok(rows)
}

fn python_path() -> std::ffi::OsString {
    let install = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::env::join_paths(
        [
            ".",
            "../full",
            "../../vm",
            "../../native/src",
            "../../system/src",
            "../../board",
            "../../src",
        ]
        .map(|p| install.join(p)),
    )
    .unwrap()
}

#[test]
#[ignore = "requires the generated prefix packaging tools; see tests/GUARD.md"]
fn compare_paired_return() -> io::Result<()> {
    let scratch = tempfile::tempdir()?;
    let dir = scratch.path();
    let rows = backings(dir)?;
    let images = dir.join("images");
    let built = Command::new("python3")
        .current_dir(dir)
        .env("PYTHONPATH", python_path())
        .args([
            "-B",
            "-c",
            "from pathlib import Path; from test_prefix import pair; pair(Path.cwd(), True)",
        ])
        .status()?;
    require(built.success(), "generated pair")?;
    for name in ["linux", "prefix"] {
        fs::hard_link(dir.join("state.ext4"), dir.join(name))?;
    }
    fs::copy(dir.join("userdata"), dir.join("full"))?;
    assert!(host(dir, "prepare").status()?.success());
    let load = |name: &str| fs::read(dir.join(format!("{name}.plan")));
    let raw = load("linux")?;
    let stage = Plan::parse(&raw)?;
    stage.select(&rows)?;
    let source = File::open(dir.join("linux"))?;
    let rw = |role: &str| File::options().read(true).write(true).open(dir.join(role));
    let mut data = rw("userdata")?;
    let mut received = Vec::new();
    stage.deliver(&mut data, |at, block| {
        received.push(at as usize);
        source.read_exact_at(block, at)
    })?;
    assert!(received.len() < SIZE / BLOCK && received.last() == Some(&(SIZE - BLOCK)));
    data.sync_all()?;
    let mut fresh = File::open(dir.join("userdata"))?;
    stage.verify(&mut fresh)?;
    let mut expected = fs::read(dir.join("linux"))?;
    assert_eq!(expected.len(), SIZE);
    assert_eq!(&expected[END..], &[b'G'; PAGE]);
    expected.extend(vec![0xab; TAIL]);
    assert!(fs::read(dir.join("userdata"))? == expected);
    let boot_plan = load("boot")?;
    let install_boot = Plan::parse(&boot_plan)?;
    install_boot.select(&rows)?;
    install_boot.check_state(&data)?;
    let mut boot = rw("boot")?;
    exchange(dir, "install", &boot_plan, &mut boot)?;
    assert!(host(dir, "entry").status()?.success());
    let restore = Plan::parse(&load("return")?)?;
    let installed = fs::read(dir.join("boot"))?;
    let current = |inventory: &[Partition]| {
        restore.select(inventory)?;
        restore.check_state(&data)?;
        restore.check_context(inventory, &boot)
    };
    // Extra condition only for this explicitly selected fixture version.
    // Never substitute guard success for any ordinary return check.
    let stricter = |inventory: &[Partition]| {
        current(inventory)?;
        let mut unit = [0; PAGE];
        data.read_exact_at(&mut unit, END as u64)?;
        require(unit == [b'G'; PAGE], "excluded")
    };
    let check = |old, new| {
        assert_eq!(current(&rows).is_ok(), old);
        assert_eq!(stricter(&rows).is_ok(), new);
    };
    check(true, true);
    data.write_all_at(&[b'X'; 512], END as u64)?;
    check(true, false);
    data.write_all_at(&[b'X'; PAGE], END as u64)?;
    check(true, false);
    // A completely displaced header must still fail while exclusion is armed.
    data.write_all_at(&[0xab; PAGE], 0)?;
    check(false, false);
    data.write_all_at(&expected[..PAGE], 0)?;
    data.write_all_at(&[b'G'; PAGE], END as u64)?;
    // Keep the inventory fixed to isolate the two admission predicates.
    // A truncated regular file is not a physical capacity observation.
    data.set_len((SIZE - 1) as u64)?;
    check(true, false);
    data.write_all_at(&expected[SIZE - 1..], (SIZE - 1) as u64)?;
    for pos in [1080, 1128] {
        data.write_all_at(&[expected[pos] ^ 1], pos as u64)?;
        check(false, false);
        data.write_all_at(&[expected[pos]], pos as u64)?;
    }
    assert!(current(&rows[..4]).is_err() && stricter(&rows[..4]).is_err());
    for role in ROLES {
        let file = rw(role)?;
        let last = file.metadata()?.len() - 1;
        let mut byte = [0];
        file.read_exact_at(&mut byte, last)?;
        file.write_all_at(&[byte[0] ^ 1], last)?;
        check(false, false);
        file.write_all_at(&byte, last)?;
    }
    check(true, true);
    assert!(fs::read(dir.join("userdata"))? == expected);
    assert_eq!(fs::read(dir.join("boot"))?, installed);
    for role in &ROLES[1..] {
        assert_eq!(
            fs::read(dir.join(role))?,
            fs::read(images.join(format!("{role}.img")))?
        );
    }
    Ok(())
}
