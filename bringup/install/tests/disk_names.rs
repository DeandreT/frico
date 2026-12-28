// SPDX-License-Identifier: MIT
//! Use the same generated layouts and original host plans as the receipt test.
#[allow(dead_code)]
#[path = "../../ufs/src/inventory.rs"]
mod inventory;
#[allow(dead_code)]
#[path = "../src/plan.rs"]
mod plan;

use inventory::{Partition, geometry};
use plan::Plan;
use std::fs;
use std::io;
use std::process::Command;

fn require(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

fn rows(text: &str) -> Vec<Partition> {
    text.lines()
        .map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let disk = fields[0];
            let index: u64 = fields[1].parse().unwrap();
            let minor = u64::from(disk.as_bytes()[2] - b'a') * 16 + index;
            Partition {
                disk: disk.into(),
                index,
                start: fields[2].parse().unwrap(),
                sectors: fields[3].parse().unwrap(),
                dev: format!("8:{minor}"),
                node: format!("{disk}{index}"),
                role: fields[4].into(),
            }
        })
        .collect()
}

#[test]
fn original_plans_and_live_identity() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let install = env!("CARGO_MANIFEST_DIR");
    assert!(
        Command::new("python3")
            .current_dir(root)
            .env("PYTHONPATH", format!("{install}:{install}/../full"))
            .args([
                "-B",
                "-c",
                r#"
from test_disk_names import CASES, geometry, plans, Path
for name, data in zip(("state", "boot", "return"), plans(Path.cwd()), strict=True):
    Path(name).write_bytes(data)
Path("cases").mkdir()
for name, groups in CASES.items():
    Path("cases", name).write_bytes(geometry(groups))
"#
            ])
            .status()?
            .success()
    );
    let text = fs::read_to_string(root.join("images/geometry.txt"))?;
    let original = rows(&text);
    assert_eq!(geometry(&original)?, text.as_bytes());
    for name in ["state", "boot", "return"] {
        let plan = Plan::parse(&fs::read(root.join(name))?)?;
        let (target, state) = plan.select(&original)?;
        assert_eq!(state.node, "sda1");
        assert_eq!(target.node, if name == "state" { "sda1" } else { "sdb1" });
        let mut checked = 0;
        for entry in fs::read_dir(root.join("cases"))? {
            let path = entry?.path();
            let changed = rows(&fs::read_to_string(&path)?);
            assert_eq!(
                plan.select(&changed).unwrap_err().to_string(),
                "stale geometry",
                "{name}: {path:?}"
            );
            checked += 1;
        }
        assert_eq!(checked, 8);
    }

    // The installer's scan()? == rows guard sees changes absent from geometry.
    let mut node = rows(&text);
    node[0].node = "sdz1".into();
    let mut dev = rows(&text);
    dev[0].dev = "8:241".into();
    for changed in [node, dev] {
        assert_eq!(geometry(&changed)?, geometry(&original)?);
        assert_ne!(changed, original);
    }
    Ok(())
}
