// SPDX-License-Identifier: MIT
//! One guarded pair; a full delivery changes its receipt, not the installed bytes.
use super::*;
use crate::final_boot::{self, Claim, State};

mod switches;

fn client(dir: &Path, action: &str) -> Command {
    let mut c = Command::new("python3");
    c.current_dir(dir).args([
        "-B",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/paired_suffix.py"),
        action,
    ]);
    c
}

impl final_boot::Target for Files<'_> {
    fn claim(&self) -> io::Result<Claim> {
        let (rows, links) = self.scan()?;
        let mut revision = vec![];
        for row in &rows {
            let m = fs::symlink_metadata(&row.node)?;
            revision.extend(m.ctime().to_le_bytes());
            revision.extend(m.ctime_nsec().to_le_bytes());
        }
        Ok(Claim {
            rows,
            links,
            revision,
        })
    }

    fn read_only(&self, row: &Partition) -> io::Result<File> {
        Target::read_only(self, row)
    }

    fn commit_boot(&self, claim: &Claim, row: &Partition, data: &[u8]) -> io::Result<()> {
        assert_eq!(Path::new(&row.node), self.dir.join("boot"));
        let file = File::options().write(true).open(&row.node)?;
        inventory::check_file(row, &file)?;
        require(self.claim()? == *claim, "changed target")?;
        file.write_all_at(data, 0)?;
        file.sync_all()
    }
}

#[test]
#[ignore = "generated guarded installation and protected MSR1; see tests/PAIRED-SUFFIX.md"]
fn recovery() -> io::Result<()> {
    let tmp = used_media("used")?;
    let dir = tmp.path();
    let paired = fs::read(dir.join("boot"))?;
    update(dir, client(dir, "update"), &paired)?;
    assert!(client(dir, "compare").status()?.success());
    restore(dir, dir, |action| client(dir, action))
}

fn update(dir: &Path, command: Command, expected: &[u8]) -> io::Result<()> {
    let read = |name: &str| fs::read(dir.join(name));
    let files = Files {
        dir,
        fault: "",
        flushes: Cell::new(0),
        opens: Cell::new(0),
    };
    let (rows, _) = files.scan()?;
    let boot = dir.join("boot");
    let key = hash(&noise(32));
    fs::write(dir.join("full.key"), key)?;
    let (mut socket, mut child) = prepared_peer(dir, command, 45, 30)?;
    let raw = read("full.plan")?;
    let plan = Plan::parse(&raw)?;
    assert!(plan.guarded() && plan.boot && plan.bytes == expected.len() as u64);
    protocol::session(&mut socket, &key, &raw, |input| {
        let mut file = File::options().read(true).write(true).open(&boot)?;
        let state = File::open(dir.join("userdata"))?;
        plan.admit_boot(&rows, &file, &state)?;
        plan.deliver_checked(
            &mut file,
            |_, data| input.read_exact(data),
            |disk| plan.admit_boot(&rows, disk, &state),
        )?;
        file.sync_all()?;
        plan.verify(&mut File::open(&boot)?)
    })?;
    assert!(child.wait()?.success());
    assert!(read("boot")? == expected && read("userdata")? == read("baseline")?);
    assert_eq!(
        read("full.receipt")?,
        hash(&raw).map(|b| format!("{b:02x}")).concat().as_bytes()
    );
    Ok(())
}

fn restore(dir: &Path, target: &Path, client: impl Fn(&str) -> Command) -> io::Result<()> {
    let read = |name: &str| fs::read(dir.join(name));
    let disk = |name: &str| fs::read(target.join(name));
    let paired = disk("boot")?;
    let files = Files {
        dir: target,
        fault: "",
        flushes: Cell::new(0),
        opens: Cell::new(0),
    };
    let wire = read("wire")?;
    let context = read("context")?;
    let measurement: [u8; 562] = read("full.measurement")?.try_into().unwrap();
    let pins = Pins {
        wire: hash(&wire),
        context: hash(&context),
        measurement: hash(&measurement),
        original: read("original")?.try_into().unwrap(),
        links: LINKS,
        total: TOTAL as u64,
    };
    let data = Return {
        pins: &pins,
        wire: &wire,
        context: &context,
        measurement: &measurement,
    };
    let operation = read("operation")?;
    let final_op = final_boot::Operation::parse(&operation, hash(&operation), TOTAL as u64)?;
    let connect = |action| {
        let key = hash(&noise(32));
        fs::write(dir.join("return.key"), key)?;
        let (socket, child) = prepared_peer(dir, client(action), 60, 60)?;
        Ok::<_, io::Error>((socket, child, key))
    };
    assert_eq!(
        final_op.classify(&files).unwrap_err().to_string(),
        "userdata differs"
    );
    let (mut socket, mut child, key) = connect("data")?;
    data.session(&files, &mut socket, &key)?;
    assert!(child.wait()?.success());
    assert!(disk("userdata")? == read("preserved/userdata.img")? && disk("boot")? == paired);
    for role in ["boot", "recovery", "dtbo", "vbmeta"] {
        let file = File::options().write(true).open(target.join(role))?;
        let at = file.metadata()?.len() - 1;
        let old = disk(role)?[at as usize];
        file.write_all_at(&[old ^ 1], at)?;
        if role == "boot" {
            assert_eq!(final_op.classify(&files)?, State::Unknown);
        } else {
            assert_eq!(
                final_op.classify(&files).unwrap_err().to_string(),
                "companion differs"
            );
        }
        file.write_all_at(&[old], at)?;
    }
    assert_eq!(final_op.classify(&files)?, State::Paired);
    let (socket, mut child, key) = connect("boot")?;
    final_op.transfer(&files, &socket, &key)?;
    assert!(child.wait()?.success());
    assert_eq!(final_op.classify(&files)?, State::Original);
    assert!(disk("userdata")? == read("preserved/userdata.img")?);
    for role in ROLES {
        assert!(disk(role)? == read(&format!("images/{role}.img"))?);
    }
    Ok(())
}
