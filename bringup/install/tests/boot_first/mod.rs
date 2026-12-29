// SPDX-License-Identifier: MIT
//! Detached initial-order comparison. No executable images, mounts or receiver.
use super::*;
use plan::{hash, state_spec::GUARD};

const PAGE: usize = GUARD.len();
const END: usize = 3 * BLOCK - PAGE;
const TOTAL: usize = END + 2 * PAGE;
const EXCLUDED: [u8; PAGE] = [b'X'; PAGE];
const IMAGE: [u8; PAGE] = [b'L'; PAGE];

#[test]
fn existing_direct_and_intermediate_orders() -> io::Result<()> {
    // #983 counts attempts, even when no written bytes survive.
    let status = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PYTHONPATH", "../full")
        .args(["-B", "-m", "unittest", "test_stock_transition"])
        .status()?;
    require(status.success(), "stock transition controls")
}

struct Trial {
    _dir: tempfile::TempDir,
    rows: Vec<Partition>,
    stock: Vec<u8>,
    fresh: Vec<u8>,
    paired: Vec<u8>,
    install: Plan,
    restore: Plan,
    attempts: usize,
}

impl Trial {
    fn new() -> io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let stock = vec![b'A'; TOTAL];
        let mut fresh = stock.clone();
        fresh[..END].fill(b'F');
        fresh[BLOCK..2 * BLOCK].fill(0); // Local zero chunk.
        let sb = &mut fresh[1024..2048];
        sb[56..58].copy_from_slice(&[0x53, 0xef]);
        sb[104..120].fill(9);
        sb[24..28].copy_from_slice(&2u32.to_le_bytes());
        sb[4..8].copy_from_slice(&((END / PAGE) as u32).to_le_bytes());
        sb[336..340].fill(0);
        fresh[END..END + PAGE].copy_from_slice(&GUARD);
        let mut rows = Vec::new();
        for (i, role) in ROLES.into_iter().chain(["userdata"]).enumerate() {
            let path = dir.path().join(role);
            let bytes = if role == "userdata" {
                &stock[..]
            } else {
                &[b'S'; 2 * PAGE][..]
            };
            fs::write(&path, bytes)?;
            rows.push(Partition {
                role: role.into(),
                node: path.to_str().unwrap().into(),
                disk: "sda".into(),
                dev: format!("8:{}", i + 1),
                index: i as u64 + 1,
                start: 2048 * (i as u64 + 1),
                sectors: bytes.len() as u64 / 512,
            });
        }
        let original = fs::read(&rows[0].node)?;
        let mut paired = original.clone();
        paired[..PAGE].copy_from_slice(&IMAGE);
        use sha2::{Digest, Sha256};
        let spec = format!(
            "FRICO_STATE_V2\n{}\n{}\n{} {END} {PAGE}\n{:x}\n",
            "09".repeat(16),
            "ab".repeat(32),
            END + PAGE,
            Sha256::digest(GUARD),
        );
        let plan = |restore: bool| -> io::Result<Plan> {
            let mut raw = if restore {
                b"FRICOR02".to_vec()
            } else {
                b"FRICOI02".to_vec()
            };
            let payload = if restore { &original[..] } else { &IMAGE[..] };
            raw.push(1);
            raw.extend((payload.len() as u64).to_le_bytes());
            raw.extend(hash(&inventory::geometry(&rows)?));
            raw.extend([9; 16]);
            raw.extend(hash(payload));
            if restore {
                raw.extend(hash(&paired));
                for row in &rows[1..4] {
                    raw.extend(hash(&fs::read(&row.node)?));
                }
            }
            raw.extend(spec.as_bytes());
            Plan::parse(&raw)
        };
        Ok(Self {
            install: plan(false)?,
            restore: plan(true)?,
            _dir: dir,
            rows,
            stock,
            fresh,
            paired,
            attempts: 0,
        })
    }

    fn boot(&self) -> io::Result<File> {
        File::open(&self.rows[0].node)
    }
    fn data(&self) -> io::Result<File> {
        File::open(&self.rows[4].node)
    }

    // Fault injection only. Count logical attempts, not surviving changes.
    fn replace(&mut self, survived: usize) -> io::Result<()> {
        assert_eq!(self.attempts, 0);
        assert!(fs::read(&self.rows[4].node)? == self.stock);
        assert!(
            self.install
                .admit_boot(&self.rows, &self.boot()?, &self.data()?)
                .is_err()
        );
        self.attempts += 1;
        self.change(0, 0, &IMAGE[..survived])
    }

    fn change(&self, row: usize, at: usize, bytes: &[u8]) -> io::Result<()> {
        File::options()
            .write(true)
            .open(&self.rows[row].node)?
            .write_all_at(bytes, at as u64)
    }

    fn context(&self) -> io::Result<()> {
        self.restore.check_context(&self.rows, &self.boot()?)
    }

    // Necessary evidence only, never permission to return or restart.
    fn return_gap(
        &self,
        independent_entry: bool,
        boot_receipt: bool,
    ) -> io::Result<Option<&'static str>> {
        if !independent_entry {
            return Ok(Some("no independent entry"));
        }
        if !boot_receipt {
            return Ok(Some("missing paired boot receipt"));
        }
        Ok(self
            .restore
            .admit_boot(&self.rows, &self.boot()?, &self.data()?)
            .err()
            .map(|_| "target admission refused"))
    }

    fn armed(&self) -> io::Result<bool> {
        self.context()?;
        let mut page = [0; PAGE];
        self.data()?.read_exact_at(&mut page, END as u64)?;
        Ok(page == EXCLUDED)
    }

    fn verified_body(&self) -> io::Result<bool> {
        let mut bytes = fs::read(&self.rows[4].node)?;
        if !self.armed()? {
            return Ok(false);
        }
        bytes[END..END + PAGE].copy_from_slice(&GUARD);
        Ok(bytes == self.fresh) // Includes the entire original tail.
    }

    fn commit(&self, survived: usize) -> io::Result<()> {
        require(self.verified_body()?, "unverified body, tail or exclusion")?;
        self.change(4, END, &GUARD[..survived])
    }

    fn observe(&self, eligible: bool, exact: bool) -> io::Result<()> {
        assert_eq!(self.attempts, 1);
        self.context()?;
        let data = self.data()?;
        // Same check_guard as installed init. No claim that ext4 would mount.
        assert_eq!(self.install.check_state(&data).is_ok(), eligible);
        assert_eq!(fs::read(&self.rows[4].node)? == self.fresh, exact);
        // #465 target-side admission only. No host receipt is manufactured.
        assert_eq!(
            self.restore
                .admit_boot(&self.rows, &self.boot()?, &data)
                .is_ok(),
            eligible
        );
        Ok(())
    }

    fn begin(&mut self) -> io::Result<()> {
        self.replace(PAGE)?;
        assert!(fs::read(&self.rows[0].node)? == self.paired);
        self.observe(false, false)?;
        self.change(4, END, &EXCLUDED)?;
        require(self.armed()?, "missing exclusion")
    }
}

#[test]
fn lost_or_torn_boot_leaves_stock_data_and_no_paired_return() -> io::Result<()> {
    for cut in [0, 512, PAGE - 1, PAGE] {
        let mut t = Trial::new()?;
        t.replace(cut)?;
        if cut == PAGE {
            t.context()?;
            t.change(0, 2 * PAGE - 1, b"?")?; // External padding drift.
        }
        assert_eq!(t.attempts, 1);
        assert!(t.context().is_err());
        assert!(
            t.restore
                .admit_boot(&t.rows, &t.boot()?, &t.data()?)
                .is_err()
        );
        assert!(fs::read(&t.rows[4].node)? == t.stock);
    }
    Ok(())
}

#[test]
fn interrupted_body_and_final_page() -> io::Result<()> {
    let mut t = Trial::new()?;
    t.begin()?;
    let mut last = 0;
    for cut in [512, 1144, 2048, BLOCK, BLOCK + 512, 2 * BLOCK, END - 1] {
        t.change(4, last, &t.fresh[last..cut])?;
        t.observe(false, false)?;
        assert!(t.commit(PAGE).is_err());
        last = cut;
    }
    t.change(4, last, &t.fresh[last..END])?;
    t.change(4, TOTAL - 1, b"?")?;
    assert!(t.commit(PAGE).is_err());
    t.change(4, TOTAL - 1, &t.stock[TOTAL - 1..])?;
    t.observe(false, false)?;
    for cut in [0, 512, PAGE - 1, PAGE] {
        // Separate surviving snapshots of the same verified body.
        t.change(4, END, &EXCLUDED)?;
        t.commit(cut)?;
        t.observe(cut == PAGE, cut == PAGE)?;
    }
    Ok(())
}

#[test]
fn recovery_gap_and_lost_receipts() -> io::Result<()> {
    let mut t = Trial::new()?;
    t.replace(PAGE)?;
    t.context()?;
    assert_eq!(t.return_gap(true, true)?, Some("target admission refused"));
    t.change(4, END, &EXCLUDED)?;
    assert!(t.armed()?);
    t.change(4, 0, &t.fresh[..END])?;
    assert!(t.verified_body()?);
    assert_eq!(t.return_gap(true, true)?, Some("target admission refused"));
    t.commit(PAGE)?;
    // Identical cold bytes with different surviving external records.
    assert_eq!(t.return_gap(false, true)?, Some("no independent entry"));
    assert_eq!(
        t.return_gap(true, false)?,
        Some("missing paired boot receipt")
    );
    assert_eq!(t.return_gap(true, true)?, None);
    // Observer inputs stand for a retained operation identifier, not wire bytes.
    let intended = hash(&t.fresh[..END + PAGE]);
    for (record, ack, expected) in [
        (None, false, "unknown"),
        (Some(intended), false, "readback reported"),
        (Some(intended), true, "readback reported"),
        (Some(hash(&t.stock)), true, "conflicting record"),
    ] {
        t.observe(true, true)?;
        let evidence = match record {
            None => "unknown",
            Some(id) if id == intended => "readback reported",
            Some(_) => "conflicting record",
        };
        assert_eq!(evidence, expected, "final ACK delivered: {ack}");
    }
    Ok(())
}

#[test]
fn occupied_guard_and_reused_identity() -> io::Result<()> {
    let t = Trial::new()?;
    t.change(4, END, &GUARD)?;
    assert!(t.install.check_state(&t.data()?).is_err());
    // A partial first chunk supplies every admission field to a stale guard.
    t.change(4, 0, &t.fresh[..2048])?;
    t.install.check_state(&t.data()?)?;
    assert!(
        t.install
            .admit_boot(&t.rows, &t.boot()?, &t.data()?)
            .is_ok()
    );
    assert!(fs::read(&t.rows[4].node)? != t.fresh);
    t.change(4, 1128, &[8; 16])?;
    assert!(t.install.check_state(&t.data()?).is_err());
    t.change(4, 1128, &[9; 16])?;
    t.change(4, END, &EXCLUDED[..512])?;
    assert!(t.install.check_state(&t.data()?).is_err());
    Ok(())
}

#[test]
fn admission_does_not_prove_durability_or_delivery() -> io::Result<()> {
    let mut t = Trial::new()?;
    t.begin()?;
    // Later data survives before earlier writes. Even a complete header
    // cannot pass with X; unexpected G can admit before body verification.
    t.change(4, 2 * BLOCK, &t.fresh[2 * BLOCK..END])?;
    t.change(4, 0, &t.fresh[..BLOCK])?;
    t.observe(false, false)?;
    t.change(4, END, &GUARD)?;
    assert!(t.commit(PAGE).is_err());
    t.observe(true, false)?;

    // Independent history: readback really succeeded, then one zero sector
    // reverted after power loss while the later guard survived.
    let mut durable = Trial::new()?;
    durable.begin()?;
    durable.change(4, 0, &durable.fresh[..END])?;
    durable.commit(PAGE)?;
    durable.observe(true, true)?;
    durable.change(4, BLOCK, &durable.stock[BLOCK..BLOCK + 512])?;
    durable.observe(true, false)
}
