// SPDX-License-Identifier: MIT
//! Local, single-purpose approval. No operation selector on the wire.
use crate::inventory::{self, Partition, invalid};
use crate::plan::{Hash, hash};
use crate::session_source::{self, Inventory};
use crate::{
    SECTORS, capture, final_boot, paired_io, protocol, quiet, require, transport, whole_return,
};
use std::cell::RefCell;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::time::Duration;

const TOTAL: u64 = SECTORS * 512;

pub(crate) struct Request {
    plan: Vec<u8>,
    key: Hash,
}

impl Request {
    pub(crate) fn new(
        geometry: Vec<u8>,
        plan: &[u8],
        key: &[u8],
        initial: &Inventory,
    ) -> io::Result<Self> {
        require(
            plan.len() > 177 && plan.starts_with(b"FRICO_PAIRED_V1\n"),
            "paired kit",
        )?;
        let (_, references) = capture::references(&plan[..176])?;
        session_source::select(
            initial,
            &session_source::Evidence {
                geometry,
                links: initial.links.clone(),
                references,
                userdata_bytes: TOTAL,
            },
        )?;
        capture::placement(&initial.links)?;
        Ok(Self {
            plan: plan.to_vec(),
            key: key.try_into().map_err(|_| invalid())?,
        })
    }

    pub(crate) fn run(
        self,
        port: &File,
        initial: Inventory,
        scan: impl FnMut() -> io::Result<Inventory>,
        expired: fn(transport::Phase) -> !,
    ) -> Result<(), (transport::Phase, io::Error)> {
        use transport::Phase::Stream;
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let watcher = std::thread::Builder::new()
            .spawn(move || {
                if wait.recv_timeout(Duration::from_secs(16 * 3600))
                    == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                {
                    expired(Stream);
                }
            })
            .map_err(|e| (Stream, e))?;
        let disk = Disk {
            initial,
            scan: RefCell::new(scan),
            mode: self.plan[176],
            held: Vec::new(),
        };
        let result = capture::inspect().and_then(|()| self.execute(port, disk));
        drop(done);
        watcher.join().expect("paired recovery watchdog");
        result.map_err(|e| (Stream, e))
    }

    fn execute(
        &self,
        mut port: &File,
        mut disk: Disk<impl FnMut() -> io::Result<Inventory>>,
    ) -> io::Result<()> {
        let raw = &self.plan[177..];
        if disk.mode == b'U' {
            // Original digest, independent placement, context length, MSR1,
            // guarded return context and bounded whole-volume chunk table.
            require(raw.len() >= 602, "short userdata approval")?;
            let size = u16::from_le_bytes(raw[38..40].try_into().unwrap()) as usize;
            let measurement: &[u8; 562] = raw[40..602].try_into().unwrap();
            require(
                measurement[16..176] == self.plan[16..176],
                "paired references",
            )?;
            let context = raw.get(602..602 + size).ok_or_else(invalid)?;
            let wire = &raw[602 + size..];
            let pins = whole_return::Pins {
                wire: hash(wire),
                context: hash(context),
                measurement: hash(measurement),
                original: raw[..32].try_into().unwrap(),
                links: raw[32..38].try_into().unwrap(),
                total: TOTAL,
            };
            return whole_return::Return {
                pins: &pins,
                wire,
                context,
                measurement,
            }
            .session(&disk, &mut port, &self.key);
        }
        let op = final_boot::Operation::parse(raw, hash(raw), TOTAL)?;
        disk.hold_references()?;
        match disk.mode {
            b'C' => {
                let (nonce, _) = protocol::authenticate(&mut port, &self.key, &self.plan)?;
                let state = match op.classify(&disk)? {
                    final_boot::State::Paired => b'P',
                    final_boot::State::Original => b'O',
                    final_boot::State::Unknown => b'?',
                };
                // The byte is only a hint until a fresh authenticated session
                // binds it to this request and this particular scan.
                port.write_all(&[state])?;
                let mut result = self.plan.clone();
                result.extend(nonce);
                result.push(state);
                protocol::session(&mut port, &self.key, &result, |_| Ok(()))
            }
            b'B' => op.transfer(&disk, port, &self.key),
            _ => Err(invalid()),
        }
    }
}

struct Disk<F> {
    initial: Inventory,
    scan: RefCell<F>,
    mode: u8,
    held: Vec<(Partition, File)>,
}

impl<F: FnMut() -> io::Result<Inventory>> Disk<F> {
    fn checked(&self) -> io::Result<Inventory> {
        quiet::environment()?;
        let now = self.scan.borrow_mut()()?;
        require(now == self.initial, "changed paired inventory")?;
        quiet::holders(&now.rows)?;
        Ok(now)
    }

    fn hold_references(&mut self) -> io::Result<()> {
        for row in self.checked()?.rows {
            if matches!(
                row.role.as_str(),
                "userdata" | "recovery" | "dtbo" | "vbmeta"
            ) {
                let file = inventory::open_checked(&row, File::options().read(true))?;
                self.held.push((row, file));
            }
        }
        require(self.held.len() == 4, "missing final references")
    }
}

impl<F: FnMut() -> io::Result<Inventory>> whole_return::Target for Disk<F> {
    fn scan(&self) -> io::Result<(Vec<Partition>, [u8; 6])> {
        let now = self.checked()?;
        Ok((now.rows, capture::placement(&now.links)?))
    }
    fn read_only(&self, row: &Partition) -> io::Result<File> {
        inventory::open_checked(row, File::options().read(true))
    }
    fn userdata(&self, row: &Partition) -> io::Result<File> {
        require(self.mode == b'U' && row.role == "userdata", "userdata only")?;
        self.checked()?;
        paired_io::claim(row)
    }
    fn invalidate(&self, file: &File) -> io::Result<()> {
        paired_io::invalidate(file)
    }
}

impl<F: FnMut() -> io::Result<Inventory>> final_boot::Target for Disk<F> {
    fn claim(&self) -> io::Result<final_boot::Claim> {
        let now = self.checked()?;
        for (row, file) in &self.held {
            inventory::check_file(row, file)?;
        }
        Ok(final_boot::Claim {
            revision: paired_io::revision(&now)?,
            links: capture::placement(&now.links)?,
            rows: now.rows,
        })
    }
    fn read_only(&self, row: &Partition) -> io::Result<File> {
        if row.role == "boot" {
            return inventory::open_checked(row, File::options().read(true));
        }
        self.held
            .iter()
            .find(|(p, _)| p == row)
            .ok_or_else(invalid)?
            .1
            .try_clone()
    }
    fn commit_boot(
        &self,
        claim: &final_boot::Claim,
        boot: &Partition,
        bytes: &[u8],
    ) -> io::Result<()> {
        require(
            self.mode == b'B'
                && boot.role == "boot"
                && bytes.len() as u64 == boot.sectors * 512
                && self.claim()? == *claim,
            "final boot claim",
        )?;
        let file = paired_io::claim(boot)?;
        require(self.claim()? == *claim, "late boot drift")?;
        let write = file.write_all_at(bytes, 0);
        file.sync_all()?;
        paired_io::invalidate(&file)?;
        write
    }
}
