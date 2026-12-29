// SPDX-License-Identifier: MIT
//! Fixed local approval, never supplied by the ACM peer.
use crate::inventory::{self, Partition, invalid};
use crate::plan::{Hash, hash, state_spec};
use crate::session_source::{self, Inventory};
use crate::stock_return::{Approval, StockTarget};
use crate::whole_return::Target;
use crate::{SECTORS, capture, quiet, recovery_io, require, transport};
use std::cell::RefCell;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::time::Duration;

pub(crate) struct Request {
    approval: Approval,
    spec: Vec<u8>,
    key: Hash,
    table: Vec<u8>,
    evidence: [u8; 562],
}

impl Request {
    pub(crate) fn new(
        geometry: Vec<u8>,
        plan: &[u8],
        key: &[u8],
        initial: &Inventory,
    ) -> io::Result<Self> {
        require(plan.len() >= 642 && &plan[..8] == b"FRICOS01", "stock kit")?;
        let original: Hash = plan[8..40].try_into().unwrap();
        let checkpoint = &plan[40..72];
        let links = plan[72..78].try_into().unwrap();
        let size = u16::from_le_bytes(plan[78..80].try_into().unwrap()) as usize;
        let evidence: [u8; 562] = plan[80..642].try_into().unwrap();
        let spec = plan.get(642..642 + size).ok_or_else(invalid)?;
        let table = &plan[642 + size..];
        let prefix = state_spec::parse(spec)?.prefix.ok_or_else(invalid)?;
        let (_, references) = capture::references(&evidence[..176])?;
        let total = SECTORS * 512;
        let expected = session_source::Evidence {
            geometry,
            links: initial.links.clone(),
            references,
            userdata_bytes: total,
        };
        session_source::select(initial, &expected)?;
        let whole = &evidence[306..338];
        require(
            capture::placement(&initial.links)? == links
                && evidence[176..184] == prefix.to_le_bytes()
                && checkpoint != original
                && (whole == original || whole == checkpoint),
            "stock selection",
        )?;
        let end = if whole == original { 0 } else { prefix };
        Ok(Self {
            approval: Approval {
                table: hash(table),
                evidence: hash(&evidence),
                original,
                links,
                total,
                end,
            },
            spec: spec.to_vec(),
            key: key.try_into().map_err(|_| invalid())?,
            table: table.to_vec(),
            evidence,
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
        // The gadget's raw tty bounds idle reads. Bound blocked writes and
        // storage calls independently, including the silent full scans.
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
            request: &self,
        };
        let result = capture::inspect().and_then(|()| {
            self.approval
                .session(&disk, &mut &*port, &self.key, &self.table, &self.evidence)
        });
        drop(done);
        watcher.join().expect("recovery watchdog");
        result.map_err(|e| (Stream, e))
    }
}

struct Disk<'a, F> {
    initial: Inventory,
    scan: RefCell<F>,
    request: &'a Request,
}

impl<F: FnMut() -> io::Result<Inventory>> Target for Disk<'_, F> {
    fn scan(&self) -> io::Result<(Vec<Partition>, [u8; 6])> {
        quiet::environment()?;
        let now = self.scan.borrow_mut()()?;
        require(now == self.initial, "changed recovery inventory")?;
        quiet::holders(&now.rows)?;
        Ok((now.rows, capture::placement(&now.links)?))
    }

    fn read_only(&self, row: &Partition) -> io::Result<File> {
        inventory::open_checked(row, File::options().read(true))
    }

    fn userdata(&self, row: &Partition) -> io::Result<File> {
        require(
            row.role == "userdata" && self.request.approval.end != 0,
            "wrong claim",
        )?;
        self.scan()?;
        recovery_io::claim(row)
    }

    fn invalidate(&self, file: &File) -> io::Result<()> {
        recovery_io::invalidate(file)
    }
}

impl<F: FnMut() -> io::Result<Inventory>> StockTarget for Disk<'_, F> {
    fn unchanged(&self, file: &File) -> io::Result<()> {
        let (rows, _) = self.scan()?;
        let row = rows
            .iter()
            .find(|r| r.role == "userdata")
            .ok_or_else(invalid)?;
        inventory::check_file(row, file)?;
        if self.request.approval.end != 0 {
            state_spec::parse(&self.request.spec)?.check_guard(file)?;
        }
        Ok(())
    }

    fn write_at(&self, file: &File, at: u64, bytes: &[u8]) -> io::Result<()> {
        file.write_all_at(bytes, at)
    }

    fn sync(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }
}
