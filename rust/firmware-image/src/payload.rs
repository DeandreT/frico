// SPDX-License-Identifier: MIT
//! Bounded allowlisted payload trees and their stable summary contract.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::fat::MAX_FILE;
use crate::{Error, MIB, Result, check, mdt, ota};

pub(crate) const FW: &str = "usr/lib/firmware";
pub(crate) const MAX_FILES: usize = 1024;

#[derive(Default)]
pub(crate) struct Payloads {
    pub files: BTreeMap<String, Vec<u8>>,
    counts: BTreeMap<&'static str, usize>,
    bytes: u64,
}

#[derive(Serialize)]
pub(crate) struct Summary<'a> {
    schema: &'static str,
    mode: &'static str,
    target: &'static str,
    version: &'static str,
    files_by_subsystem: &'a BTreeMap<&'static str, usize>,
    external_inputs: [&'static str; 3],
}

impl Payloads {
    pub fn add(&mut self, group: &'static str, path: String, data: Vec<u8>) -> Result<()> {
        check(
            !self.files.contains_key(&path)
                && (1..=MAX_FILE).contains(&data.len())
                && self.files.len() < MAX_FILES
                && self.bytes + data.len() as u64 <= 256 * MIB,
            "Conflicting or oversized firmware selection",
        )?;
        self.bytes += data.len() as u64;
        self.files.insert(path, data);
        *self.counts.entry(group).or_default() += 1;
        Ok(())
    }

    pub fn mdt(
        &mut self,
        group: &'static str,
        directory: &str,
        name: &str,
        mut read: impl FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<()> {
        let filename = format!("{name}.mdt");
        let data = read(&filename)?;
        let segments = mdt::load_segments(&data)?;
        self.add(group, format!("{directory}/{filename}"), data)?;
        for (index, expected) in segments {
            let segment = format!("{name}.b{index:02}");
            let data = read(&segment)?;
            check(
                data.len() == expected,
                "Qualcomm split segment size did not match its MDT",
            )?;
            self.add(group, format!("{directory}/{segment}"), data)?;
        }
        Ok(())
    }

    pub fn summary(&self, mode: &'static str) -> Summary<'_> {
        Summary {
            schema: "frico.private_firmware.v1",
            mode,
            target: ota::TARGET,
            version: ota::VERSION,
            files_by_subsystem: &self.counts,
            external_inputs: [
                "per-unit SLPI registry and registry version",
                "per-unit camera, IMU, and lens calibration",
                "runtime P4AC audio export and optional per-unit audio profile",
            ],
        }
    }

    pub fn manifest(&self) -> Result<Vec<u8>> {
        let mut content = serde_json::to_vec_pretty(&self.summary("stage"))
            .map_err(|_| Error("Could not encode the firmware stage manifest"))?;
        content.push(b'\n');
        Ok(content)
    }
}
