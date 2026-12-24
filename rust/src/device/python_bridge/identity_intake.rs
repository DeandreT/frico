// SPDX-License-Identifier: MIT
//! Closed, evidence-only intake for the pre-ADB pairing check and the two identity gates.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::super::identity::{IdentityDecision, IdentitySource, classify};
use super::invalid_request;
use crate::common::FricoError;

#[cfg(test)]
mod tests;

pub(super) const REQUEST_LIMIT: usize = 16 * 1024;

const IDENTITY_PROPERTIES: [&str; 10] = [
    "ro.product.manufacturer",
    "ro.product.brand",
    "ro.product.model",
    "ro.product.device",
    "ro.product.name",
    "ro.hardware",
    "ro.board.platform",
    "ro.boot.hardware",
    "ro.product.cpu.abi",
    "ro.product.cpu.abilist",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IdentityInput {
    properties: BTreeMap<String, String>,
    dt_compatible: Vec<String>,
    dt_model: Option<String>,
    machine_arch: Option<String>,
}

#[derive(Serialize)]
pub(super) struct IdentityReport {
    schema: &'static str,
    verdict: IdentityDecision,
}

fn bounded_text(text: &str, max_chars: usize) -> bool {
    text.chars().count() <= max_chars && !text.bytes().any(|byte| byte.is_ascii_control())
}

impl IdentityInput {
    pub(super) fn evaluate(self, request_size: usize) -> Result<IdentityReport, FricoError> {
        if request_size > REQUEST_LIMIT
            || self.properties.iter().any(|(key, value)| {
                !IDENTITY_PROPERTIES.contains(&key.as_str()) || !bounded_text(value, 160)
            })
            || self.dt_compatible.len() > 12
            || self
                .dt_compatible
                .iter()
                .any(|text| !bounded_text(text, 96))
            || self
                .dt_model
                .iter()
                .chain(&self.machine_arch)
                .any(|text| !bounded_text(text, 160))
        {
            return Err(invalid_request());
        }
        Ok(IdentityReport {
            schema: "frico.identity-intake.v1",
            verdict: classify(
                &self.properties,
                &self.dt_compatible,
                self.dt_model.as_deref(),
                self.machine_arch.as_deref(),
                IdentitySource::Intake,
            ),
        })
    }
}
