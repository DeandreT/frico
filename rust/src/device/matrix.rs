// SPDX-License-Identifier: MIT
//! Static, offline PICO 4 and Steam Frame compatibility reference.

use serde::{Deserialize, Serialize};

use crate::common::{FricoError, TextRender, parse_strict_json};

const REFERENCE: &str = include_str!("../../data/compatibility-matrix-v1.json");

#[derive(Deserialize, Serialize)]
enum SchemaVersion {
    #[serde(rename = "frico.matrix.v1")]
    V1,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    subsystem: String,
    steam_frame_reference: String,
    pico4_confirmed_fact: String,
    unknowns_and_gaps: String,
    readiness: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixReport {
    schema_version: SchemaVersion,
    entries: Vec<Entry>,
}

pub fn report() -> Result<MatrixReport, FricoError> {
    parse_strict_json(REFERENCE.as_bytes(), "INVALID_MATRIX_RESOURCE")
}

impl TextRender for MatrixReport {
    fn render_text(&self) -> String {
        let mut lines = vec![
            "Frico Compatibility Matrix: Standard PICO 4 -> Steam Frame OS".to_owned(),
            "=============================================================".to_owned(),
        ];
        for row in &self.entries {
            lines.extend([
                format!("\n[{}] {}", row.readiness, row.subsystem),
                format!("  Steam Frame (Ref) : {}", row.steam_frame_reference),
                format!("  PICO 4 (Fact)     : {}", row.pico4_confirmed_fact),
                format!("  Unknowns / Gaps   : {}", row.unknowns_and_gaps),
            ]);
        }
        lines.join("\n")
    }
}
