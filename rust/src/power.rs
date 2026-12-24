// SPDX-License-Identifier: MIT
//! Offline PICO 4 power prerequisite policy and legacy report shapes.

mod battery;
pub(crate) mod kernel;
pub(crate) mod matrix;
mod offline;
pub(crate) mod overlay;
pub(crate) mod tree;

use serde::Serialize;
use serde_json::Value;

pub(crate) const TARGET: [&str; 2] = ["pico,phoenix", "qcom,sm8250"];
pub(crate) const FOREIGN: [&str; 6] = ["qemu", "virt", "sm8650", "deckard", "kona-mtp", "goldfish"];
pub(crate) const FAN: &str = "/usr/bin/pico4-fan";
pub(crate) const BATTERY_GUARD: &str = "/usr/libexec/pico4/battery-guard";
pub(crate) const POWERKEY: &str = "/usr/libexec/pico4/powerkey";

#[derive(Serialize)]
pub(crate) struct Check {
    check: String,
    ok: bool,
    blocking: bool,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediation: Option<&'static str>,
}

impl Check {
    pub(crate) fn pass(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            check: id.into(),
            ok: true,
            blocking: true,
            detail: detail.into(),
            remediation: None,
        }
    }

    pub(crate) fn block(
        id: impl Into<String>,
        detail: impl Into<String>,
        remediation: Option<&'static str>,
    ) -> Self {
        Self {
            check: id.into(),
            ok: false,
            blocking: true,
            detail: detail.into(),
            remediation,
        }
    }
}

pub(crate) fn blocking(checks: &[Check]) -> Vec<String> {
    checks
        .iter()
        .filter(|check| check.blocking && !check.ok)
        .map(|check| check.detail.clone())
        .collect()
}

pub(crate) fn quoted(text: &str) -> String {
    let delimiter = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut result = String::from(delimiter);
    for character in text.chars() {
        match character {
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            ch if ch == delimiter => {
                result.push('\\');
                result.push(ch);
            }
            ch if ch.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(result, "\\x{:02x}", u32::from(ch));
            }
            ch => result.push(ch),
        }
    }
    result.push(delimiter);
    result
}

pub(crate) fn shown(text: Option<&str>) -> String {
    text.map_or_else(|| "None".to_owned(), quoted)
}

pub(crate) fn list(items: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    format!(
        "[{}]",
        items
            .into_iter()
            .map(|item| quoted(item.as_ref()))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn python_value(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_owned(),
        Some(Value::Bool(value)) => if *value { "True" } else { "False" }.to_owned(),
        Some(Value::String(value)) => quoted(value),
        Some(value) => value.to_string(),
    }
}

fn trim_python(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

fn integer(raw: Option<&str>) -> Option<i128> {
    let text = raw?.trim_matches([' ', '\t', '\r', '\n', '\x0b', '\x0c']);
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Use signed saturation only for text that cannot affect any accepted range.
    Some(text.parse().unwrap_or(if text.starts_with('-') {
        i128::MIN
    } else {
        i128::MAX
    }))
}
