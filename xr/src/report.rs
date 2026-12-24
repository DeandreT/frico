// SPDX-License-Identifier: MIT

use crate::{
    ffi::*,
    labels,
    probe::{c_bytes, find_extension},
};
use alloc::{format, string::String, vec::Vec};
use core::{
    ffi::{CStr, c_char},
    fmt::{self, Display, Write},
};

#[path = "report_groups.rs"]
mod groups;
#[path = "report_json.rs"]
mod json;
#[path = "report_text.rs"]
mod text;

const SCHEMA: &str = "1.0";

struct ReportView<'a> {
    raw: &'a FricoXrReport,
    extensions: &'a [FricoXrExtensionEntry],
}

impl ReportView<'_> {
    fn version(&self) -> String {
        let r = self.raw;
        format!(
            "{}.{}.{}",
            r.runtime_version_major, r.runtime_version_minor, r.runtime_version_patch
        )
    }

    fn api(&self) -> String {
        let r = self.raw;
        format!("{}.{}", r.negotiated_api_major, r.negotiated_api_minor)
    }

    fn extension_version(&self, name: &CStr) -> Option<u32> {
        find_extension(self.extensions, name.to_bytes()).map(|entry| entry.version)
    }

    fn views(&self) -> &[FricoXrViewReport] {
        bounded(&self.raw.stereo_views, self.raw.stereo_view_count)
    }

    fn blend_modes(&self) -> impl Iterator<Item = &'static CStr> {
        bounded(&self.raw.blend_modes, self.raw.blend_mode_count)
            .iter()
            .copied()
            .map(labels::blend_mode)
    }

    fn rates(&self) -> &[f32] {
        bounded(&self.raw.refresh_rates_hz, self.raw.refresh_rate_count)
    }

    fn tracking(&self) -> [(&'static str, FricoXrTriState); 5] {
        let r = self.raw;
        [
            ("orientation_tracking", r.orientation_tracking),
            ("position_tracking", r.position_tracking),
            ("hand_tracking_supported", r.hand_tracking_supported),
            (
                "eye_gaze_interaction_supported",
                r.eye_gaze_interaction_supported,
            ),
            ("user_presence_supported", r.user_presence_supported),
        ]
    }
}

fn bounded<T>(buffer: &[T], count: u32) -> &[T] {
    &buffer[..buffer.len().min(count as usize)]
}

fn hz(hz: f32) -> String {
    let scaled = ((f64::from(hz) * 100.0 + 0.5) as i64).max(0);
    let (whole, fraction) = (scaled / 100, scaled % 100);
    if fraction % 10 == 0 {
        format!("{whole}.{}", fraction / 10)
    } else {
        format!("{whole}.{fraction:02}")
    }
}

fn tristate(state: FricoXrTriState) -> Option<bool> {
    match state {
        FRICO_XR_TRISTATE_TRUE => Some(true),
        FRICO_XR_TRISTATE_FALSE => Some(false),
        _ => None,
    }
}

fn ascii(label: &CStr) -> &str {
    label.to_str().unwrap_or("")
}

fn c_label(pointer: &*const c_char) -> Option<&CStr> {
    // Report profile labels are static probe data, or supplied by the C
    // formatter caller and readable for the duration of that call.
    (!pointer.is_null()).then(|| unsafe { CStr::from_ptr(*pointer) })
}

#[derive(Default)]
struct Output(Vec<u8>);

impl Output {
    fn text(&mut self, text: &str) {
        self.bytes(text.as_bytes());
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn value(&mut self, value: impl Display) {
        let _ = write!(self, "{value}");
    }

    fn separated<T, I: IntoIterator<Item = T>>(
        &mut self,
        items: I,
        separator: &str,
        mut item: impl FnMut(&mut Self, T),
    ) {
        for (index, value) in items.into_iter().enumerate() {
            if index > 0 {
                self.text(separator);
            }
            item(self, value);
        }
    }
}

impl Write for Output {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.text(text);
        Ok(())
    }
}

pub(crate) fn render(
    raw: &FricoXrReport,
    extensions: &[FricoXrExtensionEntry],
    json: bool,
) -> Vec<u8> {
    let report = ReportView { raw, extensions };
    if json {
        json::render(&report)
    } else {
        text::render(&report)
    }
}
