// SPDX-License-Identifier: MIT

use serde::Serialize;
use serde_json::ser::{CharEscape, CompactFormatter, Formatter};
use std::{
    ffi::{CStr, c_char},
    io::{self, Write},
};

struct ProbeFormatter;

impl Formatter for ProbeFormatter {
    fn write_char_escape<W: Write + ?Sized>(
        &mut self,
        writer: &mut W,
        escape: CharEscape,
    ) -> io::Result<()> {
        match escape {
            // Preserve the original probe's spelling for these control bytes.
            CharEscape::Backspace => writer.write_all(b"\\u0008"),
            CharEscape::FormFeed => writer.write_all(b"\\u000c"),
            _ => CompactFormatter.write_char_escape(writer, escape),
        }
    }
}

#[derive(Serialize, Default)]
pub(crate) struct Samples {
    pub left_8_16: [u8; 4],
    pub seam_left_31_16: [u8; 4],
    pub seam_right_32_16: [u8; 4],
    pub bottom_right_48_16: [u8; 4],
    pub top_right_48_48: [u8; 4],
}

#[derive(Serialize)]
pub(crate) struct Pixels {
    pub render_ok: bool,
    pub pixels_total: usize,
    pub pixels_matched: usize,
    pub pixels_bad: usize,
    pub max_channel_delta: u8,
    pub region_left_ok: usize,
    pub region_bottom_right_ok: usize,
    pub region_top_right_ok: usize,
    pub fnv1a_64: String,
    pub samples: Samples,
}

impl Default for Pixels {
    fn default() -> Self {
        Self {
            render_ok: false,
            pixels_total: 0,
            pixels_matched: 0,
            pixels_bad: 0,
            max_channel_delta: 0,
            region_left_ok: 0,
            region_bottom_right_ok: 0,
            region_top_right_ok: 0,
            fnv1a_64: "0000000000000000".into(),
            samples: Samples::default(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Surface {
    SurfacelessFbo,
    Pbuffer,
}

#[derive(Serialize)]
pub(crate) struct Report {
    schema_version: u8,
    pub stage: &'static str,
    pub egl_loaded: bool,
    pub gles_loaded: bool,
    pub client_ext_surfaceless: bool,
    pub client_ext_wayland: bool,
    pub client_ext_xcb: bool,
    pub client_ext_device: bool,
    pub dpy_ext_no_config_context: bool,
    pub dpy_ext_surfaceless_context: bool,
    pub egl_initialized: bool,
    pub egl_major: i32,
    pub egl_minor: i32,
    pub egl_error_hex: String,
    pub surface_mode: Surface,
    pub egl_vendor: String,
    pub egl_version: String,
    pub gl_vendor: String,
    pub gl_renderer: String,
    pub gl_version: String,
    pub gl_glsl_version: String,
    #[serde(flatten)]
    pub pixels: Pixels,
    pub error: String,
}

impl Report {
    pub fn new(surface_mode: Surface) -> Self {
        Self {
            schema_version: 1,
            stage: "dlopen_egl",
            egl_loaded: false,
            gles_loaded: false,
            client_ext_surfaceless: false,
            client_ext_wayland: false,
            client_ext_xcb: false,
            client_ext_device: false,
            dpy_ext_no_config_context: false,
            dpy_ext_surfaceless_context: false,
            egl_initialized: false,
            egl_major: 0,
            egl_minor: 0,
            egl_error_hex: format!("0x{:04x}", crate::abi::EGL_SUCCESS),
            surface_mode,
            egl_vendor: String::new(),
            egl_version: String::new(),
            gl_vendor: String::new(),
            gl_renderer: String::new(),
            gl_version: String::new(),
            gl_glsl_version: String::new(),
            pixels: Pixels::default(),
            error: String::new(),
        }
    }

    pub fn json_line(&self) -> serde_json::Result<Vec<u8>> {
        let mut line = Vec::new();
        self.serialize(&mut serde_json::Serializer::with_formatter(
            &mut line,
            ProbeFormatter,
        ))?;
        line.push(b'\n');
        Ok(line)
    }
}

// Khronos owns the source strings. Copy them before terminating EGL and keep
// the same report field byte limits as the original snprintf buffers.
pub(crate) unsafe fn copied_string(source: *const c_char, capacity: usize) -> String {
    if source.is_null() {
        return String::new();
    }
    let bytes = unsafe { CStr::from_ptr(source) }.to_bytes();
    String::from_utf8_lossy(&bytes[..bytes.len().min(capacity - 1)]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{Report, Surface};

    #[test]
    fn json_preserves_legacy_control_byte_escaping() {
        let mut report = Report::new(Surface::SurfacelessFbo);
        report.error = "failed: \"\\\n\r\t\u{1}\u{8}\u{c}".into();
        let line = String::from_utf8(report.json_line().unwrap()).unwrap();
        assert!(line.ends_with(concat!(
            r#""error":"failed: \"\\\n\r\t\u0001\u0008\u000c"}"#,
            "\n"
        )));
    }
}
