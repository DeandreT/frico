// SPDX-License-Identifier: MIT
//! One existing background client. Never export extension strings or Vulkan handles.
use ash::vk::{self, Handle};
#[cfg(not(test))]
use std::io::Write;

pub type GetOutputDevice = unsafe extern "C" fn(*mut u64, i32, vk::Instance);

#[derive(Clone, Copy)]
pub(super) struct Observation {
    pub enabled: bool,
    pub output: Option<GetOutputDevice>,
}

fn classify(n: usize, buf: &[u8]) -> (&'static str, usize) {
    if n == 0 {
        return ("absent", 0);
    }
    let Some(bytes) = buf.get(..n) else {
        return ("oversize", 0);
    };
    if bytes.last() != Some(&0) || bytes[..n - 1].contains(&0) {
        return ("bad-length", 0);
    }
    if n == 1 {
        return ("empty", 0);
    }
    let mut count = 0;
    let list = &bytes[..n - 1];
    let list = list.strip_suffix(b" ").unwrap_or(list);
    for token in list.split(|&b| b == b' ') {
        // VK_<vendor>_<extension>, each name fits Vulkan's terminated field.
        let Some(name) = token.strip_prefix(b"VK_") else {
            return ("bad-token", 0);
        };
        if token.len() >= vk::MAX_EXTENSION_NAME_SIZE
            || !name.contains(&b'_')
            || name
                .split(|&b| b == b'_')
                .any(|part| part.is_empty() || !part.iter().all(u8::is_ascii_alphanumeric))
        {
            return ("bad-token", 0);
        }
        count += 1;
    }
    ("valid", count)
}

impl Observation {
    pub const OFF: Self = Self {
        enabled: false,
        output: None,
    };

    pub fn emit(self, fields: &str) {
        if self.enabled {
            let line = format!("PICO_INIT_V1 {fields}\n");
            #[cfg(not(test))]
            let _ = std::io::stderr().write(line.as_bytes());
            #[cfg(test)]
            crate::generated::record(line);
        }
    }

    pub fn extensions(&mut self, stage: &str, n: usize, buf: &[u8]) {
        let (status, count) = classify(n, buf);
        if !matches!(status, "valid" | "empty") {
            // Do not request an output handle with uncertain instance requirements.
            self.output = None;
        }
        self.emit(&format!("{stage}={status} bytes={n} tokens={count}"));
    }

    pub fn creation<T>(self, stage: &str, result: Result<T, vk::Result>) -> Result<T, vk::Result> {
        if self.enabled {
            let status = match &result {
                Ok(_) => "ok",
                Err(vk::Result::ERROR_EXTENSION_NOT_PRESENT) => "unsupported",
                Err(_) => "failed",
            };
            self.emit(&format!("{stage}={status}"));
        }
        result
    }

    // SAFETY: output must come from the live system table and the devices
    // from this same instance. Never dereference a returned integer.
    pub unsafe fn output(
        self,
        instance: vk::Instance,
        devices: &[vk::PhysicalDevice],
        selected: vk::PhysicalDevice,
    ) {
        if !self.enabled {
            return;
        }
        let mut handle = 0;
        let state = if let Some(get) = self.output {
            unsafe { get(&mut handle, 2, instance) }; // TextureType_Vulkan
            if handle == 0 {
                "unknown"
            } else if handle == selected.as_raw() {
                "selected"
            } else if devices.iter().any(|d| d.as_raw() == handle) {
                "other"
            } else {
                "unmatched"
            }
        } else {
            "unavailable"
        };
        self.emit(&format!("output={state} adapters={}", devices.len()));
    }
}
