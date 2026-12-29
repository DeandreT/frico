// SPDX-License-Identifier: MIT
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) mod dxvk;

const UNKNOWN: &str = "unknown ?????????????";

fn validated(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?.strip_suffix('\n')?;
    let (stage, bits) = text.split_once(' ')?;
    if !matches!(
        stage,
        "manifest"
            | "imports"
            | "negotiation"
            | "loader"
            | "extensions"
            | "instance"
            | "empty"
            | "enumeration"
            | "other"
            | "a650"
    ) || bits.len() != 13
        || !bits.bytes().all(|b| matches!(b, b'0' | b'1' | b'?'))
    {
        return None;
    }
    Some(text.into())
}

fn bounded(cmd: &mut Command, limit: Duration, cap: u64) -> Option<Vec<u8>> {
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return None,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                // The child leads its own group and has not been reaped.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return None;
            }
        }
    }
    // A descendant holding stdout open must never stall the serial loop.
    let pipe = child.stdout.take()?;
    if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return None;
    }
    let mut data = Vec::new();
    pipe.take(cap + 1).read_to_end(&mut data).ok()?;
    (data.len() as u64 <= cap).then_some(data)
}

fn helper() -> Command {
    // UID alone drops the Frame user's supplementary video/render groups.
    let mut cmd = Command::new("/usr/bin/setpriv");
    cmd.env_clear()
        .env("HOME", "/nonexistent")
        .env("LC_ALL", "C")
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .args([
            "--reuid=steamos",
            "--regid=steamos",
            "--init-groups",
            "--no-new-privs",
            "/usr/lib/frico/gfx-check",
        ]);
    cmd
}

pub fn snapshot() -> String {
    bounded(helper().arg("--turnip-status"), Duration::from_secs(8), 48)
        .and_then(|data| validated(&data))
        .unwrap_or_else(|| UNKNOWN.into())
}

#[test]
fn helper_failure_is_bounded() {
    for script in [
        "echo private",
        "echo 'a650 1111111111111'; exit 1",
        "sleep 5",
        "yes",
    ] {
        let mut cmd = Command::new("/bin/sh");
        assert!(
            bounded(cmd.args(["-c", script]), Duration::from_millis(150), 48)
                .and_then(|data| validated(&data))
                .is_none()
        );
    }
    assert_eq!(
        validated(b"empty 1111?????????\n").unwrap(),
        "empty 1111?????????"
    );
}

const REQUIRED: [&str; 13] = [
    "loaderVulkan1.3",
    "deviceVulkan1.3",
    "shaderDrawParameters",
    "samplerMirrorClampToEdge",
    "descriptorIndexing",
    "shaderStorageTexelBufferArrayNonUniformIndexing",
    "shaderStorageImageArrayNonUniformIndexing",
    "descriptorBindingVariableDescriptorCount",
    "VK_KHR_push_descriptor",
    "VK_EXT_robustness2",
    "robustBufferAccess2",
    "robustImageAccess2",
    "nullDescriptor",
];
const SET_LIMITS: [&str; 3] = [
    "maxPerStageDescriptorUpdateAfterBindSampledImages",
    "maxPerStageDescriptorUpdateAfterBindStorageImages",
    "maxPerStageDescriptorUpdateAfterBindStorageBuffers",
];
const REVISION: &str = "212991fc2c266bc0d59f4c4ce8f80f7126508d71";

fn flag(value: &serde_json::Value) -> Option<char> {
    match value {
        serde_json::Value::Bool(true) => Some('1'),
        serde_json::Value::Bool(false) => Some('0'),
        serde_json::Value::Null => Some('?'),
        _ => None,
    }
}

// Project only the pinned hardware report. Never forward names, errors,
// arbitrary keys, numeric driver fields or even the helper's status strings.
fn compact(data: &[u8]) -> Option<String> {
    let report: serde_json::Value = serde_json::from_slice(data).ok()?;
    if report["scope"] != "vkd3d_proton_vulkan_prerequisites"
        || report["revision"] != REVISION
        || report["mode"] != "hardware"
        || report["descriptor_set_path"]["minimum"] != 1_000_000
    {
        return None;
    }
    let checks = report["required"]["checks"].as_object()?;
    let limits = report["descriptor_set_path"]["limits"].as_object()?;
    let adapter = report.get("selected_device")?;
    if adapter.is_null() {
        if !report["error"].is_string() || !limits.is_empty() || checks.len() > 1 {
            return None;
        }
        let loader = if checks.is_empty() {
            '?'
        } else {
            flag(checks.get(REQUIRED[0])?)?
        };
        return Some(format!("unavailable {loader}???????????? ??? ?"));
    }
    if adapter["path_class"] != "hardware_turnip_a650"
        || !report.get("error")?.is_null()
        || checks.len() != REQUIRED.len()
    {
        return None;
    }
    let bits: String = REQUIRED
        .iter()
        .map(|key| flag(checks.get(*key)?))
        .collect::<Option<_>>()?;
    let buffer = flag(adapter.get("descriptorBuffer")?)?;
    let mut set = String::new();
    if limits.is_empty() && &bits[3..8] == "?????" {
        set.push_str("???");
    } else {
        if limits.len() != SET_LIMITS.len() || bits[3..8].contains('?') {
            return None;
        }
        for key in SET_LIMITS {
            let n = u32::try_from(limits.get(key)?.as_u64()?).ok()?;
            set.push(if n >= 1_000_000 { '1' } else { '0' });
        }
    }
    let extensions_valid = match (&bits[8..10], buffer) {
        ("??", '?') | ("00" | "10", '0' | '1') => &bits[10..] == "???",
        ("01" | "11", '0' | '1') => !bits[10..].contains('?'),
        _ => false,
    };
    if bits[..2].contains('?')
        || (&bits[1..2] == "1" && bits[2..8].contains('?'))
        || !extensions_valid
    {
        return None;
    }
    Some(format!("a650 {bits} {set} {buffer}"))
}

pub fn vkd3d() -> String {
    read_vkd3d(helper().arg("--vkd3d-status"), Duration::from_secs(8))
}

fn read_vkd3d(cmd: &mut Command, limit: Duration) -> String {
    bounded(cmd, limit, 4096)
        .and_then(|data| compact(&data))
        .unwrap_or_else(|| "unknown ????????????? ??? ?".into())
}

#[cfg(test)]
fn reference() -> serde_json::Value {
    use serde_json::{Map, Value, json};
    let checks: Map<String, Value> = REQUIRED
        .iter()
        .map(|&name| (name.into(), json!(name != "nullDescriptor")))
        .collect();
    let limits: Map<String, Value> = SET_LIMITS
        .iter()
        .map(|&name| {
            (
                name.into(),
                json!(if name == SET_LIMITS[1] {
                    999_999
                } else {
                    1_000_000
                }),
            )
        })
        .collect();
    json!({
        "scope": "vkd3d_proton_vulkan_prerequisites", "revision": REVISION,
        "mode": "hardware", "error": null,
        "selected_device": {"path_class": "hardware_turnip_a650", "descriptorBuffer": true, "device_name": "private"},
        "required": {"checks": checks},
        "descriptor_set_path": {"minimum": 1_000_000, "limits": limits},
    })
}

#[cfg(test)]
fn no_gpu() -> serde_json::Value {
    use serde_json::json;
    let mut report = reference();
    report["selected_device"] = json!(null);
    report["error"] = json!("no Vulkan devices: private");
    report["required"]["checks"] = json!({"loaderVulkan1.3":true});
    report["descriptor_set_path"]["limits"] = json!({});
    report
}

#[cfg(test)]
pub(super) fn fixture(index: usize) -> String {
    let report = match index {
        1 => reference(),
        2 => no_gpu(),
        3 => {
            return read_vkd3d(
                &mut Command::new("/nonexistent/frico-gfx-check"),
                Duration::from_secs(2),
            );
        }
        _ => panic!("unexpected graphics request"),
    };
    read_vkd3d(
        Command::new("/usr/bin/printf")
            .arg("%s\n")
            .arg(report.to_string()),
        Duration::from_secs(2),
    )
}

#[test]
fn fixed_projection_rejects_malformed_or_incomplete_evidence() {
    use serde_json::json;
    let project = |value: serde_json::Value| compact(value.to_string().as_bytes());
    let mut report = reference();
    assert_eq!(
        project(report.clone()).as_deref(),
        Some("a650 1111111111110 101 1")
    );
    for (pointer, bad) in [
        ("/revision", json!("different")),
        ("/mode", json!("lavapipe-test")),
        ("/selected_device/path_class", json!("software_lavapipe")),
        ("/required/checks/descriptorIndexing", json!("yes")),
        ("/required/checks/nullDescriptor", json!(null)),
        (
            "/descriptor_set_path/limits/maxPerStageDescriptorUpdateAfterBindStorageImages",
            json!(-1),
        ),
        ("/descriptor_set_path/minimum", json!(1)),
    ] {
        let mut corrupt = report.clone();
        *corrupt.pointer_mut(pointer).unwrap() = bad;
        assert!(project(corrupt).is_none(), "{pointer}");
    }
    report["required"]["checks"]
        .as_object_mut()
        .unwrap()
        .remove("nullDescriptor");
    assert!(project(report).is_none());
    assert_eq!(
        project(no_gpu()).as_deref(),
        Some("unavailable 1???????????? ??? ?")
    );
}

#[test]
fn failed_vkd3d_helper_gives_no_evidence() {
    let limit = Duration::from_millis(150);
    let unknown = "unknown ????????????? ??? ?";
    assert_eq!(
        read_vkd3d(&mut Command::new("/nonexistent/frico-gfx-check"), limit),
        unknown
    );
    for script in [
        "echo private",
        "kill -KILL $$",
        "sleep 5",
        "yes",
        "echo '{}'",
    ] {
        assert_eq!(
            read_vkd3d(Command::new("/bin/sh").args(["-c", script]), limit),
            unknown
        );
    }
}
