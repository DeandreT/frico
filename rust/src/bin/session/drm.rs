// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Passive DRM node and driver binding correlation for the pinned Phoenix topology.

use rustix::fs::{Access, FileType, major, minor};

use super::root::{Entry, Links, Root};

const CLASS: &str = "/sys/class/drm";
const PLATFORM: &str = "/sys/bus/platform";
const MIPI_DSI: &str = "/sys/bus/mipi-dsi";
const DRM_MAJOR: u32 = 226;
const DRM_ENTRIES: usize = 64;
const REQUIRED_MODE: &str = "4320x2160";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DevNumber {
    major: u32,
    minor: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Node {
    number: DevNumber,
    inode: (u64, u64),
    mode: u32,
    owner: (u32, u32),
    changed: (i128, i128),
}

#[derive(Debug, PartialEq, Eq)]
struct Evidence {
    primary: (String, Node),
    render: (String, Node),
    connector: String,
}

fn directory(root: &Root, path: &str, links: Links) -> Result<Entry, String> {
    let entry = root.lookup(path, links).map_err(|error| error.1)?;
    if entry.kind() != FileType::Directory {
        return Err(format!("{path} is not a directory"));
    }
    Ok(entry)
}

fn same_directory(root: &Root, link: &str, expected: &Entry) -> Result<(), String> {
    let actual = directory(root, link, Links::Resolve)?;
    if !same_identity(&actual, expected) {
        return Err(format!("{link} does not resolve to {}", expected.canonical));
    }
    Ok(())
}

fn same_identity(a: &Entry, b: &Entry) -> bool {
    a.canonical == b.canonical && (a.stat.st_dev, a.stat.st_ino) == (b.stat.st_dev, b.stat.st_ino)
}

fn bus_device(root: &Root, bus: &str, name: &str) -> Result<Entry, String> {
    let device = directory(root, &format!("{bus}/devices/{name}"), Links::Resolve)?;
    if !device.canonical.starts_with("/sys/devices/")
        || device.canonical.rsplit('/').next() != Some(name)
    {
        return Err(format!("{name}: unexpected kernel device path"));
    }
    Ok(device)
}

fn driver(root: &Root, device: &Entry, bus: &str, name: &str) -> Result<(), String> {
    let expected = directory(root, &format!("{bus}/drivers/{name}"), Links::Reject)?;
    same_directory(root, &format!("{}/driver", device.canonical), &expected)
        .map_err(|err| format!("{} binding: {err}", device.canonical))
}

fn child(device: &Entry, parent: &Entry) -> Result<(), String> {
    if device.canonical.rsplit_once('/').map(|(path, _)| path) != Some(parent.canonical.as_str()) {
        return Err(format!(
            "{} is not a child of {}",
            device.canonical, parent.canonical
        ));
    }
    Ok(())
}

fn of_node(root: &Root, device: &Entry, expected_compatible: &str) -> Result<Entry, String> {
    let node = directory(
        root,
        &format!("{}/of_node", device.canonical),
        Links::Resolve,
    )?;
    if !node.canonical.starts_with("/sys/firmware/devicetree/base/") {
        return Err(format!("{} has no in-tree OF node", device.canonical));
    }
    let compatible = record(root, &format!("{}/compatible", node.canonical), 512)?;
    if !compatible
        .strip_suffix('\0')
        .is_some_and(|values| values.split('\0').any(|value| value == expected_compatible))
    {
        return Err(format!(
            "{} does not advertise OF compatible {expected_compatible}",
            device.canonical
        ));
    }
    Ok(node)
}

fn gpu_binding(root: &Root, gpu: &Entry) -> Result<(), String> {
    driver(root, gpu, PLATFORM, "adreno")?;
    if of_node(root, gpu, "qcom,adreno-650.2")?.canonical
        != "/sys/firmware/devicetree/base/soc@0/gpu@3d00000"
    {
        return Err("Adreno device does not have the pinned Phoenix GPU OF node".to_owned());
    }
    Ok(())
}

fn panel_binding(root: &Root, mdss: &Entry) -> Result<(), String> {
    let primary = bus_device(root, PLATFORM, "ae94000.dsi")?;
    let secondary = bus_device(root, PLATFORM, "ae96000.dsi")?;
    for host in [&primary, &secondary] {
        child(host, mdss)?;
        driver(root, host, PLATFORM, "msm_dsi")?;
    }

    let panel = bus_device(root, MIPI_DSI, "ae94000.dsi.0")?;
    child(&panel, &primary)?;
    driver(root, &panel, MIPI_DSI, "panel-pico4-ls026b3sa")?;
    let panel_node = of_node(root, &panel, "pico,phoenix-ls026b3sa")?;
    let primary_node = directory(
        root,
        &format!("{}/of_node", primary.canonical),
        Links::Resolve,
    )?;
    if panel_node.canonical != format!("{}/panel@0", primary_node.canonical) {
        return Err("Panel OF node is not panel@0 on the primary DSI host".to_owned());
    }
    // The second peripheral participates in the bond but has no panel OF node or driver.
    let peripheral = bus_device(root, MIPI_DSI, "ae96000.dsi.0")?;
    child(&peripheral, &secondary)
}

fn kernel_node(root: &Root, path: &str) -> Result<Node, String> {
    let entry = root.lookup(path, Links::Reject).map_err(|error| error.1)?;
    let number = (entry.kind() == FileType::CharacterDevice).then(|| DevNumber {
        major: major(entry.stat.st_rdev),
        minor: minor(entry.stat.st_rdev),
    });
    #[cfg(test)]
    let number = number.or_else(|| {
        if entry.kind() != FileType::RegularFile {
            return None;
        }
        let [major, minor] = root.drm_fixture_number(path)?;
        Some(DevNumber { major, minor })
    });
    let number = number.ok_or_else(|| format!("{path} is not a character device"))?;
    if !entry.accessible(Access::READ_OK | Access::WRITE_OK) {
        return Err(format!("{path} is not readable and writable by the caller"));
    }
    // The caller re-observes this complete metadata stamp after the sysfs checks.
    let stat = entry.stat;
    Ok(Node {
        number,
        inode: (stat.st_dev, stat.st_ino),
        mode: stat.st_mode,
        owner: (stat.st_uid, stat.st_gid),
        changed: (stat.st_ctime.into(), stat.st_ctime_nsec.into()),
    })
}

fn decimal(raw: &str) -> Option<u32> {
    if raw.is_empty()
        || !raw.bytes().all(|byte| byte.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse().ok()
}

fn dev_record(raw: &str) -> Option<DevNumber> {
    let (major, minor) = raw.strip_suffix('\n').unwrap_or(raw).split_once(':')?;
    Some(DevNumber {
        major: decimal(major)?,
        minor: decimal(minor)?,
    })
}

fn record(root: &Root, path: &str, limit: usize) -> Result<String, String> {
    let bytes = root
        .lookup(path, Links::Reject)
        .map_err(|error| error.1)?
        .read(limit, false)
        .map_err(|error| format!("{path}: {error}"))?;
    String::from_utf8(bytes).map_err(|_| format!("{path}: invalid UTF-8"))
}

fn one<'a>(names: &[&'a str], label: &str) -> Result<&'a str, String> {
    match names {
        [name] => Ok(*name),
        [] => Err(format!(
            "missing {label} on the verified Phoenix DRM device"
        )),
        _ => Err(format!(
            "ambiguous {label} entries on the verified Phoenix DRM device"
        )),
    }
}

fn endpoint(
    root: &Root,
    dpu: &Entry,
    name: &str,
    observe_node: &impl Fn(&str) -> Result<Node, String>,
) -> Result<(Entry, Node), String> {
    let class = format!("{CLASS}/{name}");
    let dir = directory(root, &class, Links::Resolve)?;
    same_directory(root, &format!("{class}/device"), dpu)?;
    let sys_dev = format!("{}/dev", dir.canonical);
    let number = dev_record(&record(root, &sys_dev, 32)?)
        .ok_or_else(|| format!("{sys_dev}: invalid device number"))?;
    if number.major != DRM_MAJOR {
        return Err(format!(
            "{sys_dev}: expected DRM character major {DRM_MAJOR}"
        ));
    }
    same_directory(
        root,
        &format!("/sys/dev/char/{}:{}", number.major, number.minor),
        &dir,
    )?;
    let path = format!("/dev/dri/{name}");
    let device = observe_node(&path)?;
    if device.number != number {
        return Err(format!("{path}: device number does not match {sys_dev}"));
    }
    Ok((dir, device))
}

fn correlate(
    root: &Root,
    observe_node: impl Fn(&str) -> Result<Node, String>,
) -> Result<Evidence, String> {
    let mdss = bus_device(root, PLATFORM, "ae00000.display-subsystem")?;
    let dpu = bus_device(root, PLATFORM, "ae01000.display-controller")?;
    child(&dpu, &mdss)?;
    driver(root, &mdss, PLATFORM, "msm-mdss")?;
    driver(root, &dpu, PLATFORM, "msm_dpu")?;
    of_node(root, &dpu, "qcom,sm8250-dpu")?;
    let gpu = bus_device(root, PLATFORM, "3d00000.gpu")?;

    let names = root.bounded_names(CLASS, DRM_ENTRIES)?;
    let mut cards = Vec::new();
    let mut renders = Vec::new();
    let mut gpu_render = false;
    for name in &names {
        let card = name.strip_prefix("card").and_then(decimal).is_some();
        let render = name.strip_prefix("renderD").and_then(decimal).is_some();
        if !card && !render {
            continue;
        }
        let Ok(device) = directory(root, &format!("{CLASS}/{name}/device"), Links::Resolve) else {
            continue;
        };
        if same_identity(&device, &dpu) {
            if card {
                cards.push(name.as_str());
            } else {
                renders.push(name.as_str());
            }
        } else if render && same_identity(&device, &gpu) {
            gpu_render = true;
        }
    }
    let card = one(&cards, "DPU primary card")?;
    if renders.is_empty() && gpu_render {
        return Err("Split GPU/KMS is unsupported: the Phoenix GPU owns the render node, not the DPU primary".to_owned());
    }
    let render = one(&renders, "DPU render node")?;
    let (primary, primary_node) = endpoint(root, &dpu, card, &observe_node)?;
    let (_, render_node) = endpoint(root, &dpu, render, &observe_node)?;
    if primary_node.number == render_node.number {
        return Err("DRM primary and render device numbers must be distinct".to_owned());
    }

    let prefix = format!("{card}-DSI-");
    let connectors: Vec<_> = names
        .iter()
        .filter(|name| name.strip_prefix(&prefix).and_then(decimal).is_some())
        .map(String::as_str)
        .collect();
    let name = one(&connectors, "primary DSI connector")?;
    let class = format!("{CLASS}/{name}");
    let connector = directory(root, &class, Links::Resolve)?;
    if connector.canonical.rsplit('/').next() != Some(name) {
        return Err(format!("{class} resolves to a different connector"));
    }
    same_directory(root, &format!("{class}/device"), &primary)?;
    let status = record(root, &format!("{}/status", connector.canonical), 64)?;
    if status.strip_suffix('\n').unwrap_or(&status) != "connected" {
        return Err(format!("{name} is not connected"));
    }
    let modes = record(root, &format!("{}/modes", connector.canonical), 4096)?;
    if !modes.split('\n').any(|mode| mode == REQUIRED_MODE) {
        return Err(format!("{name} does not advertise {REQUIRED_MODE}"));
    }
    // A cached mode and a bound panel are separate observations, not a connector-to-panel link.
    gpu_binding(root, &gpu)?;
    panel_binding(root, &mdss)?;
    for (name, snapshot) in [(card, primary_node), (render, render_node)] {
        if observe_node(&format!("/dev/dri/{name}"))? != snapshot {
            return Err(format!("{name} metadata changed during inspection"));
        }
    }
    Ok(Evidence {
        primary: (card.to_owned(), primary_node),
        render: (render.to_owned(), render_node),
        connector: name.to_owned(),
    })
}

pub(super) fn inspect(root: &Root) -> Result<String, String> {
    let evidence = correlate(root, |path| kernel_node(root, path))?;
    Ok(format!(
        "Caller read/write access verified for DPU primary {} ({}:{}) and render {} ({}:{}); connected {} advertises {REQUIRED_MODE}. Phoenix Adreno and bonded DSI panel bindings observed; GPU initialization, active mode, refresh rate, rendering, and scanout are unverified.",
        evidence.primary.0,
        evidence.primary.1.number.major,
        evidence.primary.1.number.minor,
        evidence.render.0,
        evidence.render.1.number.major,
        evidence.render.1.number.minor,
        evidence.connector,
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::*;

    const MDSS: &str = "/sys/devices/platform/soc@0/ae00000.display-subsystem";
    const DPU: &str =
        "/sys/devices/platform/soc@0/ae00000.display-subsystem/ae01000.display-controller";
    const GPU: &str = "/sys/devices/platform/soc@0/3d00000.gpu";
    const DSI0: &str = "/sys/devices/platform/soc@0/ae00000.display-subsystem/ae94000.dsi";
    const DSI1: &str = "/sys/devices/platform/soc@0/ae00000.display-subsystem/ae96000.dsi";
    const PANEL: &str =
        "/sys/devices/platform/soc@0/ae00000.display-subsystem/ae94000.dsi/ae94000.dsi.0";
    const SECONDARY: &str =
        "/sys/devices/platform/soc@0/ae00000.display-subsystem/ae96000.dsi/ae96000.dsi.0";
    const PRIMARY: &str = "/sys/devices/platform/soc@0/ae00000.display-subsystem/ae01000.display-controller/drm/card7";
    const RENDER: &str = "/sys/devices/platform/soc@0/ae00000.display-subsystem/ae01000.display-controller/drm/renderD141";
    const DSI: &str = "/sys/devices/platform/soc@0/ae00000.display-subsystem/ae01000.display-controller/drm/card7/card7-DSI-2";
    const GPU_OF: &str = "/sys/firmware/devicetree/base/soc@0/gpu@3d00000";
    const DSI_OF: &str = "/sys/firmware/devicetree/base/soc@0/display@ae00000/dsi@ae94000";
    const PANEL_DRIVER: &str = "/sys/bus/mipi-dsi/drivers/panel-pico4-ls026b3sa";

    fn under(base: &Path, path: &str) -> std::path::PathBuf {
        base.join(path.trim_start_matches('/'))
    }

    fn link(base: &Path, name: &str, to: &str) {
        let path = under(base, name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(to, path).unwrap();
    }

    fn put(base: &Path, name: &str, contents: &str) {
        let path = under(base, name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn fixture(base: &Path) {
        for (device, bus, driver) in [
            (MDSS, PLATFORM, Some("msm-mdss")),
            (DPU, PLATFORM, Some("msm_dpu")),
            (GPU, PLATFORM, Some("adreno")),
            (DSI0, PLATFORM, Some("msm_dsi")),
            (DSI1, PLATFORM, Some("msm_dsi")),
            (PANEL, MIPI_DSI, Some("panel-pico4-ls026b3sa")),
            (SECONDARY, MIPI_DSI, None),
        ] {
            let name = device.rsplit('/').next().unwrap();
            fs::create_dir_all(under(base, device)).unwrap();
            link(base, &format!("{bus}/devices/{name}"), device);
            if let Some(driver) = driver {
                let driver = format!("{bus}/drivers/{driver}");
                fs::create_dir_all(under(base, &driver)).unwrap();
                link(base, &format!("{device}/driver"), &driver);
            }
        }
        let panel_of = format!("{DSI_OF}/panel@0");
        for (device, node, compatible) in [
            (
                DPU,
                "/sys/firmware/devicetree/base/soc@0/display@ae00000/dpu@ae01000",
                "qcom,sm8250-dpu",
            ),
            (GPU, GPU_OF, "qcom,adreno-650.2"),
            (PANEL, panel_of.as_str(), "pico,phoenix-ls026b3sa"),
        ] {
            put(
                base,
                &format!("{node}/compatible"),
                &format!("{compatible}\0"),
            );
            link(base, &format!("{device}/of_node"), node);
        }
        link(base, &format!("{DSI0}/of_node"), DSI_OF);
        for (name, sysfs, number) in [
            ("card7", PRIMARY, "226:7"),
            ("renderD141", RENDER, "226:141"),
        ] {
            put(base, &format!("{sysfs}/dev"), &format!("{number}\n"));
            link(base, &format!("{sysfs}/device"), DPU);
            link(base, &format!("{CLASS}/{name}"), sysfs);
            link(base, &format!("/sys/dev/char/{number}"), sysfs);
            put(base, &format!("/dev/dri/{name}"), "");
        }
        put(base, &format!("{DSI}/status"), "connected\n");
        put(base, &format!("{DSI}/modes"), "4320x2160\n2160x2160\n");
        link(base, &format!("{CLASS}/card7-DSI-2"), DSI);
        link(base, &format!("{DSI}/device"), PRIMARY);
    }

    fn synthetic(path: &str) -> Result<Node, String> {
        let minor = match path {
            "/dev/dri/card7" => 7,
            "/dev/dri/renderD141" => 141,
            _ => return Err(format!("no test metadata for {path}")),
        };
        Ok(Node {
            number: DevNumber {
                major: DRM_MAJOR,
                minor,
            },
            inode: (1, minor.into()),
            mode: 0o20660,
            owner: (1000, 1000),
            changed: (1, 0),
        })
    }

    #[test]
    fn correlates_a_dynamic_pair_and_connector() {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path());
        let root = Root::open(temp.path()).unwrap();
        let evidence = correlate(&root, synthetic).unwrap();
        assert_eq!(evidence.primary.0, "card7");
        assert_eq!(evidence.render.0, "renderD141");
        assert_eq!(evidence.connector, "card7-DSI-2");
    }

    #[test]
    fn kernel_observer_refuses_real_regular_files_fifos_and_links() {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path());
        let root = Root::open(temp.path()).unwrap();
        let path = "/dev/dri/card7";
        let inspect = || correlate(&root, |path| kernel_node(&root, path));
        assert!(inspect().unwrap_err().contains("not a character device"));
        fs::remove_file(under(temp.path(), path)).unwrap();
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &under(temp.path(), path),
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();
        assert!(inspect().unwrap_err().contains("not a character device"));
        fs::remove_file(under(temp.path(), path)).unwrap();
        link(temp.path(), path, "/dev/dri/renderD141");
        assert!(inspect().unwrap_err().contains("refusing symlink"));
    }

    #[test]
    fn refuses_a_missing_or_wrong_node_and_metadata_changes() {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path());
        let root = Root::open(temp.path()).unwrap();
        for problem in ["missing", "inaccessible", "wrong_number", "changed"] {
            let reads = std::cell::Cell::new(0);
            let result = correlate(&root, |path| {
                let mut node = synthetic(path)?;
                if path.ends_with("renderD141") {
                    reads.set(reads.get() + 1);
                    match problem {
                        "missing" | "inaccessible" => return Err(problem.to_owned()),
                        "wrong_number" => node.number.minor += 1,
                        "changed" if reads.get() == 2 => node.mode ^= 0o020,
                        _ => {}
                    }
                }
                Ok(node)
            });
            let detail = match problem {
                "wrong_number" => "device number does not match",
                "changed" => "metadata changed",
                other => other,
            };
            assert!(result.unwrap_err().contains(detail), "{problem}");
        }
    }

    #[test]
    fn refuses_unrelated_render_connector_and_binding() {
        for (name, destination, diagnostic) in [
            (
                "/sys/class/drm/renderD141".to_owned(),
                PRIMARY,
                "device number does not match",
            ),
            (
                "/sys/dev/char/226:141".to_owned(),
                PRIMARY,
                "does not resolve",
            ),
            (format!("{DSI}/device"), RENDER, "does not resolve"),
            (format!("{RENDER}/device"), MDSS, "missing DPU render"),
            (format!("{GPU}/driver"), PANEL_DRIVER, "binding"),
            (format!("{GPU}/of_node"), DSI_OF, "missing path"),
            (format!("{PANEL}/driver"), "", "binding"),
            (
                format!("{PANEL}/of_node"),
                GPU_OF,
                "does not advertise OF compatible",
            ),
            (
                format!("{MIPI_DSI}/devices/ae96000.dsi.0"),
                PANEL,
                "unexpected kernel device path",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            fixture(temp.path());
            fs::remove_file(under(temp.path(), &name)).unwrap();
            if !destination.is_empty() {
                link(temp.path(), &name, destination);
            }
            let root = Root::open(temp.path()).unwrap();
            let error = correlate(&root, synthetic).unwrap_err();
            assert!(error.contains(diagnostic), "{name}: {error}");
        }
    }

    #[test]
    fn identifies_split_gpu_kms_without_reading_a_module_parameter() {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path());
        let render = format!("{GPU}/drm/renderD141");
        fs::rename(under(temp.path(), RENDER), {
            let path = under(temp.path(), &render);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            path
        })
        .unwrap();
        for (name, destination) in [
            (format!("{render}/device"), GPU),
            (format!("{CLASS}/renderD141"), &render),
            ("/sys/dev/char/226:141".to_owned(), &render),
        ] {
            fs::remove_file(under(temp.path(), &name)).unwrap();
            link(temp.path(), &name, destination);
        }
        let root = Root::open(temp.path()).unwrap();
        assert!(
            correlate(&root, synthetic)
                .unwrap_err()
                .contains("Split GPU/KMS is unsupported")
        );
    }

    #[test]
    fn refuses_bad_status_mode_and_over_cap_records() {
        for (field, raw, diagnostic) in [
            ("status", "unknown\n".to_owned(), "not connected"),
            (
                "modes",
                "14320x2160\n1024x768\n".to_owned(),
                "does not advertise",
            ),
            (
                "modes",
                format!("4320x2160\n{}", "x".repeat(4096)),
                "exceeded",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            fixture(temp.path());
            put(temp.path(), &format!("{DSI}/{field}"), &raw);
            let root = Root::open(temp.path()).unwrap();
            let error = correlate(&root, synthetic).unwrap_err();
            assert!(error.contains(diagnostic), "{field}: {error}");
        }
        for text in [
            "226:01\n",
            "226:+1\n",
            "226:1\n\n",
            "226:1 extra",
            "226:4294967296",
        ] {
            assert_eq!(dev_record(text), None, "{text:?}");
        }
    }

    #[test]
    fn an_advertised_mode_on_another_card_cannot_enable_launch() {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path());
        put(temp.path(), &format!("{DSI}/modes"), "1024x768\n");
        let other = "/sys/devices/other/drm/card3/card3-DSI-1";
        put(temp.path(), &format!("{other}/status"), "connected\n");
        put(temp.path(), &format!("{other}/modes"), "4320x2160\n");
        link(temp.path(), &format!("{CLASS}/card3-DSI-1"), other);
        let root = Root::open(temp.path()).unwrap();
        let error = correlate(&root, synthetic).unwrap_err();
        assert!(error.contains("card7-DSI-2 does not advertise"));

        use super::super::{Args, Check, NOTE, Report, WRAPPER, report_only};
        let check = Check::new("gpu_and_panel", Err(error), "Verify the DRM pair and panel");
        let report = Report {
            schema_version: 1,
            ready: check.ok,
            proves_runtime_rendering_or_tracking: false,
            proves_physical_thermal_or_battery_safety: false,
            upstream_simulated_fallback_note: NOTE,
            exec_wrapper: WRAPPER,
            launch_env: Default::default(),
            checks: vec![check],
            warnings: Vec::new(),
        };
        for args in [
            Args {
                check: true,
                json: true,
                ..Default::default()
            },
            Args {
                dry_run: true,
                ..Default::default()
            },
        ] {
            let mut output = Vec::new();
            report_only(&report, &args, &mut output).unwrap();
            let output = String::from_utf8(output).unwrap();
            if args.json {
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&output).unwrap()["ready"],
                    false
                );
            } else {
                assert!(!output.contains("Dry-run command:"));
            }
        }
        assert!(report.exec_spec().is_none());
    }

    #[test]
    fn refuses_ambiguous_or_unbounded_drm_entries() {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path());
        let drm = under(temp.path(), CLASS);
        link(temp.path(), &format!("{CLASS}/renderD142"), RENDER);
        let root = Root::open(temp.path()).unwrap();
        assert!(
            correlate(&root, synthetic)
                .unwrap_err()
                .contains("ambiguous DPU render")
        );
        for index in 0..DRM_ENTRIES {
            fs::create_dir(drm.join(format!("extra{index}"))).unwrap();
        }
        assert!(
            correlate(&root, synthetic)
                .unwrap_err()
                .contains("too many entries")
        );
    }
}
