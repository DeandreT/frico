// SPDX-License-Identifier: MIT
//! Descriptor and acquisition tests using an isolated synthetic sysfs tree.

use super::*;
use crate::policy::TSENS;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const BATTERY: &str = "class/power_supply/battery/of_node/compatible";
const NUMBERS: [usize; 3] = [12, 3, 7];

struct Tree {
    root: PathBuf,
    sys: File,
}

impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn put(path: impl AsRef<Path>, data: impl AsRef<[u8]>) {
    fs::create_dir_all(path.as_ref().parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

fn pmic(i: usize) -> String {
    format!("{DT}/soc@0/spmi@c440000/pmic@{}", 2 * i)
}

impl Tree {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "frico-die-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let t = Self {
            sys: File::open(&root).unwrap(),
            root,
        };
        put(t.root.join(BATTERY), format!("{BATTERY_COMPATIBLE}\0"));
        fs::create_dir_all(t.root.join(IIO)).unwrap();
        fs::create_dir_all(t.root.join("class/thermal")).unwrap();
        for (i, name) in TSENS.iter().chain(&PMIC).enumerate() {
            let zone = t.root.join(format!("devices/z{i}"));
            put(zone.join("type"), format!("{name}\n"));
            put(zone.join("temp"), "37000\n");
            symlink(
                format!("../../devices/z{i}"),
                t.root.join(format!("class/thermal/thermal_zone{i}")),
            )
            .unwrap();
        }
        for (i, name) in PMIC.iter().enumerate() {
            let sensor = (10 + i as u32).to_be_bytes();
            let id = (21 + i as u32).to_be_bytes();
            put(
                t.root
                    .join(format!("{DT}/thermal-zones/{name}/thermal-sensors")),
                sensor,
            );
            let alarm = t.root.join(pmic(i)).join("temp-alarm@2400");
            put(alarm.join("phandle"), sensor);
            put(alarm.join("compatible"), b"qcom,spmi-temp-alarm\0");
            put(alarm.join("#thermal-sensor-cells"), [0; 4]);
            put(alarm.join("reg"), 0x2400u32.to_be_bytes());
            put(alarm.join("io-channel-names"), b"thermal\0");
            put(alarm.join("io-channels"), [id, 6u32.to_be_bytes()].concat());
            let adc = t.adc(i);
            put(adc.join("phandle"), id);
            put(adc.join("compatible"), b"qcom,spmi-adc5\0");
            put(adc.join("reg"), 0x3100u32.to_be_bytes());
            put(adc.join("#io-channel-cells"), 1u32.to_be_bytes());
            put(adc.join("die@6/reg"), 6u32.to_be_bytes());
            put(adc.join("die@6/label"), b"die_temp\0");
            put(adc.join("die@6/qcom,pre-scaling"), [0, 0, 0, 1, 0, 0, 0, 1]);
            put(adc.join("channel@9/reg"), 9u32.to_be_bytes());
            put(adc.join("channel@9/label"), b"chg_temp\0");
            put(t.device(i).join(INPUT), "37000\n");
            symlink(
                format!("../../{}/adc@3100", pmic(i)),
                t.device(i).join("of_node"),
            )
            .unwrap();
            symlink(format!("../../../devices/d{i}"), t.bus(i)).unwrap();
        }
        t
    }

    fn adc(&self, i: usize) -> PathBuf {
        self.root.join(pmic(i)).join("adc@3100")
    }
    fn device(&self, i: usize) -> PathBuf {
        self.root.join(format!("devices/d{i}"))
    }
    fn bus(&self, i: usize) -> PathBuf {
        self.root.join(format!("{IIO}/iio:device{}", NUMBERS[i]))
    }
    fn discover(&self) -> Result<Sensors, Stop> {
        Sensors::discover(&self.sys)
    }
}

#[test]
fn battery_precedes_discovery() {
    let t = Tree::new();
    fs::remove_dir_all(t.root.join(IIO)).unwrap();
    fs::remove_file(t.root.join(BATTERY)).unwrap();
    assert_eq!(t.discover().err(), Some(Stop::MissingBattery));
    put(t.root.join(BATTERY), b"other\0");
    assert_eq!(t.discover().err(), Some(Stop::InvalidBattery));
}

#[test]
fn each_zone_once_and_each_pinned_device_once() {
    let t = Tree::new();
    fs::remove_file(t.adc(0).join("die@6/label")).unwrap(); // datasheet default
    put(t.adc(1).join("channel@9/status"), b"disabled\0");
    put(t.adc(1).join("channel@9/label"), b"die_temp\0");
    for i in 14..17 {
        fs::remove_file(t.root.join(format!("devices/z{i}/temp"))).unwrap();
    }
    // Discovery needs no conversion or opened input.
    fs::remove_file(t.device(1).join(INPUT)).unwrap();
    let sensors = t.discover().unwrap();
    put(t.device(1).join(INPUT), "94999\n");
    let expected = [0, 1, 2].map(|i| identity(&File::open(t.device(i)).unwrap()).unwrap());
    assert_eq!(sensors.0.each_ref().map(|f| identity(f).unwrap()), expected);
    for _ in 0..2 {
        let mut counts = [0; 3];
        sensors
            .sweep(&t.sys, |device| {
                let i = expected
                    .iter()
                    .position(|&id| id == identity(device).unwrap())
                    .unwrap();
                counts[i] += 1;
                processed(device)
            })
            .unwrap();
        assert_eq!(counts, [1; 3]);
    }
    put(t.root.join("devices/z13/temp"), "80000\n");
    assert_eq!(sensors.temperatures(&t.sys), Err(Stop::TsensHot));
    put(t.root.join("devices/z13/temp"), "40000\n");
    put(t.root.join("devices/z16/type"), "pm8150-thermal\n");
    assert_eq!(sensors.temperatures(&t.sys), Err(Stop::DuplicateThermal));
    fs::remove_file(t.root.join("class/thermal/thermal_zone16")).unwrap();
    assert_eq!(sensors.temperatures(&t.sys), Err(Stop::MissingThermal));
}

#[test]
fn never_substitute_plausible_alarm_or_accept_malformed_input() {
    let t = Tree::new();
    let sensors = t.discover().unwrap();
    for i in 0..3 {
        let input = t.device(i).join(INPUT);
        put(&input, "95000\n");
        assert_eq!(sensors.temperatures(&t.sys), Err(Stop::PmicHot));
        fs::remove_file(&input).unwrap();
        assert_eq!(sensors.temperatures(&t.sys), Err(Stop::InvalidThermal));
        put(&input, "37000\n");
    }
    for bad in [
        "",
        "0\n",
        "-1\n",
        "+1\n",
        " 37\n",
        "037\n",
        "37000",
        "37000\r\n",
        "37\n1\n",
        "37\0\n",
        "200001\n",
        "9999999\n",
        "37000.0\n",
    ] {
        put(t.device(0).join(INPUT), bad);
        assert_eq!(
            sensors.temperatures(&t.sys),
            Err(Stop::InvalidThermal),
            "{bad:?}"
        );
    }
}

#[test]
fn cannot_redirect_a_verified_device_or_its_input() {
    let t = Tree::new();
    let sensors = t.discover().unwrap();
    fs::remove_file(t.bus(0)).unwrap();
    symlink("../../../devices/d1", t.bus(0)).unwrap();
    put(t.device(0).join(INPUT), "95000\n");
    assert_eq!(sensors.temperatures(&t.sys), Err(Stop::PmicHot));
    fs::remove_file(t.device(0).join(INPUT)).unwrap();
    put(t.device(0).join("in_temp_chg_temp_input"), "37000\n");
    symlink("in_temp_chg_temp_input", t.device(0).join(INPUT)).unwrap();
    assert_eq!(sensors.temperatures(&t.sys), Err(Stop::InvalidThermal));
}

#[test]
fn discovery_rejects_ambiguous_missing_and_escaping_links() {
    let t = Tree::new();
    let extra = t.root.join(IIO).join("iio:device42");
    symlink("../../../devices/d0", &extra).unwrap();
    assert!(t.discover().is_err());
    fs::remove_file(extra).unwrap();
    let link = t.device(2).join("of_node");
    fs::remove_file(&link).unwrap();
    assert!(t.discover().is_err());
    symlink(format!("../../{}/adc@3100", pmic(1)), &link).unwrap();
    assert!(t.discover().is_err());
    fs::remove_file(&link).unwrap();
    symlink("../../../outside", &link).unwrap();
    assert!(t.discover().is_err());
}

#[test]
fn reject_crossed_or_disabled_paths_and_label_substitution() {
    let t = Tree::new();
    let pm = t.root.join(pmic(0));
    let adc = t.adc(0);
    for (path, bad) in [
        (pm.join("status"), b"disabled\0".as_slice()),
        (adc.join("status"), b"disabled\0"),
        (adc.join("die@6/status"), b"disabled\0"),
        (adc.join("channel@9/reg"), &6u32.to_be_bytes()),
        (adc.join("channel@9/label"), b"die_temp\0"),
        (adc.join("die@6/label"), b"other\0"),
        (adc.join("die@6/reg"), &7u32.to_be_bytes()),
        (
            adc.join("die@6/qcom,pre-scaling"),
            &[0, 0, 0, 1, 0, 0, 0, 3],
        ),
        (adc.join("linux,phandle"), &22u32.to_be_bytes()),
        (
            pm.join("temp-alarm@2400/io-channels"),
            &[0, 0, 0, 22, 0, 0, 0, 6],
        ),
        (pm.join("temp-alarm@2400/io-channel-names"), b"thermal"),
        (
            t.root
                .join(format!("{DT}/thermal-zones/pm8150-thermal/thermal-sensors")),
            &11u32.to_be_bytes(),
        ),
    ] {
        let old = fs::read(&path).ok();
        put(&path, bad);
        assert!(t.discover().is_err(), "{path:?}");
        if let Some(old) = old {
            put(path, old);
        } else {
            fs::remove_file(path).unwrap();
        }
    }
    t.discover().unwrap();
}
