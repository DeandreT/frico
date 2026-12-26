// SPDX-License-Identifier: MIT
//! Physical temperature sampling. Never use a PMIC alarm's stage estimate.

use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::policy::{
    ATTR_MAX, BATTERY_COMPATIBLE, DT_MAX, PMIC, Stop, Temperatures, attribute, compatible_tokens,
    dt_node_enabled,
};
use crate::sysfs::{direct, entries, read_small, read_sys, relative_link};

const DT: &str = "firmware/devicetree/base";
const IIO: &str = "bus/iio/devices";
const INPUT: &str = "in_temp_die_temp_input";

pub fn numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|digits| {
        !digits.is_empty() && digits.len() <= 6 && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn battery_driver(sys: &File) -> Result<(), Stop> {
    for path in [
        "class/power_supply/battery/device/of_node/compatible",
        "class/power_supply/battery/of_node/compatible",
    ] {
        match read_sys(sys, path, DT_MAX) {
            Ok(raw) => {
                if compatible_tokens(&raw)
                    .is_some_and(|mut tokens| tokens.any(|token| token == BATTERY_COMPATIBLE))
                {
                    return Ok(());
                }
                return Err(Stop::InvalidBattery);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(Stop::InvalidBattery),
        }
    }
    Err(Stop::MissingBattery)
}

fn property(node: &File, key: &str) -> io::Result<Option<Vec<u8>>> {
    match direct(node, key, false) {
        Ok(file) => read_small(file, ATTR_MAX).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn enabled(node: &File) -> io::Result<bool> {
    dt_node_enabled(true, property(node, "status")?.as_deref())
        .ok_or(io::ErrorKind::InvalidData.into())
}

fn node(parent: &File, path: &str) -> io::Result<File> {
    let child = direct(parent, path, true)?;
    if !enabled(&child)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(child)
}

fn expect(node: &File, key: &str, value: &[u8]) -> io::Result<()> {
    if property(node, key)?.as_deref() != Some(value) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn handle(node: &File) -> io::Result<[u8; 4]> {
    let primary = property(node, "phandle")?;
    let legacy = property(node, "linux,phandle")?;
    if primary.is_some() && legacy.is_some() && primary != legacy {
        return Err(io::ErrorKind::InvalidData.into());
    }
    primary
        .or(legacy)
        .and_then(|v| v.try_into().ok())
        .filter(|v| *v != [0; 4] && *v != [255; 4])
        .ok_or(io::ErrorKind::InvalidData.into())
}

// ADC5 uses the DT label as extend_name, falling back to the datasheet
// name. Only channel 6 has the default "die_temp" on these PMICs.
fn die_channel(adc: &File) -> io::Result<()> {
    let mut found = false;
    for (name, kind) in entries(adc.try_clone()?, 128)? {
        if kind == libc::DT_REG {
            continue;
        }
        if kind != libc::DT_DIR {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let child = direct(adc, &name, true)?;
        if !enabled(&child)? {
            continue;
        }
        let reg = property(&child, "reg")?.ok_or(io::ErrorKind::InvalidData)?;
        let label = property(&child, "label")?;
        if reg.len() != 4 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if reg == 6u32.to_be_bytes() {
            if found || !matches!(label.as_deref(), None | Some(b"die_temp\0")) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            expect(&child, "qcom,pre-scaling", &[0, 0, 0, 1, 0, 0, 0, 1])?;
            found = true;
        } else if label.is_some_and(|v| v.split(|&b| b == 0).next() == Some(b"die_temp")) {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    if !found {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn identity(dir: &File) -> io::Result<(u64, u64)> {
    let meta = dir.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

fn providers(sys: &File) -> io::Result<[File; 3]> {
    let dt = node(sys, DT)?;
    let soc = node(&dt, "soc@0")?;
    let spmi = node(&soc, "spmi@c440000")?;
    let mut expected = Vec::new();
    let mut handles = Vec::new();
    for (zone, sid) in PMIC.iter().zip([0, 2, 4]) {
        let pmic = node(&spmi, &format!("pmic@{sid}"))?;
        let alarm = node(&pmic, "temp-alarm@2400")?;
        let adc = node(&pmic, "adc@3100")?;
        let sensor = handle(&alarm)?;
        let input = handle(&adc)?;
        for id in [sensor, input] {
            if handles.contains(&id) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            handles.push(id);
        }
        let zone = node(&node(&dt, "thermal-zones")?, zone)?;
        expect(&zone, "thermal-sensors", &sensor)?;
        expect(&alarm, "compatible", b"qcom,spmi-temp-alarm\0")?;
        expect(&alarm, "reg", &0x2400u32.to_be_bytes())?;
        expect(&alarm, "#thermal-sensor-cells", &[0; 4])?;
        expect(&alarm, "io-channel-names", b"thermal\0")?;
        expect(&alarm, "io-channels", &[input, 6u32.to_be_bytes()].concat())?;
        expect(&adc, "compatible", b"qcom,spmi-adc5\0")?;
        expect(&adc, "reg", &0x3100u32.to_be_bytes())?;
        expect(&adc, "#io-channel-cells", &1u32.to_be_bytes())?;
        die_channel(&adc)?;
        expected.push(identity(&adc)?);
    }

    // Resolve each ordinary relative link once, from its pinned parent.
    // The input is opened from the matched device fd, never by bus number.
    let bus = direct(sys, IIO, true)?;
    let mut devices = [None, None, None];
    for (entry, _) in entries(bus.try_clone()?, 64)? {
        if !numbered(&entry, "iio:device") {
            continue;
        }
        let path = format!("{IIO}/{}", relative_link(&bus, &entry)?);
        let device = direct(sys, &path, true)?;
        let link = match relative_link(&device, "of_node") {
            Ok(link) => link,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let id = identity(&direct(sys, &format!("{path}/{link}"), true)?)?;
        if let Some(index) = expected.iter().position(|&wanted| wanted == id)
            && devices[index].replace(device).is_some()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    let [Some(a), Some(b), Some(c)] = devices else {
        return Err(io::ErrorKind::NotFound.into());
    };
    Ok([a, b, c])
}

// One read, no retries. IIO_VAL_INT emits a canonical integer plus LF.
fn processed(device: &File) -> Option<Vec<u8>> {
    let mut input = direct(device, INPUT, false).ok()?;
    if !input.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = [0u8; 8];
    let len = input.read(&mut buf).ok()?;
    let digits = buf[..len].strip_suffix(b"\n")?;
    (matches!(digits.first(), Some(b'1'..=b'9'))
        && digits.len() <= 6
        && digits.iter().all(u8::is_ascii_digit))
    .then(|| digits.to_vec())
}

pub struct Sensors([File; 3]);

impl Sensors {
    pub fn discover(sys: &File) -> Result<Self, Stop> {
        battery_driver(sys)?;
        providers(sys).map(Self).map_err(|_| Stop::InvalidThermal)
    }

    pub fn temperatures(&self, sys: &File) -> Result<(), Stop> {
        self.sweep(sys, processed)
    }

    fn sweep(
        &self,
        sys: &File,
        mut read: impl FnMut(&File) -> Option<Vec<u8>>,
    ) -> Result<(), Stop> {
        let mut temperatures = Temperatures::default();
        let dir = direct(sys, "class/thermal", true).map_err(|_| Stop::MissingThermal)?;
        for (entry, _) in entries(dir, 256).map_err(|_| Stop::ThermalScan)? {
            if !numbered(&entry, "thermal_zone") {
                continue;
            }
            let path = Path::new("class/thermal").join(entry);
            let name = read_sys(sys, path.join("type"), ATTR_MAX).map_err(|_| Stop::ThermalScan)?;
            let name = attribute(&name).ok_or(Stop::ThermalScan)?;
            temperatures.add(name, || match PMIC.iter().position(|zone| *zone == name) {
                Some(index) => read(&self.0[index]),
                None => read_sys(sys, path.join("temp"), ATTR_MAX).ok(),
            })?;
        }
        temperatures.finish()
    }
}

#[cfg(test)]
mod tests;
