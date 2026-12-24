// SPDX-License-Identifier: MIT
//! Fixed modem and Bluetooth roles consumed by Frico.

use crate::fat::Fat16;
use crate::payload::{FW, Payloads};
use crate::{Result, check};

pub(crate) fn select(modem: &[u8], bluetooth: Option<&[u8]>, out: &mut Payloads) -> Result<()> {
    let mut fs = Fat16::new(modem)?;
    let image = fs.subdir(&fs.root()?, "image")?;
    for (name, group) in [
        ("adsp", "dsp-adsp"),
        ("slpi", "dsp-slpi"),
        ("cdsp", "dsp-cdsp"),
    ] {
        out.mdt(group, FW, name, |filename| fs.read(&image, filename))?;
    }
    for (group, name) in [
        ("dsp-adsp", "adspr.jsn"),
        ("dsp-adsp", "adspua.jsn"),
        ("dsp-slpi", "slpir.jsn"),
        ("dsp-slpi", "slpius.jsn"),
    ] {
        if image.contains_key(name) {
            out.add(group, format!("{FW}/{name}"), fs.read(&image, name)?)?;
        }
    }
    let wifi = fs.subdir(&image, "qca6390")?;
    for (source, target) in [
        ("amss20.bin", "amss.bin"),
        ("m3.bin", "m3.bin"),
        ("bdwlanq.elf", "board.bin"),
    ] {
        let data = fs.read(&wifi, source)?;
        check(
            target != "board.bin" || data.starts_with(b"\x7fELF"),
            "Expected a stock ath11k API 1 board payload",
        )?;
        out.add(
            "wifi-qca6390",
            format!("{FW}/ath11k/QCA6390/hw2.0/{target}"),
            data,
        )?;
    }
    if let Some(bluetooth) = bluetooth {
        let mut fs = Fat16::new(bluetooth)?;
        let image = fs.subdir(&fs.root()?, "image")?;
        for name in ["htbtfw20.tlv", "htnv20.bin"] {
            out.add(
                "bluetooth-qca6390",
                format!("{FW}/qca/{name}"),
                fs.read(&image, name)?,
            )?;
        }
    }
    Ok(())
}
