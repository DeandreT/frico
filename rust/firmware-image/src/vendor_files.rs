// SPDX-License-Identifier: MIT
//! Exact vendor paths and file-name families supported by the PICO 4 overlay.

use crate::ext4::Ext4;
use crate::payload::{FW, Payloads};
use crate::vendor::Sealed;
use crate::{Error, Result, check};

const ZAP: &str = "usr/lib/firmware/qcom/sm8250/pico/phoenix";
const SENSORS: &str = "usr/share/qcom/pico4/sensors";
const AUDIO: &str = "usr/share/qcom/pico4-audio";
const ACDB: &str = "usr/lib/pico4-audio/acdb";

#[derive(Clone, Copy)]
enum Family {
    Sensor,
    Capi,
    Acdb,
}

impl Family {
    fn matches(self, name: &[u8]) -> bool {
        let core = match self {
            Self::Sensor => name.strip_suffix(b".json"),
            Self::Acdb => name.strip_suffix(b".acdb"),
            Self::Capi => name
                .strip_prefix(b"libcapi")
                .or_else(|| name.strip_prefix(b"capi"))
                .and_then(|remaining| remaining.strip_suffix(b".so")),
        };
        core.is_some_and(|body| {
            let shape = match self {
                Self::Capi => (1..=100).contains(&body.len()),
                _ => body.len() <= 101 && body.first().is_some_and(u8::is_ascii_alphanumeric),
            };
            shape
                && body
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
        })
    }
}

fn flat(
    fs: &mut Ext4,
    out: &mut Payloads,
    family: Family,
    group: &'static str,
    source: &str,
    destination: &str,
) -> Result<()> {
    let names: Vec<_> = fs
        .listing(source)?
        .into_iter()
        .filter(|name| family.matches(name))
        .collect();
    check(
        (1..=512).contains(&names.len()),
        "Expected allowlisted vendor files are missing or too numerous",
    )?;
    let mut audio_tags = (false, false);
    for name in names {
        let name = std::str::from_utf8(&name).map_err(|_| Error("Invalid selected vendor name"))?;
        let data = fs.read(&format!("{source}/{name}"))?;
        if let Family::Acdb = family {
            check(
                data.len() >= 32 && data.starts_with(b"QCMSNDDB"),
                "Invalid vendor audio database header",
            )?;
            match &data[16..20] {
                b"GCDB" => audio_tags.0 = true,
                b"AVDB" => audio_tags.1 = true,
                _ => return Err(Error("Invalid vendor audio database type")),
            }
        }
        out.add(group, format!("{destination}/{name}"), data)?;
    }
    check(
        !matches!(family, Family::Acdb) || audio_tags == (true, true),
        "Vendor audio databases lack a required ACDB type",
    )
}

pub(crate) fn select(image: Sealed, out: &mut Payloads) -> Result<()> {
    let mut fs = Ext4::open(image)?;
    out.mdt("adreno650", ZAP, "a650_zap", |name| {
        fs.read(&format!("firmware/{name}"))
    })?;
    for name in ["a650_sqe.fw", "a650_gmu.bin"] {
        out.add(
            "adreno650",
            format!("{FW}/qcom/{name}"),
            fs.read(&format!("firmware/{name}"))?,
        )?;
    }
    out.add(
        "sensors",
        format!("{SENSORS}/sns_reg.conf"),
        fs.read("etc/sensors/sns_reg_config")?,
    )?;
    flat(
        &mut fs,
        out,
        Family::Sensor,
        "sensors",
        "etc/sensors/config",
        &format!("{SENSORS}/config"),
    )?;
    out.add(
        "audio",
        format!("{AUDIO}/acdb/adsp_avs_config.acdb"),
        fs.read("etc/acdbdata/adsp_avs_config.acdb")?,
    )?;
    let dsp = format!("{AUDIO}/dsp/adsp");
    flat(&mut fs, out, Family::Capi, "audio", "lib/rfsa/adsp", &dsp)?;
    if let Some(data) = fs.optional("lib/rfsa/adsp/sami_audio_config.json")? {
        out.add("audio", format!("{dsp}/sami_audio_config.json"), data)?;
    }
    flat(
        &mut fs,
        out,
        Family::Acdb,
        "audio",
        "etc/acdbdata/wsa8810/base/MTP",
        ACDB,
    )
}
