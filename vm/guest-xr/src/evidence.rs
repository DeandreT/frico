// SPDX-License-Identifier: MIT

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const MAP_LIMIT: usize = 4 * 1024 * 1024;
const CLIENT_JSON: u64 = 32_000;
const CLIENT_STDERR: u64 = 8_000;
const SERVICE_LOG: u64 = 12_000;
const VULKAN: &str = "/usr/lib/libvulkan.so.1.4.328";
const LVP: &str = "lib/libvulkan_lvp.so";
const LLVM: &str = "lib/libLLVM.so.21.1";

fn read_maps(path: &Path) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((MAP_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAP_LIMIT {
        return Err(io::Error::other(
            "runtime map evidence exceeded its byte limit",
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn executable_maps(text: &str) -> HashSet<&Path> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let perms = fields.nth(1)?;
            let path = fields.nth(3)?;
            if !perms.contains('x') || !path.starts_with('/') || fields.next().is_some() {
                return None;
            }
            Some(Path::new(path))
        })
        .collect()
}

fn loader_paths(text: &str, selected_names: Option<&[&str]>) -> HashSet<PathBuf> {
    text.lines()
        .filter_map(|line| {
            let (_, raw) = line.rsplit_once("calling init: ")?;
            let path = Path::new(raw.trim_ascii());
            if !path.is_absolute() {
                return None;
            }
            if let Some(names) = selected_names
                && !names
                    .iter()
                    .any(|name| path.file_name().is_some_and(|value| value == *name))
            {
                return None;
            }
            fs::canonicalize(path).ok()
        })
        .collect()
}

pub fn stereo_maps(run: &Path, pid: u32, log: &Path) -> io::Result<()> {
    let text = read_maps(&PathBuf::from(format!("/proc/{pid}/maps")))?;
    let service = executable_maps(&text);
    let client = loader_paths(
        &read_maps(log)?,
        Some(&[
            "libopenxr_loader.so.1",
            "libopenxr_monado.so",
            "libvulkan.so.1",
            "libvulkan_lvp.so",
        ]),
    );
    let lvp = run.join(LVP);
    if [Path::new(VULKAN), &lvp, &run.join(LLVM)]
        .into_iter()
        .all(|path| service.contains(path))
        && [
            Path::new("/usr/lib/libopenxr_loader.so.1.1.53"),
            Path::new("/usr/lib/libopenxr_monado.so"),
            Path::new(VULKAN),
            &lvp,
        ]
        .into_iter()
        .all(|path| client.contains(path))
    {
        return Ok(());
    }
    Err(io::Error::other(
        "missing pinned stereo runtime map evidence",
    ))
}

pub fn zink_maps(run: &Path, log: &Path) -> io::Result<()> {
    let paths = loader_paths(&read_maps(log)?, None);
    let required = [
        Path::new("/usr/lib/libEGL.so.1.1.0"),
        Path::new("/usr/lib/libGLESv2.so.2.1.0"),
        Path::new("/usr/lib/libGLdispatch.so.0.0.0"),
        Path::new("/usr/lib/libEGL_mesa.so.0.0.0"),
        Path::new("/usr/lib/libgallium-26.3.0-devel.so"),
        Path::new("/usr/lib/libsensors.so.5.0.0"),
        Path::new(VULKAN),
        &run.join(LVP),
        &run.join(LLVM),
    ];
    if required.into_iter().all(|path| paths.contains(path))
        && !paths.contains(Path::new("/usr/lib/libvulkan_lvp.so"))
    {
        return Ok(());
    }
    Err(io::Error::other(
        "missing or unexpected pinned Zink runtime map evidence",
    ))
}

fn head(out: &mut impl Write, file: &Path, size: u64) -> io::Result<()> {
    io::copy(&mut File::open(file)?.take(size), out)?;
    Ok(())
}

fn tail(out: &mut impl Write, file: &Path, size: u64) -> io::Result<()> {
    let mut file = File::open(file)?;
    let start = file.metadata()?.len().saturating_sub(size);
    file.seek(SeekFrom::Start(start))?;
    io::copy(&mut file.take(size), out)?;
    Ok(())
}

pub fn service_log(out: &mut impl Write, dir: &Path) -> io::Result<()> {
    head(out, &dir.join("service.log"), SERVICE_LOG)
}

pub fn stereo(
    out: &mut impl Write,
    dir: &Path,
    name: &str,
    ready: bool,
    rc: i32,
    debug: bool,
) -> io::Result<()> {
    writeln!(out, "FRICO_GUEST_XR_BEGIN {name} {} {rc}", u8::from(ready))?;
    head(out, &dir.join("client.json"), CLIENT_JSON)?;
    writeln!(out, "\nFRICO_GUEST_XR_STDERR")?;
    if !debug || rc != 0 {
        head(out, &dir.join("client.stderr"), CLIENT_STDERR)?;
    }
    writeln!(out, "\nFRICO_GUEST_XR_SERVICE")?;
    service_log(out, dir)?;
    writeln!(out, "\nFRICO_GUEST_XR_END")
}

pub fn zink(out: &mut impl Write, dir: &Path, name: &str, rc: i32, debug: bool) -> io::Result<()> {
    writeln!(out, "FRICO_GUEST_ZINK_BEGIN {name} {rc}")?;
    head(out, &dir.join("client.json"), CLIENT_JSON)?;
    writeln!(out, "\nFRICO_GUEST_ZINK_STDERR")?;
    if !debug || rc != 0 {
        tail(out, &dir.join("client.stderr"), CLIENT_STDERR)?;
    }
    writeln!(out, "\nFRICO_GUEST_ZINK_END")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_require_an_executable_absolute_mapping() {
        let sample = concat!(
            "100-200 r--p 0 00:00 0 /not-executable\n",
            "200-300 r-xp 0 00:00 0 /expected\n",
            "300-400 r-xp 0 00:00 0 /gone (deleted)\n",
            "400-500 rwxp 0 00:00 0 [anon]\n",
        );
        assert_eq!(
            executable_maps(sample),
            HashSet::from([Path::new("/expected")])
        );
    }
}
