// SPDX-License-Identifier: MIT

use crate::protocol::{Result, require};
use rustix::{
    fs::{Mode, OFlags, open, openat},
    process::geteuid,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path, PathBuf},
};

pub const PINS: &str = include_str!("../../../../xr/driver/manifests/pico4_basalt_vit.json");
const BASALT: &str = "usr/lib/libbasalt.so.2.0.1";
const BASALT_ELF: &str = "libbasalt.so.2.0.1";
const CONFIG: &str = "usr/share/pico4-basalt/pico4-vio.json";
pub const LOADER: &str = "ld-linux-aarch64.so.1";

#[derive(Deserialize)]
pub struct Pin {
    size: usize,
    sha256: String,
}

#[derive(Deserialize)]
struct Member {
    #[serde(flatten)]
    pin: Pin,
    #[serde(default)]
    needed: Vec<String>,
    interpreter: Option<String>,
    runpath: Option<String>,
}

#[derive(Deserialize)]
pub struct Pins {
    schema: u32,
    header: Pin,
    target: BTreeMap<String, Member>,
    base: BTreeMap<String, Member>,
    sonames: BTreeMap<String, String>,
}

fn basename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+_-".contains(&b))
}

impl Pins {
    pub fn load() -> Result<Self> {
        let pins: Self = serde_json::from_str(PINS)?;
        require(
            pins.schema == 1
                && pins.base.len() == 23
                && pins.target.len() == 2
                && pins.target.contains_key(BASALT)
                && pins.target.contains_key(CONFIG),
            "invalid VIT pin manifest",
        )?;
        require(
            pins.base.keys().all(|name| basename(name))
                && pins
                    .sonames
                    .iter()
                    .all(|(alias, file)| basename(alias) && pins.base.contains_key(file)),
            "invalid pinned library name",
        )?;
        Ok(pins)
    }

    pub fn base_count(&self) -> usize {
        self.base.len()
    }

    pub fn probe_dependencies(&self, names: &[String]) -> Result<()> {
        require(
            names.iter().any(|name| name == "libc.so.6")
                && !names.is_empty()
                && names.iter().all(|name| self.sonames.contains_key(name)),
            "compiled guest probe has unexpected ELF dependencies",
        )
    }

    pub fn stage(&self, base: &Path, target: &Path, header: &Path, work: &Path) -> Result<PathBuf> {
        let header_parent = header.parent().ok_or("missing VIT header parent")?;
        let header_name = header.file_name().ok_or("missing VIT header name")?;
        fs::write(
            work.join("vit_interface.h"),
            read_pinned(header_parent, Path::new(header_name), &self.header)?,
        )?;
        let guest = work.join("guest");
        let lib = guest.join("usr/lib");
        fs::create_dir_all(&lib)?;
        for (name, member) in &self.base {
            fs::write(
                lib.join(name),
                read_pinned(base, &Path::new("usr/lib").join(name), &member.pin)?,
            )?;
        }
        for (relative, destination) in [
            (BASALT, lib.join(BASALT_ELF)),
            (CONFIG, guest.join("pico4-vio.json")),
        ] {
            let member = self
                .target
                .get(relative)
                .ok_or("missing pinned target member")?;
            fs::write(
                destination,
                read_pinned(target, &Path::new("overlay").join(relative), &member.pin)?,
            )?;
        }
        for (alias, name) in &self.sonames {
            if alias != name {
                std::os::unix::fs::symlink(name, lib.join(alias))?;
            }
        }
        std::os::unix::fs::symlink(BASALT_ELF, lib.join("libbasalt.so.2"))?;
        Ok(guest)
    }

    pub fn verify_closure(
        &self,
        guest: &Path,
        mut inspect: impl FnMut(&Path) -> Result<Elf>,
    ) -> Result<()> {
        let lib = guest.join("usr/lib");
        let basalt = inspect(&lib.join(BASALT_ELF))?;
        require(
            basalt.matches(self.target.get(BASALT).ok_or("missing Basalt pin")?),
            "unexpected Basalt ELF metadata",
        )?;
        for (name, spec) in &self.base {
            require(
                inspect(&lib.join(name))?.matches(spec),
                format!("pinned ELF metadata mismatch: {name}"),
            )?;
        }
        let mut pending = basalt.needed;
        pending.push(LOADER.into());
        let mut visited = BTreeSet::new();
        while let Some(alias) = pending.pop() {
            let name = self
                .sonames
                .get(&alias)
                .ok_or("unresolved pinned ARM64 SONAME")?;
            require(
                lib.join(&alias).canonicalize()? == lib.join(name),
                "pinned SONAME resolves incorrectly",
            )?;
            if visited.insert(name) {
                pending.extend_from_slice(
                    &self.base.get(name).ok_or("missing ELF member pin")?.needed,
                );
            }
        }
        require(
            visited.len() == self.base.len(),
            "extraneous pinned ELF members",
        )
    }
}

pub fn canonical(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    require(
        absolute == path.canonicalize()?,
        "use a canonical non-symlink input or scratch path",
    )?;
    Ok(absolute)
}

pub fn validate_paths(base: &Path, target: &Path, header: &Path, scratch: &Path) -> Result<()> {
    require(
        base.is_dir() && target.is_dir() && base != Path::new("/") && target != Path::new("/"),
        "base and target must be local staged roots",
    )?;
    let meta = scratch.metadata()?;
    let uid = geteuid().as_raw();
    require(
        uid != 0 && meta.is_dir() && meta.mode() & 0o7777 == 0o700 && meta.uid() == uid,
        "scratch must be an unprivileged caller-owned 0700 directory",
    )?;
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing source checkout")?;
    for protected in [base, target, header, repo] {
        require(
            !scratch.starts_with(protected) && !protected.starts_with(scratch),
            "scratch must be disjoint from source and all inputs",
        )?;
    }
    Ok(())
}

fn regular_descriptor(root: &Path, relative: &Path, size: usize) -> Result<File> {
    require(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "unsafe pinned relative path",
    )?;
    let dir_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let absolute_root = root.strip_prefix("/")?;
    let mut dir = open("/", dir_flags, Mode::empty())?;
    // Recheck all ancestors while opening them. A canonical path string alone
    // doesn't prevent an input ancestor from being replaced with a symlink.
    for part in absolute_root.components() {
        let Component::Normal(name) = part else {
            return Err("unsafe pinned root path".into());
        };
        dir =
            openat(&dir, name, dir_flags, Mode::empty()).map_err(|_| "cannot open pinned root")?;
    }
    let parent = relative.parent().ok_or("missing pinned parent")?;
    for part in parent.components() {
        dir = openat(&dir, part.as_os_str(), dir_flags, Mode::empty())
            .map_err(|_| "cannot open pinned directory")?;
    }
    let path_flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let leaf = relative.file_name().ok_or("missing pinned member name")?;
    let inode = File::from(
        openat(&dir, leaf, path_flags, Mode::empty())
            .map_err(|_| "cannot open pinned member metadata")?,
    );
    let attrs = inode.metadata()?;
    require(
        attrs.is_file() && (1..=32 * 1024 * 1024).contains(&size) && attrs.len() == size as u64,
        "wrong pinned file type or size",
    )?;
    Ok(inode)
}

fn read_pinned(root: &Path, relative: &Path, pin: &Pin) -> Result<Vec<u8>> {
    let inode = regular_descriptor(root, relative, pin.size)?;
    // O_PATH obtains metadata without data-opening a device or FIFO. Reopen
    // that exact held inode through procfs, never the caller's pathname again.
    let file = open(
        format!("/proc/self/fd/{}", inode.as_raw_fd()),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut bytes = Vec::with_capacity(pin.size);
    File::from(file)
        .take(pin.size as u64 + 1)
        .read_to_end(&mut bytes)?;
    require(
        bytes.len() == pin.size && hex::encode(Sha256::digest(&bytes)) == pin.sha256,
        format!("SHA-256 mismatch: {}", relative.display()),
    )?;
    Ok(bytes)
}

pub struct Elf {
    pub needed: Vec<String>,
    pub interpreter: Option<String>,
    runpath: Option<String>,
}

impl Elf {
    pub fn parse(text: &str) -> Result<Self> {
        let mut elf = Self {
            needed: Vec::new(),
            interpreter: None,
            runpath: None,
        };
        for line in text.lines() {
            if [
                "(RPATH)",
                "(AUDIT)",
                "(DEPAUDIT)",
                "(FILTER)",
                "(AUXILIARY)",
            ]
            .iter()
            .any(|tag| line.contains(tag))
            {
                return Err("noncanonical dynamic ELF metadata".into());
            }
            if let Some(name) = line
                .split_once("Shared library: [")
                .and_then(|(_, name)| name.strip_suffix(']'))
            {
                require(basename(name), "invalid ELF SONAME")?;
                elf.needed.push(name.to_owned());
            }
            if let Some(path) = line
                .split_once("Requesting program interpreter: ")
                .and_then(|(_, path)| path.strip_suffix(']'))
            {
                require(
                    elf.interpreter.replace(path.into()).is_none(),
                    "extra ELF interpreter",
                )?;
            }
            if let Some(path) = line
                .split_once("Library runpath: [")
                .and_then(|(_, path)| path.strip_suffix(']'))
            {
                require(
                    path == "/usr/lib" && elf.runpath.replace(path.into()).is_none(),
                    "unexpected ELF runpath",
                )?;
            }
        }
        Ok(elf)
    }

    fn matches(&self, member: &Member) -> bool {
        self.needed == member.needed
            && self.interpreter == member.interpreter
            && self.runpath == member.runpath
    }

    pub fn is_guest_probe(&self) -> bool {
        self.interpreter.as_deref() == Some("/lib/ld-linux-aarch64.so.1") && self.runpath.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{FileType, mknodat};

    #[test]
    fn pin_content_and_no_follow_fail_closed_before_fifo_data_open() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path();
        let pin = Pin {
            size: 4,
            sha256: hex::encode(Sha256::digest(b"ABCD")),
        };
        fs::write(path.join("member"), b"ABCD").unwrap();
        assert_eq!(
            read_pinned(path, Path::new("member"), &pin).unwrap(),
            b"ABCD"
        );
        fs::write(path.join("member"), b"ABCE").unwrap();
        assert!(read_pinned(path, Path::new("member"), &pin).is_err());
        std::os::unix::fs::symlink("member", path.join("link")).unwrap();
        assert!(regular_descriptor(path, Path::new("link"), 4).is_err());
        std::os::unix::fs::symlink(path, path.join("alias")).unwrap();
        fs::create_dir(path.join("nested")).unwrap();
        fs::write(path.join("nested/member"), b"ABCD").unwrap();
        assert!(regular_descriptor(&path.join("alias/nested"), Path::new("member"), 4).is_err());
        assert!(regular_descriptor(path, Path::new("alias/member"), 4).is_err());
        let dir = open(path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        mknodat(&dir, "fifo", FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        // Verify rejection at the metadata-only boundary, before a data handle is possible.
        assert!(regular_descriptor(path, Path::new("fifo"), 4).is_err());
    }

    #[test]
    fn elf_ignores_no_path_overrides() {
        assert!(Elf::parse(" (RUNPATH) Library runpath: [/usr/lib]").is_ok());
        assert!(Elf::parse(" (RUNPATH) Library runpath: [/owner]").is_err());
        assert!(Elf::parse(" (RPATH) Library rpath: [/usr/lib]").is_err());
    }
}
