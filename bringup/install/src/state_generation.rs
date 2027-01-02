// SPDX-License-Identifier: MIT
//! One legacy-to-measured migration on an exclusively held offline volume.
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{self, File, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{
    DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink,
};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Copy)]
pub struct Measurement(pub [u8; 32]);

impl Measurement {
    pub fn hex(&self) -> String {
        self.0.map(|b| format!("{b:02x}")).concat()
    }

    pub fn frame(&self, volume: &Path) -> PathBuf {
        volume.join(format!("frame-{}.btrfs", self.hex()))
    }

    pub fn state(&self, volume: &Path) -> PathBuf {
        volume.join(format!("state-{}", self.hex()))
    }

    pub fn partial(&self, volume: &Path) -> PathBuf {
        volume.join(format!(".state-{}.partial", self.hex()))
    }
}

pub(crate) const WIFI: &str = "etc/NetworkManager/system-connections";
pub(crate) const WITNESS: &str = "var/lib/frico-recovery";
const TRIAL: &str = ".frico-trial-persistence-v1";

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("unsupported offline state"))
    }
}

fn cpath(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

// Never silently lose ACLs, capabilities or OverlayFS metadata.
fn attributes(src: &CString, dst: Option<&CString>) -> io::Result<()> {
    let mut names = vec![0u8; 65536];
    // SAFETY: both names are terminated; buffers are sized for the supplied lengths.
    unsafe {
        let n = libc::llistxattr(src.as_ptr(), names.as_mut_ptr().cast(), names.len());
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        for name in names[..n as usize].split_inclusive(|&b| b == 0) {
            require(name.starts_with(b"user.") && !name.starts_with(b"user.overlay."))?;
            let Some(dst) = dst else { continue };
            let mut value = vec![0u8; 65536];
            let len = libc::lgetxattr(
                src.as_ptr(),
                name.as_ptr().cast(),
                value.as_mut_ptr().cast(),
                value.len(),
            );
            if len < 0 {
                return Err(io::Error::last_os_error());
            }
            check(libc::lsetxattr(
                dst.as_ptr(),
                name.as_ptr().cast(),
                value.as_ptr().cast(),
                len as usize,
                libc::XATTR_CREATE,
            ))?;
        }
    }
    Ok(())
}

fn metadata(src: &Path, dst: &Path, m: &Metadata) -> io::Result<()> {
    let from = cpath(src)?;
    let to = cpath(dst)?;
    std::os::unix::fs::lchown(dst, Some(m.uid()), Some(m.gid()))?;
    if !m.is_symlink() {
        fs::set_permissions(dst, m.permissions())?;
    }
    attributes(&from, Some(&to))?;
    let times = [
        libc::timespec {
            tv_sec: m.atime(),
            tv_nsec: m.atime_nsec(),
        },
        libc::timespec {
            tv_sec: m.mtime(),
            tv_nsec: m.mtime_nsec(),
        },
    ];
    // SAFETY: terminated path and two initialized timespecs. Never resolve a link.
    check(unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            to.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })
}

// Permit e.g. ~/.steam/root -> ../.local/share/Steam. Only leading parent
// components are allowed, so another symlink cannot shorten a prefix before '..'.
fn confined(target: &Path, depth: usize) -> bool {
    let mut parents = 0;
    let mut descended = false;
    for part in target.components() {
        match part {
            Component::Normal(_) => descended = true,
            Component::CurDir => (),
            Component::ParentDir if !descended => parents += 1,
            _ => return false,
        }
    }
    parents <= depth
}

// The Steam SDK links name the running system's /home. Rebase lexically
// so even an offline reader stays in this generation, never the host home.
fn home_link(target: PathBuf, parents: usize) -> io::Result<PathBuf> {
    let target = if target.starts_with("/home/steamos") {
        Path::new(&"../".repeat(parents)).join(target.strip_prefix("/home").unwrap())
    } else {
        target
    };
    require(confined(&target, parents))?;
    Ok(target)
}

// Classify only actual symlinks at exact paths relative to the copied home.
// Compare raw target bytes: Path equality would normalize e.g. repeated '/'.
pub(crate) fn copied_link(
    relative: &Path,
    target: PathBuf,
    parents: usize,
) -> io::Result<Option<PathBuf>> {
    const CACHE: &str = "steamos/.local/share/Steam/config/htmlcache";
    if relative.parent() == Some(Path::new(CACHE)) {
        match relative.file_name().and_then(|s| s.to_str()) {
            Some("SingletonLock" | "SingletonCookie") => return Ok(None),
            Some("SingletonSocket") => {
                let dir = target
                    .as_os_str()
                    .as_bytes()
                    .strip_prefix(b"/tmp/")
                    .and_then(|s| s.strip_suffix(b"/SingletonSocket"));
                require(dir.is_some_and(|s| {
                    !s.is_empty() && s != b"." && s != b".." && !s.contains(&b'/')
                }))?;
                return Ok(None);
            }
            _ => (),
        }
    }
    if relative == Path::new("steamos/.config/openxr/1/active_runtime.json")
        && target.as_os_str() == "/opt/steamvr/steamxr_linuxarm64.json"
    {
        return Ok(Some(target));
    }
    home_link(target, parents).map(Some)
}

#[derive(Clone, Copy, PartialEq)]
enum Pass {
    Inspect,
    Copy,
    Verify,
}

fn digest(mut file: File) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    Ok(hash.finalize().into())
}

fn walk(src: &Path, dst: &Path, dev: u64, relative: &Path, pass: Pass) -> io::Result<()> {
    let depth = relative.components().count();
    let m = src.symlink_metadata()?;
    require(m.dev() == dev && m.mode() & 0o6000 == 0 && depth <= 128)?;
    let link = if m.is_symlink() {
        require(depth > 0)?;
        let Some(target) = copied_link(relative, fs::read_link(src)?, depth - 1)? else {
            return Ok(());
        };
        Some(target)
    } else {
        None
    };
    if pass == Pass::Inspect {
        attributes(&cpath(src)?, None)?;
    }
    if pass == Pass::Verify {
        let new = dst.symlink_metadata()?;
        require(
            new.dev() == dev
                && new.ino() != m.ino()
                && new.mode() == m.mode()
                && new.uid() == m.uid()
                && new.gid() == m.gid(),
        )?;
    }
    let sync = if m.is_dir() {
        if pass == Pass::Copy {
            fs::DirBuilder::new().mode(0o700).create(dst)?;
        }
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let name = entry.file_name();
            walk(
                &entry.path(),
                &dst.join(&name),
                dev,
                &relative.join(name),
                pass,
            )?;
        }
        if pass != Pass::Copy {
            return Ok(());
        }
        Some(File::open(dst)?)
    } else if let Some(target) = link {
        if pass == Pass::Verify {
            return require(fs::read_link(dst)?.as_os_str() == target.as_os_str());
        }
        if pass == Pass::Inspect {
            return Ok(());
        }
        symlink(target, dst)?;
        None
    } else if m.file_type().is_fifo() {
        // Only home is recursive. Recreate the node without opening either
        // pipe; the enclosing directory sync covers the new entry.
        require(depth > 0 && m.nlink() == 1)?;
        if pass != Pass::Copy {
            return Ok(());
        }
        let name = cpath(dst)?;
        // SAFETY: name is a live, NUL-terminated destination path.
        check(unsafe { libc::mkfifo(name.as_ptr(), 0o600) })?;
        None
    } else {
        require(m.is_file() && m.nlink() == 1)?;
        if pass == Pass::Inspect {
            return Ok(());
        }
        let mut input = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(src)?;
        if pass == Pass::Verify {
            return require(digest(input)? == digest(File::open(dst)?)?);
        }
        let mut output = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dst)?;
        require(io::copy(&mut input, &mut output)? == m.len())?;
        // A reopened descriptor can miss writeback errors from this copy.
        Some(output)
    };
    metadata(src, dst, &m)?;
    if let Some(file) = sync {
        file.sync_all()?;
    }
    Ok(())
}

// Only walk fixed, real directories, including each ancestor of optional files.
fn directory(path: &Path, dev: u64) -> io::Result<bool> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        result => {
            let m = result?;
            require(m.is_dir() && m.dev() == dev)?;
            Ok(true)
        }
    }
}

fn settings(old: &Path, new: &Path, relative: &str, dev: u64, pass: Pass) -> io::Result<()> {
    let mut src = old.to_owned();
    for component in Path::new(relative) {
        src.push(component);
        if !directory(&src, dev)? {
            return Ok(());
        }
    }
    let mut dst = new.to_owned();
    for component in Path::new(relative) {
        dst.push(component);
        if pass == Pass::Copy {
            fs::create_dir(&dst)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
        } else if pass == Pass::Verify {
            require(directory(&dst, dev)?)?;
        }
    }
    if relative == WIFI {
        if pass == Pass::Copy {
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o700))?;
        }
        for entry in fs::read_dir(&src)? {
            let entry = entry?;
            if !entry.file_name().as_bytes().ends_with(b".nmconnection") {
                continue;
            }
            let m = entry.path().symlink_metadata()?;
            require(m.is_file() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o7777 == 0o600)?;
            walk(
                &entry.path(),
                &dst.join(entry.file_name()),
                dev,
                Path::new(""),
                pass,
            )?;
        }
    } else {
        let witness = old.join(WITNESS);
        match witness.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            result => {
                let m = result?;
                require(m.is_file() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o111 == 0)?;
                walk(&witness, &new.join(WITNESS), dev, Path::new(""), pass)?;
            }
        }
    }
    while pass == Pass::Copy && dst != new {
        File::open(&dst)?.sync_all()?;
        dst.pop();
    }
    Ok(())
}

fn sources(volume: &Path, dev: u64) -> io::Result<(PathBuf, PathBuf)> {
    let home = volume.join("home");
    let upper = volume.join("upper");
    require(directory(&home, dev)? && directory(&upper, dev)?)?;
    // Either half of an installed trial still belongs to the original spec.
    // Do not follow even a dangling marker or a substituted var directory.
    let var = upper.join("var");
    directory(&var, dev)?;
    for path in [home.join(TRIAL), var.join(TRIAL)] {
        match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
            Ok(_) => return Err(io::Error::other("unresolved installed trial")),
        }
    }
    Ok((home, upper))
}

fn contents(
    (home, upper): (PathBuf, PathBuf),
    stage: &Path,
    dev: u64,
    pass: Pass,
) -> io::Result<()> {
    let fresh = stage.join("upper");
    walk(&home, &stage.join("home"), dev, Path::new(""), pass)?;
    settings(&upper, &fresh, WIFI, dev, pass)?;
    settings(&upper, &fresh, "var/lib", dev, pass)
}

pub fn inspect(volume: &Path, measurement: Measurement) -> io::Result<()> {
    let dev = volume.metadata()?.dev();
    contents(
        sources(volume, dev)?,
        &measurement.state(volume),
        dev,
        Pass::Inspect,
    )
}

pub fn verify(volume: &Path, measurement: Measurement) -> io::Result<()> {
    let state = measurement.state(volume);
    let dev = volume.metadata()?.dev();
    require(
        directory(&state, dev)?
            && directory(&state.join("upper"), dev)?
            && directory(&state.join("work"), dev)?
            && fs::read_dir(state.join("work"))?.next().is_none(),
    )?;
    contents(sources(volume, dev)?, &state, dev, Pass::Verify)
}

/// Caller owns a verified, quiescent noatime mount without submounts and
/// supplies the staged root's verified fs-verity measurement, not its SHA-256.
pub fn prepare(volume: &Path, measurement: Measurement) -> io::Result<()> {
    let parent = File::open(volume)?;
    let dev = parent.metadata()?.dev();
    let root = measurement.frame(volume).symlink_metadata()?;
    require(root.is_file() && root.dev() == dev && root.len() > 0)?;
    let original = sources(volume, dev)?;
    let stage = measurement.partial(volume);
    let final_name = measurement.state(volume);
    let from = cpath(&stage)?;
    let to = cpath(&final_name)?;
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let result = (|| {
        let fresh = stage.join("upper");
        fs::create_dir(&fresh)?;
        fs::set_permissions(&fresh, fs::Permissions::from_mode(0o755))?;
        fs::create_dir(stage.join("work"))?;
        contents(original, &stage, dev, Pass::Copy)?;
        for dir in [&fresh, &stage.join("work"), &stage] {
            File::open(dir)?.sync_all()?;
        }
        // The static ARM64 musl target lacks a renameat2 wrapper.
        // SAFETY: both paths are live C strings on the same offline volume.
        check(unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            ) as libc::c_int
        })
    })();
    if let Err(error) = result {
        fs::remove_dir_all(stage)?;
        return Err(error);
    }
    parent.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_links_stay_under_home() {
        assert!(confined(Path::new("../.local/share/Steam"), 2));
        assert!(confined(Path::new("missing"), 0));
        for target in ["../../../upper", "/ram/home", "alias/../outside"] {
            assert!(!confined(Path::new(target), 2));
        }
    }

    #[test]
    fn steam_links_are_lexical_and_confined() {
        assert_eq!(
            home_link("/home/steamos/.local/share/Steam/linuxarm64".into(), 2).unwrap(),
            Path::new("../../steamos/.local/share/Steam/linuxarm64")
        );
        for target in [
            "/home/steamos-old/file",
            "/home/steamos/../upper",
            "/home/steamos/alias/../../work",
            "/ram/home/steamos",
        ] {
            assert!(home_link(target.into(), 2).is_err());
        }
    }
}
