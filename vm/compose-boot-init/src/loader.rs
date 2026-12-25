// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::rc::Rc;

use crate::elf::{self, DynamicEntry, Header, Segment};
use crate::mounts::{INSPECT, LOWER};
use crate::pins::{EXECUTOR_SHA, INTERPRETER, INTERPRETER_SHA, SHUTDOWN_SHA};
use crate::{
    BUSCTL, BUSCTL_SHA, Check, DBUS_BROKER, DBUS_BROKER_LAUNCH, DBUS_BROKER_LAUNCH_SHA,
    DBUS_BROKER_SHA, EXECUTOR, JOURNALD, JOURNALD_SHA, LDCONFIG, LDCONFIG_SHA, LOGIND, LOGIND_SHA,
    SHUTDOWN, SYSTEMCTL, SYSTEMCTL_SHA, SYSTEMD, SYSTEMD_SHA, SYSUSERS, SYSUSERS_SHA, digest,
};

const MAX_OBJECT: u64 = 16 * 1024 * 1024;
const MAX_TOTAL: u64 = 128 * 1024 * 1024;
const MAX_OBJECTS: usize = 128;
const MAX_EDGES: usize = 512;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;
const DEFAULTS: [&str; 3] = ["/lib", "/usr/lib", "/lib64"];

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn open_in(root: &File, path: &str) -> io::Result<File> {
    let path = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64,
        mode: 0,
        resolve: 0x10 | 0x02 | 0x01, // IN_ROOT | NO_MAGICLINKS | NO_XDEV
    };
    // SAFETY: the rooted fd, path and open_how are valid, with their documented size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat2 returns a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

struct ElfMeta {
    interpreter: Option<String>,
    soname: Option<String>,
    needed: Vec<String>,
    runpath: Option<String>,
}

type Inode = (u64, u64);
type InodePair = (Inode, Inode);

struct VerifiedObject {
    mode: u32,
    inode: Inode,
    sha: String,
    elf: ElfMeta,
}

struct Roots {
    lower: File,
    view: File,
    bytes: u64,
    by_inode: BTreeMap<InodePair, Rc<VerifiedObject>>,
}

impl Roots {
    fn matches(&mut self, path: &str) -> Check<Option<Rc<VerifiedObject>>> {
        let lookup = |root| match open_in(root, path) {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err("boot_loader_path"),
        };
        let (source, effective) = (lookup(&self.lower)?, lookup(&self.view)?);
        let (source, effective) = match (source, effective) {
            (Some(source), Some(effective)) => (source, effective),
            (None, None) => return Ok(None),
            _ => return Err("boot_loader_overlay"),
        };
        let a = source.metadata().map_err(|_| "boot_loader_read")?;
        let b = effective.metadata().map_err(|_| "boot_loader_read")?;
        if !a.is_file()
            || !b.is_file()
            || (a.len(), a.mode()) != (b.len(), b.mode())
            || a.len() > MAX_OBJECT
        {
            return Err("boot_loader_file");
        }
        let key = ((a.dev(), a.ino()), (b.dev(), b.ino()));
        if let Some(cached) = self.by_inode.get(&key) {
            return Ok(Some(cached.clone()));
        }
        self.bytes = self
            .bytes
            .checked_add(2 * a.len())
            .ok_or("boot_loader_budget")?;
        if self.bytes > MAX_TOTAL {
            return Err("boot_loader_budget");
        }
        let mut bytes = Vec::new();
        let mut merged = Vec::new();
        source
            .take(a.len() + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "boot_loader_read")?;
        effective
            .take(b.len() + 1)
            .read_to_end(&mut merged)
            .map_err(|_| "boot_loader_read")?;
        if bytes.len() as u64 != a.len() || bytes != merged {
            return Err("boot_loader_overlay");
        }
        let sha = digest(&bytes);
        let elf = read_elf(&bytes)?;
        let object = Rc::new(VerifiedObject {
            mode: a.mode(),
            inode: (a.dev(), a.ino()),
            sha,
            elf,
        });
        self.by_inode.insert(key, object.clone());
        Ok(Some(object))
    }

    fn pinned(&mut self, path: &str, sha: &str) -> Check<Rc<VerifiedObject>> {
        let object = self.matches(path)?.ok_or("boot_loader_missing")?;
        if object.mode & 0o111 == 0 || object.sha != sha {
            return Err("boot_executable_pin");
        }
        Ok(object)
    }

    fn search_library(
        &mut self,
        name: &str,
        dirs: &[String],
    ) -> Check<Option<(String, Rc<VerifiedObject>)>> {
        let mut selected: Option<(String, Rc<VerifiedObject>)> = None;
        for dir in dirs {
            // This catalog has no hardware-capability overrides or loader cache.
            for suffix in ["glibc-hwcaps", "tls", "aarch64"] {
                let candidate = format!("{dir}/{suffix}");
                if !open_in(&self.view, &candidate)
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                {
                    return Err("boot_loader_search");
                }
            }
            let full = format!("{dir}/{name}");
            let Some(object) = self.matches(&full)? else {
                continue;
            };
            if let Some((_, first)) = &selected {
                if first.inode != object.inode {
                    return Err("boot_loader_shadow");
                }
            } else {
                selected = Some((full, object));
            }
        }
        Ok(selected)
    }
}

fn valid_soname(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn read_elf(bytes: &[u8]) -> Check<ElfMeta> {
    let invalid = "boot_elf";
    let header = Header::decode(bytes).ok_or(invalid)?;
    if header.machine != elf::EM_AARCH64
        || header.ident_version != 1
        || header.version != 1
        || !matches!(header.kind, 2 | 3)
        || header.size as usize != Header::SIZE
        || header.programs.stride as usize != Segment::SIZE
        || !(1..=128).contains(&header.programs.count)
    {
        return Err(invalid);
    }
    let segments = bytes[header.programs.range(bytes.len()).ok_or(invalid)?]
        .as_chunks::<{ Segment::SIZE }>()
        .0
        .iter()
        .map(|row| Segment::decode(row).ok_or(invalid))
        .collect::<Check<Vec<_>>>()?;
    let one = |kind| {
        let mut found = segments.iter().filter(|seg| seg.kind == kind);
        let first = found.next();
        if found.next().is_some() {
            Err(invalid)
        } else {
            Ok(first)
        }
    };
    if !segments.iter().any(|seg| {
        seg.kind == elf::PT_LOAD
            && seg.flags & 1 != 0
            && seg.file_size > 0
            && seg.file_range(bytes.len()).is_some()
    }) {
        return Err(invalid);
    }
    let interpreter = one(elf::PT_INTERP)?
        .map(|seg| {
            let raw = bytes
                .get(seg.file_range(bytes.len()).ok_or(invalid)?)
                .ok_or(invalid)?;
            let value = raw.strip_suffix(&[0]).ok_or(invalid)?;
            std::str::from_utf8(value)
                .ok()
                .filter(|path| {
                    matches!(
                        *path,
                        "/lib/ld-linux-aarch64.so.1" | "/usr/lib/ld-linux-aarch64.so.1"
                    )
                })
                .map(str::to_owned)
                .ok_or(invalid)
        })
        .transpose()?;
    let Some(dynamic) = one(elf::PT_DYNAMIC)? else {
        return Ok(ElfMeta {
            interpreter,
            soname: None,
            needed: Vec::new(),
            runpath: None,
        });
    };
    let raw = &bytes[dynamic.file_range(bytes.len()).ok_or(invalid)?];
    if raw.is_empty()
        || raw.len() > 64 * 1024
        || !raw.len().is_multiple_of(DynamicEntry::SIZE)
        || !raw
            .as_chunks::<{ DynamicEntry::SIZE }>()
            .0
            .iter()
            .any(|row| row[..8] == [0; 8])
    {
        return Err(invalid);
    }
    let entries = || DynamicEntry::entries(raw, DynamicEntry::SIZE);
    let option = |tag| {
        let mut found = entries().filter(|entry| entry.tag == tag);
        let first = found.next().map(|entry| entry.value);
        if found.next().is_some() {
            Err(invalid)
        } else {
            Ok(first)
        }
    };
    // Reject tags that can introduce another loader search or implicit module.
    if entries().any(|entry| {
        matches!(
            entry.tag,
            0x6fff_fefb | 0x6fff_fefc | 0x7fff_fffd | 0x7fff_ffff
        ) || entry.tag == 0x6fff_fffb && entry.value & 0x800 != 0
    }) {
        return Err("boot_loader_search");
    }
    if option(elf::DT_RPATH)?.is_some() {
        return Err("boot_loader_search");
    }
    let needed_offsets: Vec<u64> = entries()
        .filter(|entry| entry.tag == elf::DT_NEEDED)
        .map(|entry| entry.value)
        .collect();
    if needed_offsets.len() > 64 {
        return Err("boot_loader_search");
    }
    let runpath_offset = option(elf::DT_RUNPATH)?;
    let soname_offset = option(DT_SONAME)?;
    if needed_offsets.is_empty() && runpath_offset.is_none() && soname_offset.is_none() {
        return Ok(ElfMeta {
            interpreter,
            soname: None,
            needed: Vec::new(),
            runpath: None,
        });
    }
    let (table, size) = (
        option(DT_STRTAB)?.ok_or(invalid)?,
        option(DT_STRSZ)?.ok_or(invalid)?,
    );
    let load = segments
        .iter()
        .find(|seg| {
            seg.kind == elf::PT_LOAD
                && table
                    .checked_sub(seg.address)
                    .and_then(|delta| delta.checked_add(size))
                    .is_some_and(|end| end <= seg.file_size)
        })
        .ok_or(invalid)?;
    let offset = load
        .offset
        .checked_add(table - load.address)
        .ok_or(invalid)?;
    let strings = &bytes[elf::file_range(offset, size, bytes.len()).ok_or(invalid)?];
    let string = |at| {
        let offset = usize::try_from(at).map_err(|_| invalid)?;
        let tail = strings.get(offset..).ok_or(invalid)?;
        let len = tail.iter().take(512).position(|&b| b == 0).ok_or(invalid)?;
        std::str::from_utf8(&tail[..len]).map_err(|_| invalid)
    };
    let needed = needed_offsets
        .into_iter()
        .map(|at| {
            let name = string(at)?;
            if !valid_soname(name) {
                return Err("boot_loader_search");
            }
            Ok(name.to_owned())
        })
        .collect::<Check<Vec<_>>>()?;
    let soname = soname_offset
        .map(|at| {
            let name = string(at)?;
            if !valid_soname(name) {
                return Err("boot_loader_search");
            }
            Ok(name.to_owned())
        })
        .transpose()?;
    let runpath = runpath_offset.map(string).transpose()?.map(str::to_owned);
    Ok(ElfMeta {
        interpreter,
        soname,
        needed,
        runpath,
    })
}

fn dirs(object: &str, runpath: Option<&str>) -> Check<Vec<String>> {
    let mut dirs = Vec::new();
    if let Some(search) = runpath {
        let origin = object.rsplit_once('/').ok_or("boot_loader_search")?.0;
        for raw in search.split(':') {
            let expanded = if let Some(suffix) = raw
                .strip_prefix("$ORIGIN")
                .or_else(|| raw.strip_prefix("${ORIGIN}"))
            {
                format!("{origin}{suffix}")
            } else {
                raw.to_owned()
            };
            let mut parts = Vec::new();
            for part in expanded
                .strip_prefix('/')
                .ok_or("boot_loader_search")?
                .split('/')
            {
                match part {
                    "" | "." => {}
                    ".." => {
                        parts.pop().ok_or("boot_loader_search")?;
                    }
                    _ => parts.push(part),
                }
            }
            let dir = format!("/{}", parts.join("/"));
            if !matches!(
                dir.as_str(),
                "/lib" | "/lib64" | "/usr/lib" | "/usr/lib/systemd"
            ) || dirs.contains(&dir)
            {
                return Err("boot_loader_search");
            }
            dirs.push(dir);
        }
    }
    for dir in DEFAULTS {
        if !dirs.iter().any(|entry| entry == dir) {
            dirs.push(dir.to_owned());
        }
    }
    Ok(dirs)
}

struct BootPins<'a> {
    systemd: &'a str,
    executor: &'a str,
    shutdown: &'a str,
    interpreter: &'a str,
}

struct ServicePins<'a> {
    sysusers: &'a str,
    journald: &'a str,
    ldconfig: &'a str,
    dbus_broker_launch: &'a str,
    dbus_broker: &'a str,
    logind: &'a str,
    busctl: &'a str,
    systemctl: &'a str,
}

fn verify_static_program(roots: &mut Roots, path: &str, sha: &str) -> Check {
    let program = roots.pinned(path, sha)?;
    if program.elf.interpreter.is_some()
        || !program.elf.needed.is_empty()
        || program.elf.runpath.is_some()
    {
        return Err("boot_interpreter");
    }
    Ok(())
}

fn verify_program(
    roots: &mut Roots,
    program_path: &str,
    program: Rc<VerifiedObject>,
    interpreter: &Rc<VerifiedObject>,
) -> Check {
    if program.elf.interpreter.as_deref() != Some(INTERPRETER) {
        return Err("boot_interpreter");
    }
    let mut loaded = BTreeMap::new();
    loaded.insert("ld-linux-aarch64.so.1".to_owned(), interpreter.inode);
    if let Some(soname) = &interpreter.elf.soname {
        loaded.insert(soname.clone(), interpreter.inode);
    }
    let mut visited = BTreeSet::from([interpreter.inode, program.inode]);
    let mut pending = VecDeque::from([(program_path.to_owned(), program, true)]);
    let mut edges = 0usize;
    while let Some((obj_path, object, is_program)) = pending.pop_front() {
        if !is_program
            && let Some(interp) = object.elf.interpreter.as_deref()
            && roots
                .matches(interp)?
                .is_none_or(|resolved| resolved.inode != interpreter.inode)
        {
            return Err("boot_interpreter");
        }
        let search = dirs(&obj_path, object.elf.runpath.as_deref())?;
        for name in &object.elf.needed {
            edges += 1;
            if edges > MAX_EDGES || visited.len() > MAX_OBJECTS {
                return Err("boot_loader_budget");
            }
            let found = roots.search_library(name, &search)?;
            if let Some(&existing) = loaded.get(name.as_str()) {
                if found
                    .as_ref()
                    .is_some_and(|(_, candidate)| candidate.inode != existing)
                {
                    return Err("boot_loader_shadow");
                }
                continue;
            }
            let (lib_path, library) = found.ok_or("boot_loader_missing")?;
            loaded.insert(name.clone(), library.inode);
            if let Some(soname) = &library.elf.soname {
                if loaded
                    .get(soname.as_str())
                    .is_some_and(|&prev| prev != library.inode)
                {
                    return Err("boot_loader_shadow");
                }
                loaded.insert(soname.clone(), library.inode);
            }
            if visited.insert(library.inode) {
                pending.push_back((lib_path, library, false));
            }
        }
    }
    Ok(())
}

fn verify_roots(
    lower: &Path,
    inspect: &Path,
    pins: BootPins<'_>,
    service_pins: Option<ServicePins<'_>>,
) -> Check {
    for path in [
        "etc/initrd-release",
        "etc/ld.so.cache",
        "etc/ld.so.preload",
        "usr/lib/systemd/system-shutdown",
    ] {
        if !fs::symlink_metadata(inspect.join(path))
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            return Err("boot_side_input");
        }
    }
    let mut roots = Roots {
        lower: File::open(lower).map_err(|_| "boot_loader_path")?,
        view: File::open(inspect).map_err(|_| "boot_loader_path")?,
        bytes: 0,
        by_inode: BTreeMap::new(),
    };
    let main = roots.pinned(SYSTEMD, pins.systemd)?;
    let executor = roots.pinned(EXECUTOR, pins.executor)?;
    let shutdown = roots.pinned(SHUTDOWN, pins.shutdown)?;
    let interpreter = roots.pinned(INTERPRETER, pins.interpreter)?;
    if interpreter.elf.interpreter.is_some() || !interpreter.elf.needed.is_empty() {
        return Err("boot_interpreter");
    }
    for (path, program) in [(SYSTEMD, main), (EXECUTOR, executor), (SHUTDOWN, shutdown)] {
        verify_program(&mut roots, path, program, &interpreter)?;
    }
    if let Some(svc) = service_pins {
        verify_static_program(&mut roots, LDCONFIG, svc.ldconfig)?;
        for (path, sha) in [
            (SYSUSERS, svc.sysusers),
            (JOURNALD, svc.journald),
            (DBUS_BROKER_LAUNCH, svc.dbus_broker_launch),
            (DBUS_BROKER, svc.dbus_broker),
            (LOGIND, svc.logind),
            (BUSCTL, svc.busctl),
            (SYSTEMCTL, svc.systemctl),
        ] {
            let program = roots.pinned(path, sha)?;
            verify_program(&mut roots, path, program, &interpreter)?;
        }
    }
    Ok(())
}

pub fn verify(services: bool) -> Check {
    verify_roots(
        Path::new(LOWER),
        Path::new(INSPECT),
        BootPins {
            systemd: SYSTEMD_SHA,
            executor: EXECUTOR_SHA,
            shutdown: SHUTDOWN_SHA,
            interpreter: INTERPRETER_SHA,
        },
        services.then_some(ServicePins {
            sysusers: SYSUSERS_SHA,
            journald: JOURNALD_SHA,
            ldconfig: LDCONFIG_SHA,
            dbus_broker_launch: DBUS_BROKER_LAUNCH_SHA,
            dbus_broker: DBUS_BROKER_SHA,
            logind: LOGIND_SHA,
            busctl: BUSCTL_SHA,
            systemctl: SYSTEMCTL_SHA,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempPair {
        base: PathBuf,
        lower: PathBuf,
        view: PathBuf,
    }

    impl TempPair {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "frico-compose-boot-ldr-{tag}-{}-{n}",
                std::process::id()
            ));
            let lower = base.join("lower");
            let view = base.join("view");
            fs::create_dir_all(&lower).unwrap();
            fs::create_dir_all(&view).unwrap();
            Self { base, lower, view }
        }

        fn write_both(&self, rel: &str, bytes: &[u8], mode: u32) {
            for root in [&self.lower, &self.view] {
                let path = root.join(rel);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, bytes).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            }
        }

        fn link_both(&self, target: &str, rel: &str) {
            for root in [&self.lower, &self.view] {
                let path = root.join(rel);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                symlink(target, &path).unwrap();
            }
        }
    }

    impl Drop for TempPair {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn put16(buf: &mut [u8], at: usize, value: u16) {
        buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(buf: &mut [u8], at: usize, value: u32) {
        buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(buf: &mut [u8], at: usize, value: u64) {
        buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn synthetic_elf(
        interp: Option<&str>,
        soname: Option<&str>,
        needed: &[&str],
        runpath: Option<&str>,
    ) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut add_str = |s: &str| {
            let off = strtab.len() as u64;
            strtab.extend_from_slice(s.as_bytes());
            strtab.push(0);
            off
        };
        let mut dyn_entries: Vec<(i64, u64)> = Vec::new();
        for &lib in needed {
            let off = add_str(lib);
            dyn_entries.push((elf::DT_NEEDED, off));
        }
        if let Some(name) = soname {
            let off = add_str(name);
            dyn_entries.push((DT_SONAME, off));
        }
        if let Some(rp) = runpath {
            let off = add_str(rp);
            dyn_entries.push((elf::DT_RUNPATH, off));
        }
        let strtab_off: u64 = 0x400;
        let dyn_off: u64 = 0x600;
        let interp_off: u64 = 0x300;
        dyn_entries.push((DT_STRTAB, strtab_off));
        dyn_entries.push((DT_STRSZ, strtab.len() as u64));
        dyn_entries.push((0, 0));

        let ph_count = 2u16 + u16::from(interp.is_some());
        let mut buf = vec![0u8; 0x900];
        buf[0..6].copy_from_slice(b"\x7fELF\x02\x01");
        buf[6] = 1;
        put16(&mut buf, 16, 3); // ET_DYN
        put16(&mut buf, 18, elf::EM_AARCH64);
        put32(&mut buf, 20, 1);
        put64(&mut buf, 32, 64); // e_phoff
        put16(&mut buf, 52, 64); // e_ehsize
        put16(&mut buf, 54, 56); // e_phentsize
        put16(&mut buf, 56, ph_count);

        let mut ph = 64usize;
        let total = buf.len() as u64;
        // PT_LOAD covering the whole file with PF_X | PF_R
        put32(&mut buf, ph, elf::PT_LOAD);
        put32(&mut buf, ph + 4, 5);
        put64(&mut buf, ph + 8, 0);
        put64(&mut buf, ph + 16, 0);
        put64(&mut buf, ph + 32, total);
        put64(&mut buf, ph + 40, total);
        put64(&mut buf, ph + 48, 0x1000);
        ph += 56;

        // PT_DYNAMIC
        let dyn_len = (dyn_entries.len() * 16) as u64;
        put32(&mut buf, ph, elf::PT_DYNAMIC);
        put32(&mut buf, ph + 4, 6);
        put64(&mut buf, ph + 8, dyn_off);
        put64(&mut buf, ph + 16, dyn_off);
        put64(&mut buf, ph + 32, dyn_len);
        put64(&mut buf, ph + 40, dyn_len);
        put64(&mut buf, ph + 48, 8);
        ph += 56;

        if let Some(path) = interp {
            let mut raw = path.as_bytes().to_vec();
            raw.push(0);
            buf[interp_off as usize..interp_off as usize + raw.len()].copy_from_slice(&raw);
            put32(&mut buf, ph, elf::PT_INTERP);
            put32(&mut buf, ph + 4, 4);
            put64(&mut buf, ph + 8, interp_off);
            put64(&mut buf, ph + 16, interp_off);
            put64(&mut buf, ph + 32, raw.len() as u64);
            put64(&mut buf, ph + 40, raw.len() as u64);
            put64(&mut buf, ph + 48, 1);
        }

        buf[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(&strtab);
        for (idx, (tag, val)) in dyn_entries.into_iter().enumerate() {
            let at = dyn_off as usize + idx * 16;
            buf[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            put64(&mut buf, at + 8, val);
        }
        buf
    }

    #[test]
    fn loader_search_rejects_runtime_and_escaping_paths() {
        assert!(dirs(SYSTEMD, Some("$ORIGIN")).unwrap()[0] == "/usr/lib/systemd");
        assert!(dirs(SYSTEMD, Some("/run")).is_err());
        assert!(dirs(SYSTEMD, Some("$ORIGIN/../../../../lib")).is_err());
        assert!(dirs(SYSTEMD, Some("/usr/lib:")).is_err());
        assert!(read_elf(b"#!/bin/sh\n").is_err());
    }

    #[test]
    fn closure_matches_systemd_layout_and_refuses_tampering() {
        let pair = TempPair::new("systemd");
        pair.link_both("usr/lib", "lib");
        pair.link_both("usr/lib", "lib64");

        let ld = synthetic_elf(None, Some("ld-linux-aarch64.so.1"), &[], None);
        // Real Arch glibc libc.so.6 declares PT_INTERP=/usr/lib/ld-linux-aarch64.so.1.
        let libc_so = synthetic_elf(
            Some("/usr/lib/ld-linux-aarch64.so.1"),
            Some("libc.so.6"),
            &["ld-linux-aarch64.so.1"],
            None,
        );
        let shared = synthetic_elf(
            None,
            Some("libsystemd-shared-257.7-2.2.so"),
            &["libc.so.6"],
            None,
        );
        // Real Arch libsystemd-core omits RUNPATH and relies on systemd's already-loaded shared lib.
        let core = synthetic_elf(
            None,
            Some("libsystemd-core-257.7-2.2.so"),
            &["libsystemd-shared-257.7-2.2.so", "libc.so.6"],
            None,
        );
        let systemd = synthetic_elf(
            Some(INTERPRETER),
            None,
            &[
                "libsystemd-core-257.7-2.2.so",
                "libsystemd-shared-257.7-2.2.so",
                "libc.so.6",
            ],
            Some("/usr/lib/systemd"),
        );
        let executor = synthetic_elf(
            Some(INTERPRETER),
            None,
            &[
                "libsystemd-core-257.7-2.2.so",
                "libsystemd-shared-257.7-2.2.so",
                "libc.so.6",
            ],
            Some("/usr/lib/systemd"),
        );
        let shutdown = synthetic_elf(
            Some(INTERPRETER),
            None,
            &["libsystemd-shared-257.7-2.2.so", "libc.so.6"],
            Some("/usr/lib/systemd"),
        );

        pair.write_both("usr/lib/ld-linux-aarch64.so.1", &ld, 0o755);
        pair.write_both("usr/lib/libc.so.6", &libc_so, 0o755);
        pair.write_both(
            "usr/lib/systemd/libsystemd-shared-257.7-2.2.so",
            &shared,
            0o755,
        );
        pair.write_both("usr/lib/systemd/libsystemd-core-257.7-2.2.so", &core, 0o755);
        pair.write_both("usr/lib/systemd/systemd", &systemd, 0o755);
        pair.write_both("usr/lib/systemd/systemd-executor", &executor, 0o755);
        pair.write_both("usr/lib/systemd/systemd-shutdown", &shutdown, 0o755);

        let (s_sha, e_sha, d_sha, l_sha) = (
            digest(&systemd),
            digest(&executor),
            digest(&shutdown),
            digest(&ld),
        );
        let check = || {
            verify_roots(
                &pair.lower,
                &pair.view,
                BootPins {
                    systemd: &s_sha,
                    executor: &e_sha,
                    shutdown: &d_sha,
                    interpreter: &l_sha,
                },
                None,
            )
        };
        assert_eq!(check(), Ok(()));

        // Services mode validates all 7 additional upstream subjects (including static-PIE ldconfig)
        // without widening loader search paths.
        let sysusers = synthetic_elf(
            Some(INTERPRETER),
            None,
            &["libsystemd-shared-257.7-2.2.so", "libc.so.6"],
            Some("/usr/lib/systemd"),
        );
        let ldconfig = synthetic_elf(None, None, &[], None);
        let dbus_launch = synthetic_elf(Some(INTERPRETER), None, &["libc.so.6"], None);
        let dbus_broker = synthetic_elf(Some(INTERPRETER), None, &["libc.so.6"], None);
        let logind = synthetic_elf(
            Some(INTERPRETER),
            None,
            &["libsystemd-shared-257.7-2.2.so", "libc.so.6"],
            Some("/usr/lib/systemd"),
        );
        let busctl = synthetic_elf(
            Some(INTERPRETER),
            None,
            &["libsystemd-shared-257.7-2.2.so", "libc.so.6"],
            Some("/usr/lib/systemd"),
        );
        let journald = synthetic_elf(
            Some(INTERPRETER),
            None,
            &["libsystemd-shared-257.7-2.2.so", "libc.so.6"],
            Some("/usr/lib/systemd"),
        );
        let systemctl = synthetic_elf(
            Some(INTERPRETER),
            None,
            &["libsystemd-shared-257.7-2.2.so", "libc.so.6"],
            Some("/usr/lib/systemd"),
        );
        for (rel, bytes) in [
            ("usr/bin/systemd-sysusers", &sysusers),
            ("usr/lib/systemd/systemd-journald", &journald),
            ("usr/bin/ldconfig", &ldconfig),
            ("usr/bin/dbus-broker-launch", &dbus_launch),
            ("usr/bin/dbus-broker", &dbus_broker),
            ("usr/lib/systemd/systemd-logind", &logind),
            ("usr/bin/busctl", &busctl),
            ("usr/bin/systemctl", &systemctl),
        ] {
            pair.write_both(rel, bytes, 0o755);
        }
        let (su_sha, jd_sha, ld_sha, dl_sha, db_sha, lo_sha, bc_sha, sc_sha) = (
            digest(&sysusers),
            digest(&journald),
            digest(&ldconfig),
            digest(&dbus_launch),
            digest(&dbus_broker),
            digest(&logind),
            digest(&busctl),
            digest(&systemctl),
        );
        let check_services = |ld_pin: &str| {
            verify_roots(
                &pair.lower,
                &pair.view,
                BootPins {
                    systemd: &s_sha,
                    executor: &e_sha,
                    shutdown: &d_sha,
                    interpreter: &l_sha,
                },
                Some(ServicePins {
                    sysusers: &su_sha,
                    journald: &jd_sha,
                    ldconfig: ld_pin,
                    dbus_broker_launch: &dl_sha,
                    dbus_broker: &db_sha,
                    logind: &lo_sha,
                    busctl: &bc_sha,
                    systemctl: &sc_sha,
                }),
            )
        };
        assert_eq!(check_services(&ld_sha), Ok(()));
        // Wrong ldconfig digest fails closed.
        assert_eq!(check_services(&"0".repeat(64)), Err("boot_executable_pin"));
        // Dynamic ldconfig with PT_INTERP refused even if pin updated.
        let bad_ldconfig = synthetic_elf(Some(INTERPRETER), None, &["libc.so.6"], None);
        let bad_ld_sha = digest(&bad_ldconfig);
        pair.write_both("usr/bin/ldconfig", &bad_ldconfig, 0o755);
        assert_eq!(check_services(&bad_ld_sha), Err("boot_interpreter"));
        pair.write_both("usr/bin/ldconfig", &ldconfig, 0o755);
        // Missing dbus-broker fails closed in services mode while minimal mode remains unaffected.
        for root in [&pair.lower, &pair.view] {
            fs::remove_file(root.join("usr/bin/dbus-broker")).unwrap();
        }
        assert_eq!(check_services(&ld_sha), Err("boot_loader_missing"));
        assert_eq!(check(), Ok(()));
        pair.write_both("usr/bin/dbus-broker", &dbus_broker, 0o755);

        // Shadow library in /usr/lib conflicts with /usr/lib/systemd.
        pair.write_both("usr/lib/libsystemd-shared-257.7-2.2.so", &shared, 0o755);
        assert_eq!(check(), Err("boot_loader_shadow"));
        for root in [&pair.lower, &pair.view] {
            fs::remove_file(root.join("usr/lib/libsystemd-shared-257.7-2.2.so")).unwrap();
        }

        // Overlay tampering on a transitive library fails closed.
        let mut tampered = libc_so.clone();
        tampered[0x8ff] ^= 1;
        fs::write(pair.view.join("usr/lib/libc.so.6"), &tampered).unwrap();
        assert_eq!(check(), Err("boot_loader_overlay"));
        fs::write(pair.view.join("usr/lib/libc.so.6"), &libc_so).unwrap();

        // Forbidden side input (ld.so.preload) fails closed.
        fs::create_dir_all(pair.view.join("etc")).unwrap();
        fs::write(pair.view.join("etc/ld.so.preload"), b"/tmp/x.so\n").unwrap();
        assert_eq!(check(), Err("boot_side_input"));
        fs::remove_file(pair.view.join("etc/ld.so.preload")).unwrap();

        // Forbidden glibc-hwcaps override fails closed.
        fs::create_dir_all(pair.view.join("usr/lib/glibc-hwcaps")).unwrap();
        assert_eq!(check(), Err("boot_loader_search"));
        fs::remove_dir(pair.view.join("usr/lib/glibc-hwcaps")).unwrap();

        // Missing systemd-executor fails closed.
        for root in [&pair.lower, &pair.view] {
            fs::remove_file(root.join("usr/lib/systemd/systemd-executor")).unwrap();
        }
        assert_eq!(check(), Err("boot_loader_missing"));
    }
}
