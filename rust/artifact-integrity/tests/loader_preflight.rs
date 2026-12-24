// SPDX-License-Identifier: MIT

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use artifact_integrity::loader_preflight::{
    ClientEntry, Report, Status, inspect_synthetic_arm64_v1,
};
use tempfile::{TempDir, tempdir};

const CLIENT: &str = "usr/lib/steam/steamrtarm64/steam";
const INTERPRETER: &str = "usr/lib/ld-linux-aarch64.so.1";
const LOADER: &str = "/lib/ld-linux-aarch64.so.1";
const FIRST: &str = "libfixture_first.so.1";
const SECOND: &str = "libfixture_second.so.1";
const PROGRAMS: &[&str] = &[
    "usr/bin/gamescope",
    "opt/steamvr/bin/linuxarm64/vrstartup",
    "opt/steamvr/bin/linuxarm64/vrserver",
    "opt/steamvr/bin/linuxarm64/vrcompositor",
    CLIENT,
];

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

// Structural data only: zero-filled load bytes are never instructions under test.
fn elf(
    kind: u16,
    machine: u16,
    interp: Option<&str>,
    needed: &[&str],
    search: Option<(u64, &str)>,
) -> Vec<u8> {
    let mut data = vec![0; 0x800];
    let dynamic = kind == 3 || !needed.is_empty() || search.is_some();
    let count = 1 + u16::from(dynamic) + u16::from(interp.is_some());
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut data, 16, kind);
    put16(&mut data, 18, machine);
    put32(&mut data, 20, 1);
    put64(&mut data, 24, 0x10_180);
    put64(&mut data, 32, 64);
    put16(&mut data, 52, 64);
    put16(&mut data, 54, 56);
    put16(&mut data, 56, count);
    let mut ph = 64;
    let mut segment = |kind, offset, size| {
        put32(&mut data, ph, kind);
        put32(&mut data, ph + 4, 5);
        put64(&mut data, ph + 8, offset);
        put64(&mut data, ph + 16, 0x10_000 + offset);
        put64(&mut data, ph + 32, size);
        put64(&mut data, ph + 40, size);
        put64(&mut data, ph + 48, 1);
        ph += 56;
    };
    segment(1, 0, 0x800);
    let mut strings = vec![0];
    let mut tags = Vec::new();
    if dynamic {
        tags.push((5, 0x10_400));
        for (tag, name) in needed.iter().map(|name| (1, *name)).chain(search) {
            tags.push((tag, strings.len() as u64));
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        tags.push((10, strings.len() as u64));
        tags.push((0, 0));
        segment(2, 0x200, tags.len() as u64 * 16);
    }
    if let Some(interp) = interp {
        segment(3, 0x380, interp.len() as u64 + 1);
        data[0x380..0x380 + interp.len()].copy_from_slice(interp.as_bytes());
    }
    for (index, (tag, value)) in tags.into_iter().enumerate() {
        put64(&mut data, 0x200 + index * 16, tag);
        put64(&mut data, 0x208 + index * 16, value);
    }
    data[0x400..0x400 + strings.len()].copy_from_slice(&strings);
    data
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

struct Fixture(TempDir);

impl Fixture {
    fn new() -> Self {
        let result = Self(tempdir().unwrap());
        write(
            &result.path(INTERPRETER),
            &elf(3, 183, None, &[], None),
            0o755,
        );
        symlink("usr/lib", result.path("lib")).unwrap();
        for path in PROGRAMS {
            write(
                &result.path(path),
                &elf(3, 183, Some(LOADER), &[FIRST], None),
                0o755,
            );
        }
        result.library(FIRST, 183, &[SECOND]);
        result.library(SECOND, 183, &[]);
        result
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn library(&self, name: &str, machine: u16, needed: &[&str]) {
        write(
            &self.path(&format!("usr/lib/{name}")),
            &elf(3, machine, None, needed, None),
            0o644,
        );
    }

    fn client(
        &self,
        machine: u16,
        interpreter: Option<&str>,
        needed: &[&str],
        search: Option<(u64, &str)>,
    ) {
        write(
            &self.path(CLIENT),
            &elf(3, machine, interpreter, needed, search),
            0o755,
        );
    }

    fn report(&self, entry: ClientEntry) -> Report {
        inspect_synthetic_arm64_v1(self.0.path(), entry).unwrap()
    }

    fn closure(&self) -> Status {
        self.report(ClientEntry::Direct).programs[4].closure
    }
}

#[test]
fn resolves_native_interpreters_and_second_hops_through_usr_merge_aliases() {
    let fixture = Fixture::new();
    let report = fixture.report(ClientEntry::Direct);
    assert!(report.passed);
    assert_eq!(report.programs.len(), 5);
    assert!(report.programs.iter().all(|p| p.objects_checked == 4
        && p.dependency_edges_checked == 2
        && p.interpreter == Status::NativeArm64
        && p.closure == Status::Satisfied));
    assert!(
        !report.installed_system_verified
            && !report.inputs_executed
            && !report.symbol_binding_verified
            && !report.runtime_verified
    );
    // A dependency cycle revisits the same object without pretending to load it.
    fixture.library(SECOND, 183, &[FIRST]);
    assert!(fixture.report(ClientEntry::Direct).passed);
}

#[test]
fn rejects_missing_and_wrong_abi_second_hops() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.path(&format!("usr/lib/{SECOND}"))).unwrap();
    assert_eq!(fixture.closure(), Status::MissingLibrary);
    fixture.library(SECOND, 62, &[]);
    assert_eq!(fixture.closure(), Status::WrongAbi);
}

#[test]
fn checks_the_exact_native_interpreter_and_program_entry() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.path(INTERPRETER)).unwrap();
    assert_eq!(fixture.closure(), Status::MissingInterpreter);
    write(
        &fixture.path(INTERPRETER),
        &elf(3, 62, None, &[], None),
        0o755,
    );
    assert_eq!(fixture.closure(), Status::WrongAbi);
    fixture.client(183, Some("/home/CANARY/ld.so"), &[FIRST], None);
    assert_eq!(fixture.closure(), Status::UnsupportedInterpreter);
    fixture.client(183, None, &[FIRST], None);
    assert_eq!(fixture.closure(), Status::MissingInterpreter);
    let mut malformed = elf(3, 183, Some(LOADER), &[FIRST], None);
    put64(&mut malformed, 24, 0x10_7ff);
    write(&fixture.path(CLIENT), &malformed, 0o755);
    assert_eq!(fixture.closure(), Status::NotExecutable);
}

#[test]
fn separates_bootstrap_alias_wrapper_and_translation_evidence() {
    let fixture = Fixture::new();
    write(
        &fixture.path("usr/lib/steam/steam.tar.zst"),
        b"\x28\xb5\x2f\xfd\0",
        0o644,
    );
    fixture.client(62, Some(LOADER), &[FIRST], None);
    let translated = fixture.report(ClientEntry::Direct);
    assert_eq!(translated.archive, Status::Present);
    assert_eq!(translated.programs[4].main, Status::TranslationRequired);
    fs::remove_file(fixture.path(CLIENT)).unwrap();
    assert_eq!(fixture.closure(), Status::BootstrapOnly);
    write(
        &fixture.path("usr/bin/steam"),
        b"#!/bin/sh\nexec /home/PRIVATE_CLIENT\n",
        0o755,
    );
    let wrapper = fixture.report(ClientEntry::UsrBinSteam);
    assert_eq!(wrapper.programs[4].launcher, Status::UnsupportedWrapper);
    assert_eq!(wrapper.programs[4].main, Status::NotChecked);
    assert!(
        !serde_json::to_string(&wrapper)
            .unwrap()
            .contains("PRIVATE_CLIENT")
    );
    fs::remove_file(fixture.path("usr/bin/steam")).unwrap();
    fixture.client(183, Some(LOADER), &[FIRST], None);
    symlink(
        "../lib/steam/steamrtarm64/steam",
        fixture.path("usr/bin/steam"),
    )
    .unwrap();
    assert!(fixture.report(ClientEntry::UsrBinSteam).passed);
}

#[test]
fn refuses_alias_cycles_home_and_root_escapes_without_following_them() {
    let fixture = Fixture::new();
    let leaf = fixture.path(&format!("usr/lib/{SECOND}"));
    fs::rename(&leaf, fixture.path("usr/lib/libfixture_second_real.so")).unwrap();
    symlink("libfixture_second_real.so", &leaf).unwrap();
    assert!(fixture.report(ClientEntry::Direct).passed);
    fs::remove_file(&leaf).unwrap();
    symlink(SECOND, &leaf).unwrap();
    assert_eq!(fixture.closure(), Status::LinkLimit);
    fs::remove_file(&leaf).unwrap();
    symlink("/var/home/PRIVATE/libfixture_second.so.1", &leaf).unwrap();
    assert_eq!(fixture.closure(), Status::UnsafePath);
    fs::remove_file(&leaf).unwrap();
    symlink("../../../lib/libfixture_second.so.1", &leaf).unwrap();
    assert_eq!(fixture.closure(), Status::UnsafePath);
    fs::remove_file(&leaf).unwrap();
    symlink("libfixture_never_present.so", &leaf).unwrap();
    assert_eq!(fixture.closure(), Status::DanglingAlias);
}

#[test]
fn honors_declared_runpath_and_fails_on_distinct_shadow_candidates() {
    let fixture = Fixture::new();
    let name = "libfixture_client.so";
    let local = fixture.path(&format!("usr/lib/steam/steamrtarm64/{name}"));
    write(&local, &elf(3, 183, None, &[], None), 0o644);
    fixture.client(183, Some(LOADER), &[name], None);
    assert_eq!(fixture.closure(), Status::MissingLibrary);
    fixture.client(183, Some(LOADER), &[name], Some((29, "$ORIGIN")));
    assert!(fixture.report(ClientEntry::Direct).passed);
    fixture.library(name, 183, &[]);
    assert_eq!(fixture.closure(), Status::AmbiguousLibrary);
    fs::remove_file(&local).unwrap();
    symlink(format!("/usr/lib/{name}"), &local).unwrap();
    assert!(fixture.report(ClientEntry::Direct).passed);
    fixture.client(183, Some(LOADER), &[name], Some((15, "$ORIGIN")));
    assert_eq!(fixture.closure(), Status::UnsupportedSearch);
    fixture.client(183, Some(LOADER), &[name], Some((29, "$ORIGIN:")));
    assert_eq!(fixture.closure(), Status::UnsupportedSearch);
}

#[test]
fn rejects_unterminated_dynamic_data_and_work_budget_exhaustion() {
    let fixture = Fixture::new();
    let mut malformed = elf(3, 183, Some(LOADER), &[FIRST], None);
    put64(&mut malformed, 0x230, 21);
    write(&fixture.path(CLIENT), &malformed, 0o755);
    assert_eq!(fixture.closure(), Status::MalformedElf);
    for n in 0..66 {
        fixture.library(
            &format!("libfixture_{n}.so"),
            183,
            &[&format!("libfixture_{}.so", n + 1)],
        );
    }
    fixture.client(183, Some(LOADER), &["libfixture_0.so"], None);
    assert_eq!(fixture.closure(), Status::BudgetExceeded);
}

#[test]
fn refuses_symlink_roots_and_cross_tree_hard_links() {
    let fixture = Fixture::new();
    let outside = tempdir().unwrap();
    let root_alias = outside.path().join("root");
    symlink(fixture.0.path(), &root_alias).unwrap();
    assert_eq!(
        inspect_synthetic_arm64_v1(&root_alias, ClientEntry::Direct).unwrap_err(),
        Status::UnsafeRoot
    );
    let file = outside.path().join("canary");
    write(&file, b"private canary", 0o600);
    let leaf = fixture.path(&format!("usr/lib/{SECOND}"));
    fs::remove_file(&leaf).unwrap();
    fs::hard_link(&file, &leaf).unwrap();
    assert_eq!(fixture.closure(), Status::UnsafePath);
}
