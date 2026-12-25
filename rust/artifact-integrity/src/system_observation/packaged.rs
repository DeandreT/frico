// SPDX-License-Identifier: MIT
//! Bounded recognition of the published MIT Valve Steam Frame packaged session
//! configuration (`deckard-steamvr-session` `1.6.1-8`, `aarch64`).
//!
//! Digest matches pin the exact packaged SDDM drop-in, Wayland desktop entry
//! (with Exec arguments), session launcher, `gamescope-session.target` (wanting
//! SteamVR and Steam), `gamescope-session.service`, nested `gamescope --backend
//! openvr` wrapper, and onready script without interpreting shell or desktop
//! syntax. Competing configs, duplicate desktop basenames, and relevant systemd
//! user-unit overrides/masks or broad drop-ins are reported independently.
//!
//! Provenance note: pins come from official Valve HTTPS repo metadata
//! (`deckard-arch-hotfixes-release-0.3`) and archive `.MTREE`; no detached PGP
//! signature is published on that channel. Matching these files never proves an
//! installed client, effective runtime resolution, or physical readiness.

use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;

use crate::digest::Sha256Digest;

use super::{
    Check, Status,
    files::{EntryKind, Root},
    status,
};

pub const PACKAGED_POLICY: &str = "steam-frame-packaged-session-v1";

const MAX_MEMBER: u64 = 16 * 1024;
const SDDM_VENDOR_DIR: &str = "/usr/lib/sddm/sddm.conf.d";
const SDDM_ETC_DIR: &str = "/etc/sddm.conf.d";
const PACKAGED_SDDM_LEAF: &str = "steamos.conf";
const PACKAGED_DESKTOP_LEAF: &str = "gamescope-wayland.desktop";
const OTHER_DESKTOP_DIRS: [&str; 3] = [
    "/usr/share/xsessions",
    "/usr/local/share/wayland-sessions",
    "/usr/local/share/xsessions",
];
const VENDOR_UNIT_DIR: &str = "/usr/lib/systemd/user";
const UNIT_DIRS: [&str; 7] = [
    "/etc/systemd/user",
    "/etc/xdg/systemd/user",
    "/run/systemd/user",
    "/usr/local/lib/systemd/user",
    VENDOR_UNIT_DIR,
    "/usr/local/share/systemd/user",
    "/usr/share/systemd/user",
];
const PACKAGED_UNITS: [&str; 2] = ["gamescope-session.target", "gamescope-session.service"];
const RELEVANT_UNITS: [&str; 4] = [
    "gamescope-session.target",
    "gamescope-session.service",
    "steamvr.service",
    "steam.service",
];
const PREFIX_DROPIN_DIRS: [&str; 2] = ["gamescope-.target.d", "gamescope-.service.d"];
const TYPE_WIDE_DROPIN_DIRS: [&str; 2] = ["target.d", "service.d"];

#[derive(Clone, Copy)]
struct MemberPin<'a> {
    path: &'a str,
    mode: u32,
    size: u64,
    sha256: &'a str,
}

// Public pins from MIT deckard-steamvr-session 1.6.1-8 (aarch64).
const PINNED_MEMBERS: [MemberPin<'static>; 7] = [
    MemberPin {
        path: "/etc/sddm.conf.d/steamos.conf",
        mode: 0o644,
        size: 105,
        sha256: "f4b1ad14d3823dc7722c01214fd071064eb5da8527cfb8927ced0044809208d7",
    },
    MemberPin {
        path: "/usr/share/wayland-sessions/gamescope-wayland.desktop",
        mode: 0o644,
        size: 205,
        sha256: "1deb9265517fccbc7d0f2857291ed77bf567bba3fbe9684d4738d3a6de998dc4",
    },
    MemberPin {
        path: "/usr/bin/start-gamescope-session",
        mode: 0o755,
        size: 1607,
        sha256: "f02afdf0bd8f4a5e5d2c86090e60393ed9df87bb4149e3f52063fc47fd6a3609",
    },
    MemberPin {
        path: "/usr/lib/systemd/user/gamescope-session.target",
        mode: 0o644,
        size: 446,
        sha256: "a1ef74b0a9d7268ef3692bfbea251f32f5460938b07bb0105be507a88b9d86b2",
    },
    MemberPin {
        path: "/usr/lib/systemd/user/gamescope-session.service",
        mode: 0o644,
        size: 1079,
        sha256: "41f2c2f77f6908801607ec97db5b4880c5945f6462b1dfc3c399d3b259af8576",
    },
    MemberPin {
        path: "/usr/lib/steamos/gamescope-session",
        mode: 0o755,
        size: 4074,
        sha256: "4ff87b69c6c30becef8b9b0e4ab0d44f126202898c0531ae9e969b46d5507db1",
    },
    MemberPin {
        path: "/usr/lib/steamos/gamescope-onready",
        mode: 0o755,
        size: 676,
        sha256: "dc21cbf655f1abf4a8e6223b6d3c9e544b0a20d5ef4c541c7d8a96f089680570",
    },
];

/// Redacted fixed-token observation for `steam-frame-packaged-session-v1`.
#[derive(Debug, PartialEq, Eq)]
pub struct PackagedSessionObservation {
    packaged_files: Status,
    members: [Status; 7],
    sddm_vendor_configs: Status,
    sddm_etc_configs: Status,
    desktop_duplicates: Status,
    systemd_unit_overrides: Status,
    systemd_broad_dropins: Status,
}

impl PackagedSessionObservation {
    #[must_use]
    pub fn receipt_fields(&self) -> [&'static str; 13] {
        let [
            sddm_dropin,
            wayland_desktop,
            session_launcher,
            session_target,
            session_service,
            gamescope_session,
            gamescope_onready,
        ] = self.members;
        [
            self.packaged_files,
            sddm_dropin,
            wayland_desktop,
            session_launcher,
            session_target,
            session_service,
            gamescope_session,
            gamescope_onready,
            self.sddm_vendor_configs,
            self.sddm_etc_configs,
            self.desktop_duplicates,
            self.systemd_unit_overrides,
            self.systemd_broad_dropins,
        ]
    }
}

/// Inspect a confined read-only system tree against the compiled-in MIT
/// `deckard-steamvr-session` `1.6.1-8` configuration pins and independent
/// system-wide competing configuration / override markers.
pub fn inspect_packaged_session(path: &Path) -> Check<PackagedSessionObservation> {
    inspect_with_pins(path, &PINNED_MEMBERS)
}

fn inspect_with_pins(path: &Path, pins: &[MemberPin<'_>; 7]) -> Check<PackagedSessionObservation> {
    let root = Root::open(path)?;
    let members = std::array::from_fn(|index| check_member(&root, &pins[index]));
    let packaged_files = summarize_members(&members);
    let sddm_vendor_configs = status(check_sddm_vendor(&root));
    let sddm_etc_configs = status(check_sddm_etc(&root));
    let desktop_duplicates = status(check_desktop_duplicates(&root));
    let systemd_unit_overrides = status(check_systemd_unit_overrides(&root));
    let systemd_broad_dropins = status(check_systemd_broad_dropins(&root));
    Ok(PackagedSessionObservation {
        packaged_files,
        members,
        sddm_vendor_configs,
        sddm_etc_configs,
        desktop_duplicates,
        systemd_unit_overrides,
        systemd_broad_dropins,
    })
}

fn summarize_members(members: &[Status; 7]) -> Status {
    let matched = members.iter().filter(|&&state| state == "matched").count();
    let missing = members.iter().filter(|&&state| state == "missing").count();
    if matched == members.len() {
        "matched"
    } else if missing == members.len() {
        "absent"
    } else if matched > 0 {
        "partial"
    } else {
        "mismatch"
    }
}

fn check_member(root: &Root, spec: &MemberPin<'_>) -> Status {
    let Ok(expected_digest) = Sha256Digest::parse_strict(spec.sha256) else {
        return "unreadable";
    };
    status(root.read(spec.path, |file, meta| {
        if meta.len() > MAX_MEMBER {
            return Err("limit");
        }
        if meta.len() != spec.size {
            return Err("pin_mismatch");
        }
        let mut data = vec![0; spec.size as usize];
        file.read_exact_at(&mut data, 0).map_err(|_| "unreadable")?;
        if !Sha256Digest::of(&data).ct_eq(&expected_digest) {
            return Err("pin_mismatch");
        }
        if meta.mode() & 0o7777 != spec.mode {
            return Err("mode_mismatch");
        }
        Ok("matched")
    }))
}

fn check_sddm_vendor(root: &Root) -> Check<Status> {
    if root.has_conf_entry(SDDM_VENDOR_DIR, None, false)? {
        Ok("present")
    } else {
        Ok("none")
    }
}

fn check_sddm_etc(root: &Root) -> Check<Status> {
    let main_conf = root.regular_child_present("/etc", "sddm.conf")?;
    let extra_dropin = root.has_conf_entry(SDDM_ETC_DIR, Some(PACKAGED_SDDM_LEAF), false)?;
    Ok(if main_conf || extra_dropin {
        "present"
    } else {
        "none"
    })
}

fn check_desktop_duplicates(root: &Root) -> Check<Status> {
    let mut found = false;
    for dir in OTHER_DESKTOP_DIRS {
        if root.regular_child_present(dir, PACKAGED_DESKTOP_LEAF)? {
            found = true;
        }
    }
    Ok(if found { "present" } else { "none" })
}

fn check_systemd_unit_overrides(root: &Root) -> Check<Status> {
    let mut masked = false;
    let mut overridden = false;

    for dir in UNIT_DIRS {
        let Some(dir_fd) = root.open_dir(dir)? else {
            continue;
        };
        for unit in RELEVANT_UNITS {
            let is_vendor_dir = dir == VENDOR_UNIT_DIR;
            let is_packaged_unit = PACKAGED_UNITS.contains(&unit);
            // Packaged vendor units are verified independently as pinned members.
            if !(is_vendor_dir && is_packaged_unit) {
                match root.stat_child(&dir_fd, unit)? {
                    EntryKind::Absent => {}
                    EntryKind::Symlink(target) => {
                        if target == b"/dev/null" {
                            masked = true;
                        } else {
                            overridden = true;
                        }
                    }
                    EntryKind::Regular(0) => masked = true,
                    EntryKind::Regular(_) => {
                        // Non-empty vendor steamvr.service / steam.service is normal.
                        if !is_vendor_dir {
                            overridden = true;
                        }
                    }
                }
            }
            let dropin_dir = format!("{dir}/{unit}.d");
            if root.has_conf_entry(&dropin_dir, None, true)? {
                overridden = true;
            }
        }
    }

    Ok(if masked {
        "masked"
    } else if overridden {
        "override"
    } else {
        "none"
    })
}

fn check_systemd_broad_dropins(root: &Root) -> Check<Status> {
    let mut prefix = false;
    let mut type_wide = false;

    for dir in UNIT_DIRS {
        if root.open_dir(dir)?.is_none() {
            continue;
        }
        for name in PREFIX_DROPIN_DIRS {
            if root.has_conf_entry(&format!("{dir}/{name}"), None, true)? {
                prefix = true;
            }
        }
        for name in TYPE_WIDE_DROPIN_DIRS {
            if root.has_conf_entry(&format!("{dir}/{name}"), None, true)? {
                type_wide = true;
            }
        }
    }

    Ok(match (prefix, type_wide) {
        (false, false) => "none",
        (true, false) => "prefix",
        (false, true) => "type_wide",
        (true, true) => "both",
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn write_file(root: &Path, relative: &str, content: &[u8], mode: u32) {
        let path = root.join(relative.trim_start_matches('/'));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn stage_synthetic(root: &Path) -> ([String; 7], [u64; 7]) {
        let bodies: [&[u8]; 7] = [
            b"synthetic-sddm\n",
            b"synthetic-desktop\n",
            b"synthetic-launcher\n",
            b"synthetic-target\n",
            b"synthetic-service\n",
            b"synthetic-gamescope\n",
            b"synthetic-onready\n",
        ];
        let mut digests = std::array::from_fn(|_| String::new());
        let mut sizes = [0u64; 7];
        for (idx, pin) in PINNED_MEMBERS.iter().enumerate() {
            write_file(root, pin.path, bodies[idx], pin.mode);
            digests[idx] = Sha256Digest::of(bodies[idx]).to_hex();
            sizes[idx] = bodies[idx].len() as u64;
        }
        (digests, sizes)
    }

    fn make_pins<'a>(digests: &'a [String; 7], sizes: &[u64; 7]) -> [MemberPin<'a>; 7] {
        std::array::from_fn(|idx| MemberPin {
            path: PINNED_MEMBERS[idx].path,
            mode: PINNED_MEMBERS[idx].mode,
            size: sizes[idx],
            sha256: digests[idx].as_str(),
        })
    }

    #[test]
    fn compiled_in_pins_are_well_formed_and_absent_root_reports_absent() {
        for pin in PINNED_MEMBERS {
            assert!(pin.path.starts_with('/'));
            assert!(pin.size > 0 && pin.size <= MAX_MEMBER);
            assert!(Sha256Digest::parse_strict(pin.sha256).is_ok());
            assert!(matches!(pin.mode, 0o644 | 0o755));
        }
        let temp = tempfile::tempdir().unwrap();
        let observed = inspect_packaged_session(temp.path()).unwrap();
        assert_eq!(
            observed.receipt_fields(),
            [
                "absent", "missing", "missing", "missing", "missing", "missing", "missing",
                "missing", "none", "none", "none", "none", "none",
            ]
        );
    }

    #[test]
    fn clean_tree_ignores_unrelated_wants_vendor_units_and_private_homes() {
        let temp = tempfile::tempdir().unwrap();
        let (digests, sizes) = stage_synthetic(temp.path());
        let pins = make_pins(&digests, &sizes);

        // Normal vendor steam/steamvr units, unrelated units/drop-ins/.wants, and private home.
        write_file(
            temp.path(),
            "/usr/lib/systemd/user/steamvr.service",
            b"[Unit]\nDescription=vendor\n",
            0o644,
        );
        write_file(
            temp.path(),
            "/usr/lib/systemd/user/steam.service",
            b"[Unit]\nDescription=vendor\n",
            0o644,
        );
        write_file(
            temp.path(),
            "/usr/lib/systemd/user/podman.service.d/timeout.conf",
            b"[Service]\n",
            0o644,
        );
        for index in 0..80 {
            write_file(
                temp.path(),
                &format!("/usr/lib/systemd/user/unrelated-{index}.service"),
                b"[Unit]\n",
                0o644,
            );
        }
        let wants = temp
            .path()
            .join("usr/lib/systemd/user/graphical-session.target.wants");
        fs::create_dir_all(&wants).unwrap();
        symlink("../unrelated-0.service", wants.join("unrelated-0.service")).unwrap();
        let target_wants = temp
            .path()
            .join("usr/lib/systemd/user/gamescope-session.target.wants");
        fs::create_dir_all(&target_wants).unwrap();
        symlink(
            "../unrelated-1.service",
            target_wants.join("unrelated-1.service"),
        )
        .unwrap();
        write_file(
            temp.path(),
            "/home/steamos/.config/systemd/user/gamescope-session.service",
            b"[Service]\nExecStart=/bin/false\n",
            0o644,
        );

        let observed = inspect_with_pins(temp.path(), &pins).unwrap();
        assert_eq!(
            observed.receipt_fields(),
            [
                "matched", "matched", "matched", "matched", "matched", "matched", "matched",
                "matched", "none", "none", "none", "none", "none",
            ]
        );
    }

    #[test]
    fn separates_sddm_vendor_defaults_from_etc_additions_and_desktop_duplicates() {
        let temp = tempfile::tempdir().unwrap();
        let (digests, sizes) = stage_synthetic(temp.path());
        let pins = make_pins(&digests, &sizes);

        write_file(
            temp.path(),
            "/usr/lib/sddm/sddm.conf.d/default.conf",
            b"[General]\n",
            0o644,
        );
        let vendor_only = inspect_with_pins(temp.path(), &pins).unwrap();
        assert_eq!(vendor_only.packaged_files, "matched");
        assert_eq!(vendor_only.sddm_vendor_configs, "present");
        assert_eq!(vendor_only.sddm_etc_configs, "none");
        assert_eq!(vendor_only.desktop_duplicates, "none");

        write_file(
            temp.path(),
            "/etc/sddm.conf.d/99-local.conf",
            b"[Autologin]\n",
            0o644,
        );
        write_file(
            temp.path(),
            "/usr/share/xsessions/gamescope-wayland.desktop",
            b"[Desktop Entry]\n",
            0o644,
        );
        let etc_and_dup = inspect_with_pins(temp.path(), &pins).unwrap();
        assert_eq!(etc_and_dup.packaged_files, "matched");
        assert_eq!(etc_and_dup.sddm_vendor_configs, "present");
        assert_eq!(etc_and_dup.sddm_etc_configs, "present");
        assert_eq!(etc_and_dup.desktop_duplicates, "present");

        // /etc/sddm.conf alone also sets sddm_etc_configs.
        fs::remove_file(temp.path().join("etc/sddm.conf.d/99-local.conf")).unwrap();
        write_file(temp.path(), "/etc/sddm.conf", b"[Autologin]\n", 0o644);
        assert_eq!(
            inspect_with_pins(temp.path(), &pins)
                .unwrap()
                .sddm_etc_configs,
            "present"
        );
    }

    #[test]
    fn detects_systemd_overrides_masks_and_prefix_and_type_wide_dropins() {
        let temp = tempfile::tempdir().unwrap();
        let (digests, sizes) = stage_synthetic(temp.path());
        let pins = make_pins(&digests, &sizes);

        write_file(
            temp.path(),
            "/usr/lib/systemd/user/gamescope-session.service.d/50-vendor.conf",
            b"[Service]\n",
            0o644,
        );
        write_file(
            temp.path(),
            "/etc/systemd/user/gamescope-.service.d/10-prefix.conf",
            b"[Service]\n",
            0o644,
        );
        let first = inspect_with_pins(temp.path(), &pins).unwrap();
        assert_eq!(first.packaged_files, "matched");
        assert_eq!(first.systemd_unit_overrides, "override");
        assert_eq!(first.systemd_broad_dropins, "prefix");

        write_file(
            temp.path(),
            "/etc/systemd/user/service.d/20-type.conf",
            b"[Service]\n",
            0o644,
        );
        let both = inspect_with_pins(temp.path(), &pins).unwrap();
        assert_eq!(both.systemd_broad_dropins, "both");

        fs::remove_file(
            temp.path()
                .join("etc/systemd/user/gamescope-.service.d/10-prefix.conf"),
        )
        .unwrap();
        let type_only = inspect_with_pins(temp.path(), &pins).unwrap();
        assert_eq!(type_only.systemd_broad_dropins, "type_wide");

        // Symlink mask to /dev/null takes precedence over override.
        let mask_path = temp.path().join("etc/systemd/user/steamvr.service");
        symlink("/dev/null", &mask_path).unwrap();
        assert_eq!(
            inspect_with_pins(temp.path(), &pins)
                .unwrap()
                .systemd_unit_overrides,
            "masked"
        );

        // Zero-byte regular unit mask is also detected as masked.
        fs::remove_file(&mask_path).unwrap();
        fs::remove_file(
            temp.path()
                .join("usr/lib/systemd/user/gamescope-session.service.d/50-vendor.conf"),
        )
        .unwrap();
        write_file(
            temp.path(),
            "/usr/lib/systemd/user/steam.service",
            b"",
            0o644,
        );
        assert_eq!(
            inspect_with_pins(temp.path(), &pins)
                .unwrap()
                .systemd_unit_overrides,
            "masked"
        );
    }

    #[test]
    fn reports_altered_missing_mode_symlink_hardlink_and_limits() {
        let temp = tempfile::tempdir().unwrap();
        let (digests, sizes) = stage_synthetic(temp.path());
        let pins = make_pins(&digests, &sizes);

        // 0: altered bytes (same size) -> pin_mismatch
        write_file(
            temp.path(),
            PINNED_MEMBERS[0].path,
            b"SYNTHETIC-sddm\n",
            0o644,
        );
        // 1: missing
        fs::remove_file(
            temp.path()
                .join(PINNED_MEMBERS[1].path.trim_start_matches('/')),
        )
        .unwrap();
        // 2: exact bytes, wrong mode -> mode_mismatch
        fs::set_permissions(
            temp.path()
                .join(PINNED_MEMBERS[2].path.trim_start_matches('/')),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        // 3: symlink -> unsafe_path
        let target_path = temp
            .path()
            .join(PINNED_MEMBERS[3].path.trim_start_matches('/'));
        fs::remove_file(&target_path).unwrap();
        symlink("gamescope-session.service", &target_path).unwrap();
        // 4: hardlink -> unsafe_path
        let service_path = temp
            .path()
            .join(PINNED_MEMBERS[4].path.trim_start_matches('/'));
        fs::hard_link(&service_path, temp.path().join("hardlink-alias")).unwrap();
        // 5: oversized -> limit
        write_file(
            temp.path(),
            PINNED_MEMBERS[5].path,
            &vec![b'x'; (MAX_MEMBER as usize) + 1],
            0o755,
        );
        // 6: stays matched!

        // Exceed bounded directory scan limit in vendor SDDM dir -> limit.
        for idx in 0..70 {
            write_file(
                temp.path(),
                &format!("/usr/lib/sddm/sddm.conf.d/{idx:02}-extra.conf"),
                b"#\n",
                0o644,
            );
        }

        let observed = inspect_with_pins(temp.path(), &pins).unwrap();
        assert_eq!(observed.packaged_files, "partial");
        assert_eq!(
            observed.members,
            [
                "pin_mismatch",
                "missing",
                "mode_mismatch",
                "unsafe_path",
                "unsafe_path",
                "limit",
                "matched",
            ]
        );
        assert_eq!(observed.sddm_vendor_configs, "limit");
        assert_eq!(observed.sddm_etc_configs, "none");
        assert_eq!(observed.desktop_duplicates, "none");
    }

    #[test]
    fn refuses_special_files_without_opening_them() {
        let temp = tempfile::tempdir().unwrap();
        let (digests, sizes) = stage_synthetic(temp.path());
        let pins = make_pins(&digests, &sizes);

        // Replace one pinned member and one /etc/sddm.conf.d competing file with FIFOs.
        let member_fifo = temp
            .path()
            .join(PINNED_MEMBERS[0].path.trim_start_matches('/'));
        fs::remove_file(&member_fifo).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &member_fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();

        let extra_fifo = temp.path().join("etc/sddm.conf.d/99-fifo.conf");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &extra_fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();

        let observed = inspect_with_pins(temp.path(), &pins).unwrap();
        assert_eq!(observed.packaged_files, "partial");
        assert_eq!(observed.members[0], "unsafe_path");
        assert_eq!(observed.sddm_etc_configs, "unsafe_path");
    }
}
