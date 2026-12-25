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

use std::os::fd::OwnedFd;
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

// Three directly referenced support files from MIT deckard-steamvr-session 1.6.1-8 (aarch64):
// mandatory EnvironmentFile=/usr/share/deckard/mesavars.sh, cleanup sourced by wrapper, and
// env-list sourced by cleanup and onready. Checked only in the additive host variant.
const REQUIRED_SUPPORT_MEMBERS: [MemberPin<'static>; 3] = [
    MemberPin {
        path: "/usr/share/deckard/mesavars.sh",
        mode: 0o755,
        size: 787,
        sha256: "4c642e067d933154c401b931665b5c64c8f4a1be1bed5975ea14424b65e18938",
    },
    MemberPin {
        path: "/usr/lib/steamos/gamescope-cleanup",
        mode: 0o755,
        size: 385,
        sha256: "0e2850063f046ec268e01aec13a98bb8bbecc96ef65c9bcbf9937512518cd6a8",
    },
    MemberPin {
        path: "/usr/lib/steamos/gamescope-env-list",
        mode: 0o755,
        size: 1104,
        sha256: "09ab8bda06edb8590127a9e2a1e0971a1721a8e3c69a75dc7d279a3e625d781b",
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

/// Additive host observation combining the 7-member `steam-frame-packaged-session-v1`
/// check and the 3 directly referenced support helpers over one confined root descriptor.
#[derive(Debug, PartialEq, Eq)]
pub struct HostPackagedSessionObservation {
    packaged: PackagedSessionObservation,
    required_helpers: Status,
    helpers: [Status; 3],
}

impl HostPackagedSessionObservation {
    #[must_use]
    pub fn packaged(&self) -> &PackagedSessionObservation {
        &self.packaged
    }

    #[must_use]
    pub fn helper_fields(&self) -> [&'static str; 4] {
        let [mesavars_env, gamescope_cleanup, gamescope_env_list] = self.helpers;
        [
            self.required_helpers,
            mesavars_env,
            gamescope_cleanup,
            gamescope_env_list,
        ]
    }
}

/// Inspect a confined read-only system tree against the compiled-in MIT
/// `deckard-steamvr-session` `1.6.1-8` configuration pins and independent
/// system-wide competing configuration / override markers.
pub fn inspect_packaged_session(path: &Path) -> Check<PackagedSessionObservation> {
    inspect_with_pins(path, &PINNED_MEMBERS)
}

/// Host variant checking both the 7 packaged session pins and the 3 directly
/// referenced support helpers against an already-validated confined root descriptor.
pub fn inspect_packaged_session_host(root_fd: OwnedFd) -> Check<HostPackagedSessionObservation> {
    inspect_host_fd_with_pins(root_fd, &PINNED_MEMBERS, &REQUIRED_SUPPORT_MEMBERS)
}

fn inspect_core(root: &Root, pins: &[MemberPin<'_>; 7]) -> PackagedSessionObservation {
    let members = std::array::from_fn(|index| check_member(root, &pins[index]));
    let packaged_files = summarize_statuses(&members);
    let sddm_vendor_configs = status(check_sddm_vendor(root));
    let sddm_etc_configs = status(check_sddm_etc(root));
    let desktop_duplicates = status(check_desktop_duplicates(root));
    let systemd_unit_overrides = status(check_systemd_unit_overrides(root));
    let systemd_broad_dropins = status(check_systemd_broad_dropins(root));
    PackagedSessionObservation {
        packaged_files,
        members,
        sddm_vendor_configs,
        sddm_etc_configs,
        desktop_duplicates,
        systemd_unit_overrides,
        systemd_broad_dropins,
    }
}

fn inspect_with_pins(path: &Path, pins: &[MemberPin<'_>; 7]) -> Check<PackagedSessionObservation> {
    let root = Root::open(path)?;
    Ok(inspect_core(&root, pins))
}

fn inspect_host_fd_with_pins(
    root_fd: OwnedFd,
    pins: &[MemberPin<'_>; 7],
    helper_pins: &[MemberPin<'_>; 3],
) -> Check<HostPackagedSessionObservation> {
    let root = Root::from_fd(root_fd)?;
    let packaged = inspect_core(&root, pins);
    let helpers = std::array::from_fn(|index| check_member(&root, &helper_pins[index]));
    let required_helpers = summarize_statuses(&helpers);
    Ok(HostPackagedSessionObservation {
        packaged,
        required_helpers,
        helpers,
    })
}

fn summarize_statuses(members: &[Status]) -> Status {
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

    fn stage_synthetic_helpers(root: &Path) -> ([String; 3], [u64; 3]) {
        let bodies: [&[u8]; 3] = [
            b"SYNTHETIC_MESAVARS=1\n",
            b"#!/bin/sh\n# synthetic cleanup\n",
            b"SYNTHETIC_ENV_LIST=1\n",
        ];
        let mut digests = std::array::from_fn(|_| String::new());
        let mut sizes = [0u64; 3];
        for (idx, pin) in REQUIRED_SUPPORT_MEMBERS.iter().enumerate() {
            write_file(root, pin.path, bodies[idx], pin.mode);
            digests[idx] = Sha256Digest::of(bodies[idx]).to_hex();
            sizes[idx] = bodies[idx].len() as u64;
        }
        (digests, sizes)
    }

    fn make_helper_pins<'a>(digests: &'a [String; 3], sizes: &[u64; 3]) -> [MemberPin<'a>; 3] {
        std::array::from_fn(|idx| MemberPin {
            path: REQUIRED_SUPPORT_MEMBERS[idx].path,
            mode: REQUIRED_SUPPORT_MEMBERS[idx].mode,
            size: sizes[idx],
            sha256: digests[idx].as_str(),
        })
    }

    #[test]
    fn host_variant_validates_three_support_helpers_independently_of_seven_members() {
        for pin in REQUIRED_SUPPORT_MEMBERS {
            assert!(pin.path.starts_with('/'));
            assert!(pin.size > 0 && pin.size <= MAX_MEMBER);
            assert!(Sha256Digest::parse_strict(pin.sha256).is_ok());
            assert_eq!(pin.mode, 0o755);
        }

        let empty = tempfile::tempdir().unwrap();
        let empty_fd = crate::confined::open_dir_path(empty.path()).unwrap();
        let absent = inspect_packaged_session_host(empty_fd).unwrap();
        assert_eq!(
            absent.packaged().receipt_fields(),
            inspect_packaged_session(empty.path())
                .unwrap()
                .receipt_fields()
        );
        assert_eq!(
            absent.helper_fields(),
            ["absent", "missing", "missing", "missing"]
        );

        let temp = tempfile::tempdir().unwrap();
        let (digests, sizes) = stage_synthetic(temp.path());
        let pins = make_pins(&digests, &sizes);
        let (h_digests, h_sizes) = stage_synthetic_helpers(temp.path());
        let h_pins = make_helper_pins(&h_digests, &h_sizes);

        let all_ok = inspect_host_fd_with_pins(
            crate::confined::open_dir_path(temp.path()).unwrap(),
            &pins,
            &h_pins,
        )
        .unwrap();
        assert_eq!(all_ok.packaged().packaged_files, "matched");
        assert_eq!(
            all_ok.helper_fields(),
            ["matched", "matched", "matched", "matched"]
        );

        // Tamper helper 0 (wrong bytes), wrong mode on helper 1, symlink on helper 2.
        write_file(
            temp.path(),
            REQUIRED_SUPPORT_MEMBERS[0].path,
            b"TAMPERED_MESAVARS=1\n",
            0o755,
        );
        fs::set_permissions(
            temp.path()
                .join(REQUIRED_SUPPORT_MEMBERS[1].path.trim_start_matches('/')),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let env_list = temp
            .path()
            .join(REQUIRED_SUPPORT_MEMBERS[2].path.trim_start_matches('/'));
        fs::remove_file(&env_list).unwrap();
        symlink("gamescope-cleanup", &env_list).unwrap();

        let degraded = inspect_host_fd_with_pins(
            crate::confined::open_dir_path(temp.path()).unwrap(),
            &pins,
            &h_pins,
        )
        .unwrap();
        // Existing 7-member receipt stays matched and unaffected.
        assert_eq!(degraded.packaged().packaged_files, "matched");
        assert_eq!(
            degraded.helper_fields(),
            ["mismatch", "pin_mismatch", "mode_mismatch", "unsafe_path"]
        );

        // Missing helper 0 while helpers 1 & 2 match -> partial.
        fs::remove_file(
            temp.path()
                .join(REQUIRED_SUPPORT_MEMBERS[0].path.trim_start_matches('/')),
        )
        .unwrap();
        fs::set_permissions(
            temp.path()
                .join(REQUIRED_SUPPORT_MEMBERS[1].path.trim_start_matches('/')),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::remove_file(&env_list).unwrap();
        write_file(
            temp.path(),
            REQUIRED_SUPPORT_MEMBERS[2].path,
            b"SYNTHETIC_ENV_LIST=1\n",
            0o755,
        );
        let partial = inspect_host_fd_with_pins(
            crate::confined::open_dir_path(temp.path()).unwrap(),
            &pins,
            &h_pins,
        )
        .unwrap();
        assert_eq!(partial.packaged().packaged_files, "matched");
        assert_eq!(
            partial.helper_fields(),
            ["partial", "missing", "matched", "matched"]
        );
    }

    #[test]
    fn host_variant_reads_only_pinned_fd_when_original_path_is_detached_or_replaced() {
        let outer = tempfile::tempdir().unwrap();
        let original = outer.path().join("root");
        fs::create_dir(&original).unwrap();
        let (digests, sizes) = stage_synthetic(&original);
        let pins = make_pins(&digests, &sizes);
        let (h_digests, h_sizes) = stage_synthetic_helpers(&original);
        let h_pins = make_helper_pins(&h_digests, &h_sizes);

        // Pin the open directory descriptor, then move the directory away and put a
        // conflicting/tampered directory at the original path.
        let pinned_fd = crate::confined::open_dir_path(&original).unwrap();
        let detached = outer.path().join("moved-aside");
        fs::rename(&original, &detached).unwrap();
        fs::create_dir(&original).unwrap();
        write_file(&original, "/etc/sddm.conf", b"[Autologin]\n", 0o644);
        write_file(&original, PINNED_MEMBERS[0].path, b"REPLACED\n", 0o644);

        let observed = inspect_host_fd_with_pins(pinned_fd, &pins, &h_pins).unwrap();
        assert_eq!(observed.packaged().packaged_files, "matched");
        assert_eq!(observed.packaged().sddm_etc_configs, "none");
        assert_eq!(
            observed.helper_fields(),
            ["matched", "matched", "matched", "matched"]
        );

        // Non-directory descriptors are refused cleanly by Root::from_fd.
        let regular_path = outer.path().join("regular");
        fs::write(&regular_path, b"inert").unwrap();
        let file_fd: OwnedFd = fs::File::open(&regular_path).unwrap().into();
        assert_eq!(inspect_packaged_session_host(file_fd), Err("unsafe_path"));
    }
}
