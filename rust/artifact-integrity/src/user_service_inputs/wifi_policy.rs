// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Stock authorization files from the unsigned Holo and Deckard ARM64 archives.
use super::{
    ArchivePin, CollectionSpec, RegularFileSpec, SymlinkSpec, UserServiceInputError,
    VerifiedUserServicePayload, collect_with_spec,
};
use crate::digest::Sha256Digest;
use std::os::fd::BorrowedFd;

fn layout() -> Result<Vec<u8>, UserServiceInputError> {
    let files = FILES.map(|f| (f.path, f.mode, f.size_bytes, f.sha256));
    let links = LINKS.map(|s| (s.path, s.mode, s.linkname));
    let bytes = serde_json::to_vec(&(files, links))
        .map_err(|_| UserServiceInputError::SpecPolicyInvalid)?;
    if Sha256Digest::of(&bytes).to_hex() != LAYOUT_SHA256 {
        return Err(UserServiceInputError::SpecPolicyInvalid);
    }
    Ok(bytes)
}

/// Return the frozen layout and verified file bytes together, only on success.
pub fn collect(
    dir: BorrowedFd<'_>,
) -> Result<(Vec<u8>, VerifiedUserServicePayload), UserServiceInputError> {
    let bytes = layout()?;
    let spec = CollectionSpec {
        archives: &ARCHIVES,
        files: &FILES,
        symlinks: &LINKS,
        aggregate_payload_bytes: PAYLOAD_BYTES,
        max_payload_bytes: PAYLOAD_BYTES,
        aggregate_payload_sha256: PAYLOAD_SHA256,
        spec_identity_sha256: Sha256Digest::of(&bytes),
        // The additional 40-file user-manager verifier is specific to its v1 frame.
        verify_compiled_policy: false,
    };
    Ok((bytes, collect_with_spec(dir, &spec)?))
}

pub const PAYLOAD_BYTES: usize = 908833;
pub const PAYLOAD_SHA256: &str = "5ba4b10ddcf2becf3548e7a85b8af90b191ef05305b6ffe54856773bfaf44486";
pub const LAYOUT_SHA256: &str = "8f78f59773eca6e017a2897475099f4c6a6b71122c0a0a695fa9d0030b39fc1c";
pub const ARCHIVES: [ArchivePin; 3] = [
    ArchivePin {
        filename: "networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst",
        pkgname: "networkmanager",
        pkgver: "1.52.1-1.1",
        arch: "aarch64",
        size_bytes: 3770598,
        max_decoded_bytes: 16773120,
        sha256: "aad7e09fc1b0148b46fd4e83d20eb34acbc32370e3fd8fc8f7f9e7afad823173",
        licenses: &["LGPL-2.1-or-later", "GPL-2.0-or-later"],
    },
    ArchivePin {
        filename: "polkit-126-2.2-aarch64.pkg.tar.zst",
        pkgname: "polkit",
        pkgver: "126-2.2",
        arch: "aarch64",
        size_bytes: 482479,
        max_decoded_bytes: 2549760,
        sha256: "fb172ac3222cfa49538b1afb0433ff7b50a355af4d82c229a40c9cc5fb62689e",
        licenses: &["LGPL-2.0-or-later"],
    },
    ArchivePin {
        filename: "duktape-2.7.0-7-aarch64.pkg.tar.zst",
        pkgname: "duktape",
        pkgver: "2.7.0-7",
        arch: "aarch64",
        size_bytes: 184260,
        max_decoded_bytes: 1013760,
        sha256: "24807fc3fa8d08db6ae5b8fd262ffcbb957a2380ed6113e5f30dccd5e1ff1935",
        licenses: &["MIT"],
    },
];
pub const FILES: [RegularFileSpec; 13] = [
    RegularFileSpec {
        path: "usr/lib/libduktape.so.207.20700",
        mode: 0o755,
        size_bytes: 395192,
        sha256: "0344a47fecd61774fc02e05c65b7f34e9c05ee15ff91c9b8765fcdd15a52d616",
        archive_index: 2,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/lib/libpolkit-gobject-1.so.0.0.0",
        mode: 0o755,
        size_bytes: 198592,
        sha256: "4ced3531c7393abfa0c90c9c439b8f4ff17981cbe337573b937c988ff38125f1",
        archive_index: 1,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/lib/polkit-1/polkitd",
        mode: 0o755,
        size_bytes: 133496,
        sha256: "db7a16cde400141ca12bb397eae03bf51daa0cb4a670e9616b02e3adf3d4fd3d",
        archive_index: 1,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/lib/systemd/system/polkit.service",
        mode: 0o644,
        size_bytes: 795,
        sha256: "33a1ec8e16691b76e71e023f7b1d4ac8a995e95a0e88d39ba920dd586bcf8cd0",
        archive_index: 1,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/lib/sysusers.d/polkit.conf",
        mode: 0o644,
        size_bytes: 51,
        sha256: "990598ced9ee7664c87724b71e1c3a8ec8fd702fc321a03dcd3efdb4e95134c8",
        archive_index: 1,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/lib/tmpfiles.d/polkit-tmpfiles.conf",
        mode: 0o644,
        size_bytes: 46,
        sha256: "2b53053611d7624fc77dcda534c04f2a2746362812a905e0cb4a9d5dfa31df46",
        archive_index: 1,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service",
        mode: 0o644,
        size_bytes: 130,
        sha256: "baed12288339ed4b1df90f017beb8af07b56eba1b2edc4a60914880c13617af1",
        archive_index: 1,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/share/dbus-1/system.d/org.freedesktop.PolicyKit1.conf",
        mode: 0o644,
        size_bytes: 638,
        sha256: "28067ad27702251ba38d9794738cb81e18ce2151d26b3d103a33b4107c2f9877",
        archive_index: 1,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/share/licenses/duktape/LICENSE.txt",
        mode: 0o644,
        size_bytes: 1175,
        sha256: "c6b6659630ca6cb837afe982ecc79511bfca878b56296d628b02eb6f18789c29",
        archive_index: 2,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/share/polkit-1/actions/org.freedesktop.NetworkManager.policy",
        mode: 0o644,
        size_bytes: 171529,
        sha256: "1bda64ee7da820662e709339eb7a62964a0982d19630fe79e33ae732c5ec1418",
        archive_index: 0,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/share/polkit-1/actions/org.freedesktop.policykit.policy",
        mode: 0o644,
        size_bytes: 5982,
        sha256: "ef8d3dbd10c0c6223239bcdab57700444e0904f6368a8df41abbbcdf11c3caad",
        archive_index: 1,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/share/polkit-1/policyconfig-1.dtd",
        mode: 0o644,
        size_bytes: 881,
        sha256: "b04b003079b9e755b980da1d5b8ba353acd27d2aa0784dc19f6293448c83bf57",
        archive_index: 1,
        role: "wifi_authorization",
    },
    RegularFileSpec {
        path: "usr/share/polkit-1/rules.d/50-default.rules",
        mode: 0o644,
        size_bytes: 326,
        sha256: "4192b104907809623aa7ca4c58e1527da19710bae6278abe96f88d9f2d6430e9",
        archive_index: 1,
        role: "wifi_authorization",
    },
];
pub const LINKS: [SymlinkSpec; 2] = [
    SymlinkSpec {
        path: "usr/lib/libduktape.so.207",
        mode: 0o777,
        linkname: "libduktape.so.207.20700",
        resolved_target: "usr/lib/libduktape.so.207.20700",
        resolved_target_sha256: "0344a47fecd61774fc02e05c65b7f34e9c05ee15ff91c9b8765fcdd15a52d616",
        archive_index: 2,
        role: "wifi_authorization",
    },
    SymlinkSpec {
        path: "usr/lib/libpolkit-gobject-1.so.0",
        mode: 0o777,
        linkname: "libpolkit-gobject-1.so.0.0.0",
        resolved_target: "usr/lib/libpolkit-gobject-1.so.0.0.0",
        resolved_target_sha256: "4ced3531c7393abfa0c90c9c439b8f4ff17981cbe337573b937c988ff38125f1",
        archive_index: 1,
        role: "wifi_authorization",
    },
];
// Non-payload hardlinks in the pinned NetworkManager archive. Never follow them.
pub(super) const MAN_PAGES: [(&str, &str); 5] = [
    (
        "usr/share/man/man1/nmtui-edit.1.gz",
        "usr/share/man/man1/nmtui-connect.1.gz",
    ),
    (
        "usr/share/man/man1/nmtui-hostname.1.gz",
        "usr/share/man/man1/nmtui-connect.1.gz",
    ),
    (
        "usr/share/man/man1/nmtui.1.gz",
        "usr/share/man/man1/nmtui-connect.1.gz",
    ),
    (
        "usr/share/man/man5/nm-settings.5.gz",
        "usr/share/man/man5/nm-settings-nmcli.5.gz",
    ),
    (
        "usr/share/man/man5/nm-system-settings.conf.5.gz",
        "usr/share/man/man5/NetworkManager.conf.5.gz",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_authority_layout_only() {
        layout().unwrap();
        assert_eq!(
            FILES.iter().map(|f| f.size_bytes).sum::<usize>(),
            PAYLOAD_BYTES
        );
        for f in FILES {
            assert!(matches!(f.mode, 0o644 | 0o755));
            assert!(!f.path.contains("pkexec") && !f.path.contains("agent"));
        }
        for link in LINKS {
            assert_eq!(format!("usr/lib/{}", link.linkname), link.resolved_target);
            assert!(FILES.iter().any(|f| f.path == link.resolved_target
                && f.archive_index == link.archive_index
                && f.sha256 == link.resolved_target_sha256));
        }
    }
}
