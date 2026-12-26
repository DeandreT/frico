// SPDX-License-Identifier: MIT
//! Strict parsers and policy validation for `/board-layer-context` and `/board-index`.

use std::collections::{HashMap, HashSet};

use crate::{Check, sha256_hex};

pub(crate) const MAX_BOARD_CONTEXT_BYTES: u64 = 512;
pub(crate) const MAX_BOARD_INDEX_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const MIN_BOARD_IMAGE_BYTES: u64 = 4096;
pub(crate) const MAX_BOARD_IMAGE_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_BOARD_ENTRIES: usize = 4096;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) const CONTEXT_HEADER: &str = "frico-board-layer-compose-v1";
const INDEX_HEADER: &str = "frico-board-layer-index-v1";

const AUDIO_OPTIN_DIR: &str = "usr/lib/overpressure-spa-0.2";
const AUDIO_OPTIN_PLUGIN: &str = "usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so";
const AUDIO_DROPIN_NAME: &str = "52-pico4-overpressure-spa-alsa.conf";
const MANAGER_DEVICES_DIR: &str = "usr/share/steamos-manager/devices";
const MANAGER_PROFILE: &str = "usr/share/steamos-manager/devices/pico-phoenix.toml";
const STANDALONE_UNIT: &str = "usr/lib/systemd/user/frico-pico4-monado.service";
const STANDALONE_HELPER: &str = "usr/libexec/frico/pico4-monado-standalone";
const IDENTITY_CLIENT: &str = "usr/libexec/frico/pico4-xr-identity";
const WIFI_DROPIN: &str = "etc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf";
const UDEV_RULES_DIR: &str = "etc/udev/rules.d";
const CAMERA_GUARD: &str = "etc/udev/rules.d/60-persistent-v4l.rules";
const CAMERA_GUARD_SHA256: &str =
    "c8eff56c71f68fce30eff72038cdecc49e52e416ffc357284ea29698ccae3a46";

const FORBIDDEN_BOARD_PREFIXES: &[&str] = &[
    "usr/lib/systemd/system",
    "etc/systemd/system",
    "usr/lib/systemd/system-preset",
    "etc/systemd/system-preset",
    "usr/lib/systemd/user-preset",
    "etc/systemd/user-preset",
    "usr/lib/systemd/system-sleep",
    "usr/lib/systemd/logind.conf.d",
    "etc/systemd/logind.conf.d",
    "usr/share/libalpm/hooks",
    "etc/pam.d",
    "usr/lib/pam.d",
    "etc/ssh",
    "etc/sudoers",
    "etc/sudoers.d",
    "usr/lib/sysusers.d",
    "etc/sysusers.d",
    "usr/share/polkit-1",
    "etc/polkit-1",
    "usr/bin/steamos-polkit-helpers",
    "usr/lib/udev/rules.d",
    "usr/local/lib/udev/rules.d",
    "etc/NetworkManager/system-connections",
    "etc/wpa_supplicant",
    "usr/lib/firmware",
    "usr/lib/pico4-stock-slam",
    "usr/lib/overpressure",
    "usr/libexec/overpressure",
    "etc/sysctl.d",
    "usr/lib/sysctl.d",
    "etc/systemd/coredump.conf.d",
    "usr/lib/systemd/user/steam.service.d",
    "usr/lib/systemd/user/steamvr.service.d",
    "etc/systemd/user/steamvr.service.d",
    "usr/lib/systemd/user/pipewire.service.d",
    "usr/lib/systemd/user/wireplumber.service.d",
    "usr/lib/systemd/user/wireplumber@.service.d",
    "etc/environment.d",
    "etc/shadow",
    "etc/shadow-",
    "etc/passwd",
    "etc/gshadow",
    "etc/group",
    "usr/lib/spa-0.2",
    "usr/share/pipewire/pipewire.conf",
    "usr/share/wireplumber/wireplumber.conf",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AudioUnit {
    Pipewire,
    Wireplumber,
    WireplumberTemplate,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BoardFeatures {
    pub audio: bool,
    pub manager: bool,
    pub standalone: bool,
    pub wifi: bool,
}

impl BoardFeatures {
    pub(crate) fn canonical_string(self) -> String {
        let mut parts = Vec::with_capacity(4);
        if self.audio {
            parts.push("audio");
        }
        if self.manager {
            parts.push("manager");
        }
        if self.standalone {
            parts.push("standalone");
        }
        if self.wifi {
            parts.push("wifi");
        }
        if parts.is_empty() {
            "none".to_owned()
        } else {
            parts.join(",")
        }
    }

    pub(crate) fn parse(value: &str) -> Check<Self> {
        if value == "none" {
            return Ok(Self::default());
        }
        let mut features = Self::default();
        for token in value.split(',') {
            match token {
                "audio" if !features.audio => features.audio = true,
                "manager" if !features.manager => features.manager = true,
                "standalone" if !features.standalone => features.standalone = true,
                "wifi" if !features.wifi => features.wifi = true,
                _ => return Err("board_index"),
            }
        }
        if features.canonical_string() != value {
            return Err("board_index");
        }
        Ok(features)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BoardContext<'a> {
    pub nonce: &'a str,
    pub subvolid: u64,
    pub volume_sha256: &'a str,
    pub board_image_bytes: u64,
    pub board_image_sha256: &'a str,
    pub board_index_sha256: &'a str,
}

fn parse_canonical_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = raw.parse::<u64>().ok()?;
    if val.to_string() != raw {
        return None;
    }
    Some(val)
}

impl<'a> BoardContext<'a> {
    pub(crate) fn parse(
        bytes: &'a [u8],
        expected_nonce: &str,
        expected_subvolid: u64,
    ) -> Check<Self> {
        if bytes.len() as u64 > MAX_BOARD_CONTEXT_BYTES {
            return Err("setup");
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "setup")?;
        if text.contains('\r') {
            return Err("setup");
        }
        let body = text.strip_suffix('\n').ok_or("setup")?;
        let lines: [&str; 7] = body
            .split('\n')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| "setup")?;
        if lines[0] != CONTEXT_HEADER {
            return Err("setup");
        }
        let nonce = lines[1].strip_prefix("nonce=").ok_or("setup")?;
        if !crate::is_hex(nonce, 32) || nonce != expected_nonce {
            return Err("setup");
        }
        let subvol_raw = lines[2].strip_prefix("subvolid=").ok_or("setup")?;
        let subvolid = parse_canonical_u64(subvol_raw).ok_or("setup")?;
        if subvolid != expected_subvolid {
            return Err("setup");
        }
        let volume_sha256 = lines[3].strip_prefix("volume_sha256=").ok_or("setup")?;
        if !crate::is_hex(volume_sha256, 64) {
            return Err("setup");
        }
        let size_raw = lines[4].strip_prefix("board_image_bytes=").ok_or("setup")?;
        let board_image_bytes = parse_canonical_u64(size_raw).ok_or("board_size")?;
        if !(MIN_BOARD_IMAGE_BYTES..=MAX_BOARD_IMAGE_BYTES).contains(&board_image_bytes)
            || board_image_bytes % 4096 != 0
        {
            return Err("board_size");
        }
        let board_image_sha256 = lines[5]
            .strip_prefix("board_image_sha256=")
            .ok_or("setup")?;
        if !crate::is_hex(board_image_sha256, 64) {
            return Err("setup");
        }
        let board_index_sha256 = lines[6]
            .strip_prefix("board_index_sha256=")
            .ok_or("setup")?;
        if !crate::is_hex(board_index_sha256, 64) {
            return Err("setup");
        }
        Ok(Self {
            nonce,
            subvolid,
            volume_sha256,
            board_image_bytes,
            board_image_sha256,
            board_index_sha256,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Dir,
    File,
    Symlink,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BoardEntry<'a> {
    pub kind: Kind,
    pub mode: u32,
    pub size: u64,
    pub expected: &'a str,
    pub relative: &'a str,
}

pub(crate) struct BoardIndex<'a> {
    features: BoardFeatures,
    audio_units: Vec<AudioUnit>,
    entries: Vec<BoardEntry<'a>>,
    by_path: HashMap<&'a str, usize>,
}

fn has_control(value: &str) -> bool {
    value.bytes().any(|b| b.is_ascii_control())
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn validate_confined_symlink(link_rel: &str, target: &str) -> Check<()> {
    if target.is_empty() || target.len() > 4095 || has_control(target) {
        return Err("board_index");
    }
    let mut stack: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        match link_rel.rsplit_once('/') {
            Some((parent, _)) => parent.split('/').collect(),
            None => Vec::new(),
        }
    };
    let raw = target.trim_start_matches('/');
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if stack.pop().is_none() {
                return Err("board_index");
            }
            continue;
        }
        stack.push(part);
    }
    let Some(&first) = stack.first() else {
        return Err("board_index");
    };
    if matches!(first, "dev" | "proc" | "sys" | "home" | "root") {
        return Err("board_index");
    }
    Ok(())
}

fn is_forbidden_board_path(entry: &BoardEntry<'_>, features: BoardFeatures) -> bool {
    let rel = entry.relative;
    let kind = entry.kind;
    if path_matches_prefix(rel, UDEV_RULES_DIR) {
        // The stock tracking-camera override is comment-only. The mounted tree
        // must independently match the pinned row, like every other board entry.
        return !matches!(
            (rel, kind, entry.mode, entry.size, entry.expected),
            (UDEV_RULES_DIR, Kind::Dir, 0o755, 0, "-")
                | (CAMERA_GUARD, Kind::File, 0o644, 235, CAMERA_GUARD_SHA256)
        );
    }
    if FORBIDDEN_BOARD_PREFIXES
        .iter()
        .any(|prefix| path_matches_prefix(rel, prefix))
    {
        return true;
    }
    if (path_matches_prefix(rel, "etc/systemd") || path_matches_prefix(rel, "usr/lib/systemd"))
        && rel
            .split('/')
            .any(|seg| seg.ends_with(".wants") || seg.ends_with(".requires"))
    {
        return true;
    }
    if kind != Kind::Dir {
        for base in ["etc/systemd/user/", "usr/lib/systemd/user/"] {
            if let Some(leaf) = rel.strip_prefix(base)
                && !leaf.contains('/')
                && [".service", ".socket", ".timer", ".target", ".path"]
                    .iter()
                    .any(|ext| leaf.ends_with(ext))
                && !(features.standalone && kind == Kind::File && rel == STANDALONE_UNIT)
            {
                return true;
            }
        }
    }
    false
}

impl<'a> BoardIndex<'a> {
    pub(crate) fn parse(bytes: &'a [u8], expected_sha256: &str) -> Check<Self> {
        if bytes.len() as u64 > MAX_BOARD_INDEX_BYTES
            || !crate::is_hex(expected_sha256, 64)
            || sha256_hex(bytes) != expected_sha256
        {
            return Err("board_index");
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "board_index")?;
        if text.contains('\r') {
            return Err("board_index");
        }
        let body = text.strip_suffix('\n').ok_or("board_index")?;
        let mut lines = body.split('\n');
        if lines.next() != Some(INDEX_HEADER) {
            return Err("board_index");
        }
        let feat_raw = lines
            .next()
            .and_then(|l| l.strip_prefix("features="))
            .ok_or("board_index")?;
        let features = BoardFeatures::parse(feat_raw)?;

        let units_raw = lines
            .next()
            .and_then(|l| l.strip_prefix("audio_units="))
            .ok_or("board_index")?;
        let audio_units = match (features.audio, units_raw) {
            (false, "none") => Vec::new(),
            (true, "pipewire.service,wireplumber.service") => {
                vec![AudioUnit::Pipewire, AudioUnit::Wireplumber]
            }
            (true, "pipewire.service,wireplumber.service,wireplumber@.service") => vec![
                AudioUnit::Pipewire,
                AudioUnit::Wireplumber,
                AudioUnit::WireplumberTemplate,
            ],
            _ => return Err("board_index"),
        };

        let mut entries = Vec::new();
        let mut by_path: HashMap<&'a str, usize> = HashMap::new();
        let mut directories: HashSet<&'a str> = HashSet::new();
        let mut seen_leaf = false;
        let mut prev_dir: Option<&'a str> = None;
        let mut prev_leaf: Option<&'a str> = None;

        for row in lines {
            if entries.len() >= MAX_BOARD_ENTRIES {
                return Err("board_index");
            }
            let cols: [&str; 6] = row
                .split('\t')
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| "board_index")?;
            let [kind_str, mode_str, owner_str, size_str, expected, relative] = cols;
            if owner_str != "0:0"
                || mode_str.len() != 4
                || !mode_str.bytes().all(|b| (b'0'..=b'7').contains(&b))
            {
                return Err("board_index");
            }
            let mode = u32::from_str_radix(mode_str, 8).map_err(|_| "board_index")?;
            if mode > 0o0777 {
                return Err("board_index");
            }
            let size = parse_canonical_u64(size_str).ok_or("board_index")?;
            if relative.is_empty()
                || relative.len() > 4095
                || relative.starts_with('-')
                || relative.contains('\\')
                || has_control(relative)
                || relative
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                return Err("board_index");
            }
            let top = relative.split('/').next().unwrap_or("");
            if top != "etc" && top != "usr" {
                return Err("board_index");
            }
            let kind = match kind_str {
                "dir" if expected == "-" && size == 0 => Kind::Dir,
                "file" if crate::is_hex(expected, 64) && size <= MAX_FILE_BYTES => Kind::File,
                "symlink" if mode == 0o0777 && size == 0 => {
                    validate_confined_symlink(relative, expected)?;
                    Kind::Symlink
                }
                _ => return Err("board_index"),
            };
            let entry = BoardEntry {
                kind,
                mode,
                size,
                expected,
                relative,
            };
            if is_forbidden_board_path(&entry, features) || by_path.contains_key(relative) {
                return Err("board_index");
            }
            let parent = relative.rsplit_once('/').map(|(p, _)| p);
            match kind {
                Kind::Dir => {
                    if seen_leaf {
                        return Err("board_index");
                    }
                    if let Some(prev) = prev_dir
                        && prev.as_bytes() >= relative.as_bytes()
                    {
                        return Err("board_index");
                    }
                    if let Some(parent_path) = parent
                        && !directories.contains(parent_path)
                    {
                        return Err("board_index");
                    }
                    directories.insert(relative);
                    prev_dir = Some(relative);
                }
                Kind::File | Kind::Symlink => {
                    seen_leaf = true;
                    if let Some(prev) = prev_leaf
                        && prev.as_bytes() >= relative.as_bytes()
                    {
                        return Err("board_index");
                    }
                    let parent_path = parent.ok_or("board_index")?;
                    if !directories.contains(parent_path) {
                        return Err("board_index");
                    }
                    prev_leaf = Some(relative);
                }
            }
            let idx = entries.len();
            by_path.insert(relative, idx);
            entries.push(entry);
        }
        if !seen_leaf {
            return Err("board_index");
        }
        let index = Self {
            features,
            audio_units,
            entries,
            by_path,
        };
        index.validate_feature_consistency()?;
        Ok(index)
    }

    fn has_regular_file(&self, rel: &str) -> bool {
        self.by_path
            .get(rel)
            .is_some_and(|&i| self.entries[i].kind == Kind::File)
    }

    fn validate_feature_consistency(&self) -> Check<()> {
        let f = self.features;

        if f.audio {
            if !self.has_regular_file(AUDIO_OPTIN_PLUGIN) {
                return Err("board_index");
            }
            let allowed_dropins: HashSet<&str> = self
                .audio_units
                .iter()
                .map(|u| u.dropin_relpath())
                .collect();
            let allowed_dropin_dirs: HashSet<&str> = allowed_dropins
                .iter()
                .filter_map(|p| p.rsplit_once('/').map(|(d, _)| d))
                .collect();
            for rel in &allowed_dropins {
                if !self.has_regular_file(rel) {
                    return Err("board_index");
                }
            }
            for entry in &self.entries {
                if entry.relative.ends_with(AUDIO_DROPIN_NAME)
                    && !allowed_dropins.contains(entry.relative)
                {
                    return Err("board_index");
                }
                for dir in [
                    "etc/systemd/user/pipewire.service.d",
                    "etc/systemd/user/wireplumber.service.d",
                    "etc/systemd/user/wireplumber@.service.d",
                ] {
                    if path_matches_prefix(entry.relative, dir)
                        && !allowed_dropin_dirs.contains(dir)
                    {
                        return Err("board_index");
                    }
                    if entry.kind != Kind::Dir
                        && entry
                            .relative
                            .strip_prefix(dir)
                            .is_some_and(|r| r.starts_with('/'))
                        && !allowed_dropins.contains(entry.relative)
                    {
                        return Err("board_index");
                    }
                }
            }
        } else {
            for entry in &self.entries {
                if path_matches_prefix(entry.relative, AUDIO_OPTIN_DIR)
                    || entry.relative.ends_with(AUDIO_DROPIN_NAME)
                    || path_matches_prefix(entry.relative, "etc/systemd/user/pipewire.service.d")
                    || path_matches_prefix(entry.relative, "etc/systemd/user/wireplumber.service.d")
                    || path_matches_prefix(
                        entry.relative,
                        "etc/systemd/user/wireplumber@.service.d",
                    )
                {
                    return Err("board_index");
                }
            }
        }

        if f.manager {
            if !self.has_regular_file(MANAGER_PROFILE) {
                return Err("board_index");
            }
            for entry in &self.entries {
                if entry.kind != Kind::Dir
                    && path_matches_prefix(entry.relative, MANAGER_DEVICES_DIR)
                    && entry.relative != MANAGER_PROFILE
                {
                    return Err("board_index");
                }
            }
        } else if self
            .entries
            .iter()
            .any(|e| path_matches_prefix(e.relative, MANAGER_DEVICES_DIR))
        {
            return Err("board_index");
        }

        if f.standalone {
            if !self.has_regular_file(STANDALONE_UNIT)
                || !self.has_regular_file(STANDALONE_HELPER)
                || !self.has_regular_file(IDENTITY_CLIENT)
            {
                return Err("board_index");
            }
        } else if self.by_path.contains_key(STANDALONE_UNIT)
            || self.by_path.contains_key(STANDALONE_HELPER)
            || self.by_path.contains_key(IDENTITY_CLIENT)
        {
            return Err("board_index");
        }

        if f.wifi {
            if !self.has_regular_file(WIFI_DROPIN) {
                return Err("board_index");
            }
        } else if self.by_path.contains_key(WIFI_DROPIN) {
            return Err("board_index");
        }

        Ok(())
    }

    pub(crate) fn features(&self) -> BoardFeatures {
        self.features
    }

    pub(crate) fn audio_units(&self) -> &[AudioUnit] {
        &self.audio_units
    }

    pub(crate) fn entries(&self) -> &[BoardEntry<'a>] {
        &self.entries
    }

    pub(crate) fn get(&self, rel: &str) -> Option<&BoardEntry<'a>> {
        self.by_path.get(rel).map(|&idx| &self.entries[idx])
    }
}

#[cfg(test)]
pub(crate) fn build_index_bytes(features: &str, audio_units: &str, rows: &[String]) -> Vec<u8> {
    let mut out = format!("{INDEX_HEADER}\nfeatures={features}\naudio_units={audio_units}\n");
    for row in rows {
        out.push_str(row);
        out.push('\n');
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udev_rules_accept_only_the_pinned_camera_guard() {
        let dir = format!("dir\t0755\t0:0\t0\t-\t{UDEV_RULES_DIR}");
        let guard = format!("file\t0644\t0:0\t235\t{CAMERA_GUARD_SHA256}\t{CAMERA_GUARD}");
        let parse = |dir: &str, leaf: &str, extra: &[String]| {
            let mut rows = vec![
                "dir\t0755\t0:0\t0\t-\tetc".into(),
                "dir\t0755\t0:0\t0\t-\tetc/udev".into(),
                dir.into(),
                leaf.into(),
            ];
            rows.extend_from_slice(extra);
            let bytes = build_index_bytes("none", "none", &rows);
            BoardIndex::parse(&bytes, &sha256_hex(&bytes)).map(|_| ())
        };
        assert_eq!(parse(&dir, &guard, &[]), Ok(()));
        assert_eq!(
            parse(&dir.replace("0755", "0775"), &guard, &[]),
            Err("board_index")
        );
        assert_eq!(
            parse(&dir.replace("0:0", "0:1000"), &guard, &[]),
            Err("board_index")
        );
        for leaf in [
            guard.replace("0644", "0666"),
            guard.replace("0:0", "1000:1000"),
            guard.replace("235", "234"),
            guard.replace(CAMERA_GUARD_SHA256, &"0".repeat(64)),
            guard.replace("60-persistent-v4l.rules", "99-permissions.rules"),
            format!("symlink\t0777\t0:0\t0\telsewhere.rules\t{CAMERA_GUARD}"),
            format!("symlink\t0777\t0:0\t0\t/dev/null\t{CAMERA_GUARD}"),
        ] {
            assert_eq!(parse(&dir, &leaf, &[]), Err("board_index"), "{leaf}");
        }
        let extra = guard.replace("60-persistent-v4l.rules", "99-permissions.rules");
        assert_eq!(parse(&dir, &guard, &[extra]), Err("board_index"));
    }

    #[test]
    fn context_parser_enforces_schema_bounds_alignment_and_option_binding() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let h1 = "1".repeat(64);
        let h2 = "2".repeat(64);
        let h3 = "3".repeat(64);
        let raw = format!(
            "{CONTEXT_HEADER}\nnonce={nonce}\nsubvolid=256\nvolume_sha256={h1}\nboard_image_bytes=4194304\nboard_image_sha256={h2}\nboard_index_sha256={h3}\n"
        );
        let ctx = BoardContext::parse(raw.as_bytes(), nonce, 256).unwrap();
        assert_eq!(ctx.board_image_bytes, 4_194_304);
        assert_eq!(ctx.volume_sha256, h1);
        assert_eq!(ctx.board_image_sha256, h2);
        assert_eq!(ctx.board_index_sha256, h3);

        assert_eq!(
            BoardContext::parse(raw.as_bytes(), "ffffffffffffffffffffffffffffffff", 256),
            Err("setup")
        );
        assert_eq!(BoardContext::parse(raw.as_bytes(), nonce, 5), Err("setup"));

        for bad_size in ["0", "4095", "4097", "134217732", "04096"] {
            let bad = raw.replace("4194304", bad_size);
            assert_eq!(
                BoardContext::parse(bad.as_bytes(), nonce, 256),
                Err("board_size"),
                "{bad_size}"
            );
        }
        assert_eq!(
            BoardContext::parse(raw.trim_end_matches('\n').as_bytes(), nonce, 256),
            Err("setup")
        );
        assert_eq!(
            BoardContext::parse(raw.replace(&h2, &"A".repeat(64)).as_bytes(), nonce, 256),
            Err("setup")
        );
    }

    #[test]
    fn board_index_parser_validates_hash_order_bounds_features_and_forbidden_paths() {
        let data = b"pico4-board-file\n";
        let sha = sha256_hex(data);
        let base_rows = vec![
            "dir\t0755\t0:0\t0\t-\tetc".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/lib".to_owned(),
            "symlink\t0777\t0:0\t0\tlibpico.so.1\tusr/lib/libpico.so".to_owned(),
            format!(
                "file\t0644\t0:0\t{}\t{sha}\tusr/lib/libpico.so.1",
                data.len()
            ),
        ];
        let raw = build_index_bytes("none", "none", &base_rows);
        let raw_sha = sha256_hex(&raw);
        let idx = BoardIndex::parse(&raw, &raw_sha).unwrap();
        assert_eq!(idx.features(), BoardFeatures::default());
        assert!(idx.audio_units().is_empty());

        assert_eq!(
            BoardIndex::parse(&raw, &"0".repeat(64)).err(),
            Some("board_index")
        );

        let full_rows = vec![
            "dir\t0755\t0:0\t0\t-\tetc".to_owned(),
            "dir\t0755\t0:0\t0\t-\tetc/NetworkManager".to_owned(),
            "dir\t0755\t0:0\t0\t-\tetc/NetworkManager/conf.d".to_owned(),
            "dir\t0755\t0:0\t0\t-\tetc/systemd".to_owned(),
            "dir\t0755\t0:0\t0\t-\tetc/systemd/user".to_owned(),
            "dir\t0755\t0:0\t0\t-\tetc/systemd/user/pipewire.service.d".to_owned(),
            "dir\t0755\t0:0\t0\t-\tetc/systemd/user/wireplumber.service.d".to_owned(),
            "dir\t0755\t0:0\t0\t-\tetc/systemd/user/wireplumber@.service.d".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/lib".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/lib/overpressure-spa-0.2".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/lib/overpressure-spa-0.2/alsa".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/lib/systemd".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/lib/systemd/user".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/libexec".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/libexec/frico".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/share".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/share/steamos-manager".to_owned(),
            "dir\t0755\t0:0\t0\t-\tusr/share/steamos-manager/devices".to_owned(),
            format!(
                "file\t0644\t0:0\t1\t{sha}\tetc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf"
            ),
            format!(
                "file\t0644\t0:0\t1\t{sha}\tetc/systemd/user/pipewire.service.d/52-pico4-overpressure-spa-alsa.conf"
            ),
            format!(
                "file\t0644\t0:0\t1\t{sha}\tetc/systemd/user/wireplumber.service.d/52-pico4-overpressure-spa-alsa.conf"
            ),
            format!(
                "file\t0644\t0:0\t1\t{sha}\tetc/systemd/user/wireplumber@.service.d/52-pico4-overpressure-spa-alsa.conf"
            ),
            format!("file\t0755\t0:0\t64\t{sha}\tusr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so"),
            format!("file\t0644\t0:0\t1\t{sha}\tusr/lib/systemd/user/frico-pico4-monado.service"),
            format!("file\t0755\t0:0\t64\t{sha}\tusr/libexec/frico/pico4-monado-standalone"),
            format!("file\t0755\t0:0\t64\t{sha}\tusr/libexec/frico/pico4-xr-identity"),
            format!(
                "file\t0644\t0:0\t1\t{sha}\tusr/share/steamos-manager/devices/pico-phoenix.toml"
            ),
        ];
        let full_raw = build_index_bytes(
            "audio,manager,standalone,wifi",
            "pipewire.service,wireplumber.service,wireplumber@.service",
            &full_rows,
        );
        let full = BoardIndex::parse(&full_raw, &sha256_hex(&full_raw)).unwrap();
        assert_eq!(full.audio_units().len(), 3);

        for (feat, units) in [
            (
                "wifi,audio,manager,standalone",
                "pipewire.service,wireplumber.service,wireplumber@.service",
            ),
            (
                "audio,manager,standalone",
                "pipewire.service,wireplumber.service,wireplumber@.service",
            ),
            (
                "audio,manager,standalone,wifi",
                "pipewire.service,wireplumber.service",
            ),
            ("none", "none"),
        ] {
            let bad = build_index_bytes(feat, units, &full_rows);
            assert_eq!(
                BoardIndex::parse(&bad, &sha256_hex(&bad)).err(),
                Some("board_index")
            );
        }

        for bad_rows in [
            vec![
                "dir\t0755\t0:0\t0\t-\tusr".into(),
                format!("file\t4755\t0:0\t1\t{sha}\tusr/a"),
            ],
            vec![
                "dir\t755\t0:0\t0\t-\tusr".into(),
                format!("file\t0644\t0:0\t1\t{sha}\tusr/a"),
            ],
            vec![
                "dir\t0755\t0:0\t0\t-\tusr".into(),
                format!("file\t0644\t1000:1000\t1\t{sha}\tusr/a"),
            ],
            vec![
                "dir\t0755\t0:0\t0\t-\tusr".into(),
                format!("file\t0644\t0:0\t1\t{sha}\tusr/a"),
                "dir\t0755\t0:0\t0\t-\tetc".into(),
            ],
            vec![
                "dir\t0755\t0:0\t0\t-\tusr".into(),
                format!("file\t0644\t0:0\t1\t{sha}\tusr/b"),
                format!("file\t0644\t0:0\t1\t{sha}\tusr/a"),
            ],
            vec![
                "dir\t0755\t0:0\t0\t-\tvar".into(),
                format!("file\t0644\t0:0\t1\t{sha}\tvar/x"),
            ],
            vec![
                "dir\t0755\t0:0\t0\t-\tusr".into(),
                "symlink\t0777\t0:0\t0\t../../etc/shadow\tusr/link".into(),
            ],
            vec![
                "dir\t0755\t0:0\t0\t-\tusr".into(),
                "symlink\t0777\t0:0\t0\t/dev/null\tusr/mask".into(),
            ],
            vec![
                "dir\t0755\t0:0\t0\t-\tetc".into(),
                "dir\t0755\t0:0\t0\t-\tetc/systemd".into(),
                "dir\t0755\t0:0\t0\t-\tetc/systemd/system".into(),
                format!("file\t0644\t0:0\t1\t{sha}\tetc/systemd/system/evil.service"),
            ],
            vec![
                "dir\t0755\t0:0\t0\t-\tetc".into(),
                "dir\t0755\t0:0\t0\t-\tetc/systemd".into(),
                "dir\t0755\t0:0\t0\t-\tetc/systemd/user".into(),
                "dir\t0755\t0:0\t0\t-\tetc/systemd/user/default.target.wants".into(),
                "symlink\t0777\t0:0\t0\t/usr/lib/systemd/user/a.service\tetc/systemd/user/default.target.wants/a.service".into(),
            ],
        ] {
            let bad = build_index_bytes("none", "none", &bad_rows);
            assert_eq!(
                BoardIndex::parse(&bad, &sha256_hex(&bad)).err(),
                Some("board_index"),
                "expected refusal for {bad_rows:?}"
            );
        }
    }

    #[test]
    fn board_index_accepts_all_16_feature_combinations_and_enforces_entry_and_file_bounds() {
        let sha = "b".repeat(64);
        for mask in 0u8..16 {
            let features = BoardFeatures {
                audio: (mask & 1) != 0,
                manager: (mask & 2) != 0,
                standalone: (mask & 4) != 0,
                wifi: (mask & 8) != 0,
            };
            let mut dirs: Vec<&str> = vec!["usr", "usr/share", "usr/share/frico"];
            let mut leaves: Vec<String> = vec![format!(
                "file\t0644\t0:0\t12\t{sha}\tusr/share/frico/pico4-target-manifest.json"
            )];
            let audio_units = if features.audio {
                dirs.extend([
                    "etc",
                    "etc/systemd",
                    "etc/systemd/user",
                    "etc/systemd/user/pipewire.service.d",
                    "etc/systemd/user/wireplumber.service.d",
                    "usr/lib",
                    "usr/lib/overpressure-spa-0.2",
                    "usr/lib/overpressure-spa-0.2/alsa",
                ]);
                leaves.push(format!(
                    "file\t0644\t0:0\t1\t{sha}\tetc/systemd/user/pipewire.service.d/52-pico4-overpressure-spa-alsa.conf"
                ));
                leaves.push(format!(
                    "file\t0644\t0:0\t1\t{sha}\tetc/systemd/user/wireplumber.service.d/52-pico4-overpressure-spa-alsa.conf"
                ));
                leaves.push(format!(
                    "file\t0755\t0:0\t64\t{sha}\tusr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so"
                ));
                "pipewire.service,wireplumber.service"
            } else {
                "none"
            };
            if features.manager {
                dirs.extend([
                    "usr/share/steamos-manager",
                    "usr/share/steamos-manager/devices",
                ]);
                leaves.push(format!(
                    "file\t0644\t0:0\t1\t{sha}\tusr/share/steamos-manager/devices/pico-phoenix.toml"
                ));
            }
            if features.standalone {
                dirs.extend([
                    "usr/lib",
                    "usr/lib/systemd",
                    "usr/lib/systemd/user",
                    "usr/libexec",
                    "usr/libexec/frico",
                ]);
                leaves.push(format!(
                    "file\t0644\t0:0\t1\t{sha}\tusr/lib/systemd/user/frico-pico4-monado.service"
                ));
                leaves.push(format!(
                    "file\t0755\t0:0\t64\t{sha}\tusr/libexec/frico/pico4-monado-standalone"
                ));
                leaves.push(format!("file\t0755\t0:0\t64\t{sha}\t{IDENTITY_CLIENT}"));
            }
            if features.wifi {
                dirs.extend(["etc", "etc/NetworkManager", "etc/NetworkManager/conf.d"]);
                leaves.push(format!(
                    "file\t0644\t0:0\t1\t{sha}\tetc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf"
                ));
            }
            dirs.sort_unstable();
            dirs.dedup();
            leaves.sort_by(|a, b| a.rsplit('\t').next().cmp(&b.rsplit('\t').next()));
            let mut rows: Vec<String> = dirs
                .into_iter()
                .map(|d| format!("dir\t0755\t0:0\t0\t-\t{d}"))
                .collect();
            rows.extend(leaves);
            let raw = build_index_bytes(&features.canonical_string(), audio_units, &rows);
            let parsed = BoardIndex::parse(&raw, &sha256_hex(&raw)).unwrap();
            assert_eq!(parsed.features(), features);
        }

        // Exact 64 MiB file allowed; 64 MiB + 1 refused.
        let max_ok = build_index_bytes(
            "none",
            "none",
            &[
                "dir\t0755\t0:0\t0\t-\tusr".into(),
                format!("file\t0644\t0:0\t{MAX_FILE_BYTES}\t{sha}\tusr/big"),
            ],
        );
        assert!(BoardIndex::parse(&max_ok, &sha256_hex(&max_ok)).is_ok());
        let too_big = build_index_bytes(
            "none",
            "none",
            &[
                "dir\t0755\t0:0\t0\t-\tusr".into(),
                format!("file\t0644\t0:0\t{}\t{sha}\tusr/big", MAX_FILE_BYTES + 1),
            ],
        );
        assert_eq!(
            BoardIndex::parse(&too_big, &sha256_hex(&too_big)).err(),
            Some("board_index")
        );

        // Exact 4096 rows allowed; 4097 rows refused.
        let mut max_rows = Vec::with_capacity(MAX_BOARD_ENTRIES + 1);
        max_rows.push("dir\t0755\t0:0\t0\t-\tusr".to_owned());
        for i in 0..(MAX_BOARD_ENTRIES - 1) {
            max_rows.push(format!("file\t0644\t0:0\t0\t{sha}\tusr/f{i:04}"));
        }
        let ok_4096 = build_index_bytes("none", "none", &max_rows);
        assert!(BoardIndex::parse(&ok_4096, &sha256_hex(&ok_4096)).is_ok());
        max_rows.push(format!("file\t0644\t0:0\t0\t{sha}\tusr/f9999"));
        let bad_4097 = build_index_bytes("none", "none", &max_rows);
        assert_eq!(
            BoardIndex::parse(&bad_4097, &sha256_hex(&bad_4097)).err(),
            Some("board_index")
        );
    }
}
