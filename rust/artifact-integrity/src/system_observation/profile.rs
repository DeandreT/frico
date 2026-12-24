// SPDX-License-Identifier: MIT

use std::os::unix::fs::FileExt;

use crate::digest::Sha256Digest;

use super::{Check, Status, files::Root};

pub const POLICY: &str = "steam-frame-system-observation-v1";
const CONFIG: &str = "/etc/sddm.conf";
const DROP_INS: [&str; 2] = ["/etc/sddm.conf.d", "/usr/lib/sddm/sddm.conf.d"];
const DESKTOP_DIRS: [&str; 2] = ["/usr/share/wayland-sessions", "/usr/share/xsessions"];
const MAX_TEXT: u64 = 16 * 1024;

pub struct Profile<'a> {
    config: &'a str,
    config_pin: Sha256Digest,
    desktop: &'a str,
    desktop_pin: Sha256Digest,
    pub(super) launcher: &'a str,
    pub(super) client: Option<&'a str>,
}

fn name(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with('.')
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn path(value: &str) -> bool {
    value.len() <= 240
        && value
            .strip_prefix('/')
            .is_some_and(|relative| relative.split('/').all(name))
}

fn child<'a>(leaf: &'a str, dir: &str) -> Option<&'a str> {
    leaf.strip_prefix(dir)?
        .strip_prefix('/')
        .filter(|s| name(s))
}

fn pinned<'a>(line: &'a str, role: &str) -> Option<(Sha256Digest, &'a str)> {
    let (digest, path) = line.strip_prefix(role)?.split_once(' ')?;
    Some((Sha256Digest::parse_strict(digest).ok()?, path))
}

fn binary(path: &str) -> bool {
    [
        "/usr/bin/",
        "/usr/libexec/",
        "/usr/lib/steam/",
        "/opt/steamvr/bin/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

impl<'a> Profile<'a> {
    /// Profile pins refer only to explicit, confined system files. No stock
    /// release, search path, or effective per-user configuration is inferred.
    #[must_use]
    pub fn parse(text: &'a str) -> Option<Self> {
        if text.len() > 1536 {
            return None;
        }
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != POLICY {
            return None;
        }
        let (config_pin, config) = pinned(lines.next()?, "config ")?;
        let (desktop_pin, desktop) = pinned(lines.next()?, "desktop ")?;
        let launcher = lines.next()?.strip_prefix("launcher ")?;
        let client = match lines.next()?.strip_prefix("client ")? {
            "-" => None,
            value if path(value) && binary(value) && value.ends_with("/steam") => Some(value),
            _ => return None,
        };
        if lines.next().is_some()
            || ![config, desktop, launcher].into_iter().all(path)
            || !(config == CONFIG
                || DROP_INS
                    .iter()
                    .any(|dir| child(config, dir).is_some_and(|leaf| leaf.ends_with(".conf"))))
            || !DESKTOP_DIRS
                .iter()
                .any(|dir| child(desktop, dir).is_some_and(|leaf| leaf.ends_with(".desktop")))
            || !binary(launcher)
        {
            return None;
        }
        Some(Self {
            config,
            config_pin,
            desktop,
            desktop_pin,
            launcher,
            client,
        })
    }

    pub(super) fn check_config(&self, root: &Root) -> Check<Status> {
        let config = pinned_text(root, self.config, self.config_pin)?;
        if self.config != CONFIG && root.present(CONFIG)? {
            return Err("unsupported_override");
        }
        for directory in DROP_INS {
            root.reject_other_config(directory, self.config)?;
        }
        let mut lines = directives(&config);
        if lines.next() != Some("[Autologin]") {
            return Err("unsupported_selection");
        }
        let chosen = lines
            .next()
            .and_then(|line| line.strip_prefix("Session="))
            .filter(|leaf| name(leaf))
            .ok_or("unsupported_selection")?;
        if lines.next().is_some() {
            return Err("unsupported_override");
        }
        if self.desktop.rsplit('/').next() != Some(chosen) {
            return Err("selection_mismatch");
        }
        Ok("selected")
    }

    pub(super) fn check_desktop(&self, root: &Root) -> Check<Status> {
        let (directory, leaf) = self
            .desktop
            .rsplit_once('/')
            .ok_or("unsupported_selection")?;
        for other in DESKTOP_DIRS.into_iter().filter(|dir| *dir != directory) {
            if root.present(&format!("{other}/{leaf}"))? {
                return Err("ambiguous");
            }
        }
        let desktop = pinned_text(root, self.desktop, self.desktop_pin)?;
        let mut lines = directives(&desktop);
        if lines.next() != Some("[Desktop Entry]") {
            return Err("unsupported_selection");
        }
        let (mut kind, mut label, mut exec) = (false, false, None);
        for line in lines {
            match line.split_once('=') {
                Some(("Type", "Application")) if !kind => kind = true,
                Some(("Name", value)) if !label && !value.is_empty() => label = true,
                Some(("Exec", value)) if exec.is_none() && path(value) && binary(value) => {
                    exec = Some(value);
                }
                _ => return Err("unsupported_selection"),
            }
        }
        if !kind || !label || exec.is_none() {
            return Err("unsupported_selection");
        }
        if exec != Some(self.launcher) {
            return Err("launcher_mismatch");
        }
        Ok("matches_launcher")
    }
}

fn pinned_text(root: &Root, path: &str, pin: Sha256Digest) -> Check<String> {
    root.read(path, |file, meta| {
        if meta.len() > MAX_TEXT {
            return Err("limit");
        }
        let mut data = vec![0; meta.len() as usize];
        file.read_exact_at(&mut data, 0).map_err(|_| "unreadable")?;
        if !Sha256Digest::of(&data).ct_eq(&pin) {
            return Err("pin_mismatch");
        }
        if !data
            .iter()
            .all(|byte| byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        {
            return Err("malformed");
        }
        String::from_utf8(data).map_err(|_| "malformed")
    })
}

fn directives(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';']))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn requires_system_paths_and_an_exact_profile() {
        let pin = "a".repeat(64);
        let profile = format!(
            "{POLICY}\nconfig {pin} /etc/sddm.conf\ndesktop {pin} /usr/share/wayland-sessions/fixture.desktop\nlauncher /usr/bin/steam\nclient /usr/bin/steam\n"
        );
        assert!(Profile::parse(&profile).is_some());
        for path in [
            "/home/private/steam",
            "/root/steam",
            "/var/home/test/steam",
            "/usr/bin/../../home/steam",
            "/usr/bin//steam",
            "/usr/bin/nonsteam",
        ] {
            assert!(Profile::parse(&profile.replace("/usr/bin/steam", path)).is_none());
        }
        assert!(Profile::parse(&format!("{profile}\n")).is_none());
    }

    #[test]
    fn extra_system_fragments_make_the_selection_unsupported() {
        let temp = tempfile::tempdir().unwrap();
        let sddm = temp.path().join("etc/sddm.conf.d");
        fs::create_dir_all(&sddm).unwrap();
        let config = b"[Autologin]\nSession=fixture.desktop\n";
        fs::write(sddm.join("10-fixture.conf"), config).unwrap();
        let text = format!(
            "{POLICY}\nconfig {} /etc/sddm.conf.d/10-fixture.conf\ndesktop {} /usr/share/wayland-sessions/fixture.desktop\nlauncher /usr/bin/steam\nclient /usr/bin/steam\n",
            Sha256Digest::of(config),
            "a".repeat(64),
        );
        let profile = Profile::parse(&text).unwrap();
        let root = Root::open(temp.path()).unwrap();
        assert_eq!(profile.check_config(&root), Ok("selected"));
        fs::write(sddm.join("20-other.conf"), b"# inert\n").unwrap();
        assert_eq!(profile.check_config(&root), Err("unsupported_override"));
    }
}
