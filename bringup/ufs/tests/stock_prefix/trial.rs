// SPDX-License-Identifier: MIT
//! Local fixture owner: retain both detached sources before measuring the target.
use super::*;

pub(super) struct Checkpoints {
    request: Vec<u8>,
    spec: [u8; 32],
    original: [u8; 32],
    links: [u8; 6],
    fresh: [u8; 32],
    prefixes: [[u8; 32]; 2],
    retained: Vec<(String, [u8; 32])>,
    selected: usize,
}

impl Checkpoints {
    pub(super) fn retain(dir: &Path, case: &str) -> io::Result<Self> {
        assert!(!dir.join("current").exists());
        let fresh = fs::read(dir.join("media/state.ext4"))?;
        let one = fs::read(dir.join("trial-one"))?;
        let two = fs::read(dir.join("trial-two"))?;
        let end = END as usize;
        for image in [&one, &two] {
            assert_eq!(image.len(), PREFIX as usize);
            assert_eq!(&image[end..], &fresh[end..]);
            for range in [1080..1082, 1128..1144, 1048..1052, 1028..1032, 1360..1364] {
                assert_eq!(image[range.clone()], fresh[range]);
            }
            assert!(image[..end] != fresh[..end]);
        }
        assert!(one[..end] != two[..end]);
        let original = fs::read(dir.join("preserved/userdata.img"))?;
        assert_eq!(original.len(), TOTAL as usize);
        let mut retained = Vec::new();
        for (name, prefix) in [("trial-one", &one), ("trial-two", &two)] {
            let root = format!("{name}-backup/preserved");
            let full = fs::read(dir.join(&root).join("userdata.img"))?;
            let p = PREFIX as usize;
            assert!(full[..p] == prefix[..] && full[p..] == original[p..]);
            retained.push((format!("{root}/userdata.img"), hash(&full)));
            for file in ["manifest.json", "geometry.txt"] {
                let path = format!("{root}/{file}");
                retained.push((path.clone(), hash(&fs::read(dir.join(path))?)));
            }
        }
        for path in [
            "paired",
            "images/boot.img",
            "images/recovery.img",
            "images/dtbo.img",
            "images/vbmeta.img",
            "images/installed.json",
            "images/geometry.txt",
            "preserved/geometry.txt",
            "preserved/manifest.json",
            "stage/install.plan",
        ] {
            retained.push((path.into(), hash(&fs::read(dir.join(path))?)));
        }
        assert!(fs::read(dir.join("paired"))? == fs::read(dir.join("images/boot.img"))?);
        Ok(Self {
            request: fs::read(dir.join("measure.plan"))?,
            spec: hash(&fs::read(dir.join("media/state.spec"))?),
            original: hash(&original),
            retained,
            links: LINKS,
            fresh: hash(&fresh),
            prefixes: [hash(&one), hash(&two)],
            selected: if matches!(case, "used-one" | "expired") {
                0
            } else {
                1
            },
        })
    }

    pub(super) fn verify(&self, dir: &Path, request: &[u8], original: &[u8]) -> io::Result<()> {
        assert_eq!(request, self.request);
        assert_eq!(hash(original), self.original);
        assert!(fs::read(dir.join("preserved/userdata.img"))? == original);
        assert_eq!(hash(&fs::read(dir.join("media/state.ext4"))?), self.fresh);
        for (path, pin) in &self.retained {
            assert_eq!(hash(&fs::read(dir.join(path))?), *pin, "{path}");
        }
        assert_eq!(hash(&fs::read(dir.join("media/state.spec"))?), self.spec);
        assert_eq!(
            inventory_at(dir).links.into_values().collect::<Vec<_>>(),
            self.links.map(u32::from)
        );
        for (name, pin) in ["trial-one", "trial-two"].into_iter().zip(self.prefixes) {
            assert_eq!(hash(&fs::read(dir.join(name))?), pin);
        }
        Ok(())
    }

    pub(super) fn matches(&self, current: &[u8], original: &[u8]) -> bool {
        let p = PREFIX as usize;
        hash(&current[..p]) == self.prefixes[self.selected] && current[p..] == original[p..]
    }

    pub(super) fn source(&self, fresh: bool) -> (&'static str, [u8; 32]) {
        if fresh {
            ("media/state.ext4", self.fresh)
        } else {
            // Exact-length prefix checked against its full backup at seal.
            // The bounded reader checks EOF here and on both full volumes.
            (
                ["trial-one", "trial-two"][self.selected],
                self.prefixes[self.selected],
            )
        }
    }
}

pub(super) fn rescan(dir: &Path, first: &[u8], geometry: Vec<u8>) -> io::Result<()> {
    let request = fs::read(dir.join("rescan"))?;
    assert_ne!(first[..16], request[..16]);
    assert_eq!(first[16..], request[16..]);
    let port = File::from(OwnedFd::from(UnixStream::connect(
        dir.join("prepared.sock"),
    )?));
    let initial = inventory_at(dir);
    Request::new(
        geometry,
        &request,
        &fs::read(dir.join("overlay/usr/lib/frico/ufs-recipient.der"))?,
        &initial,
    )?
    .run(
        &port,
        initial,
        || Ok(inventory_at(dir)),
        |_| panic!("rescan timeout"),
    )
    .map_err(|(_, e)| e)
}

#[test]
#[ignore = "generated used ext4 under stock boot; protected observation and bounded return"]
fn known_used_return() -> io::Result<()> {
    for case in [
        "used-one",
        "used-two",
        "original",
        "expired",
        "foreign",
        "tail",
        "boot",
        "revert",
        "interrupt",
        "reply",
    ] {
        eprintln!("used stock return: {case}");
        peer_case(case, if case == "original" { 0 } else { PREFIX }, true)?;
    }
    Ok(())
}
