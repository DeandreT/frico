// SPDX-License-Identifier: MIT
//! Only the explicitly paired, physical trial may publish the installed port.
use super::{require, state_spec};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[cfg(any(feature = "display-test", feature = "trial-stream-return"))]
compile_error!("installed-trial is a separate loader, without RAM trial features");

pub(super) fn admit(state: &str, marker: &[u8], board: &[u8]) -> io::Result<()> {
    require(
        marker == b"FRICO_INSTALLED_TRIAL_V1\n"
            && board == b"pico,phoenix\0qcom,sm8250\0"
            && state_spec::parse(state.as_bytes())?.prefix.is_some(),
        "invalid installed trial profile",
    )
}

// /ram is the admitted ext4 mount. Check while both staging paths still exist.
pub(super) fn check_backing(root: &Path, upper: &Path, home: &Path) -> io::Result<()> {
    let device = fs::metadata(root.join("ram"))?.dev();
    for path in [
        upper,
        home,
        Path::new("run/frico-home"),
        Path::new("sysroot/home"),
    ] {
        let meta = fs::symlink_metadata(root.join(path))?;
        require(
            meta.is_dir() && meta.dev() == device,
            "trial backing mismatch",
        )?;
    }
    Ok(())
}

pub(super) fn handoff(
    run: &Path,
    state: &[u8],
    supported: bool,
    bind: impl FnOnce() -> io::Result<File>,
) -> io::Result<()> {
    require(supported, "installed trial bootloader mode unavailable")?;
    // gadget() mounts configfs under /sys and binds the raw tty. Leave the
    // function bound across MS_MOVE, but close PID 1's copy before systemd
    // reopens it. There is no stream greeting, input wait or root receipt.
    drop(bind()?);
    File::options()
        .create_new(true)
        .write(true)
        .mode(0o400)
        .open(run.join("frico-state.spec"))?
        .write_all(state)?;
    eprintln!("FRICO_INSTALLED_TRIAL_V1");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn guarded_physical_pair_only() {
        let legacy = format!("{}\n{}\n", "a".repeat(32), "b".repeat(64));
        let state = format!(
            "FRICO_STATE_V2\n{legacy}8192 4096 4096\n4f936eee8955a5e746d06143545f337bdc303a4b18b48220e3934c65e0c1c019\n"
        );
        let marker = b"FRICO_INSTALLED_TRIAL_V1\n";
        let board = b"pico,phoenix\0qcom,sm8250\0";
        admit(&state, marker, board).unwrap();
        assert!(admit(&legacy, marker, board).is_err());
        assert!(admit(state.trim_end(), marker, board).is_err());
        assert!(admit(&state, b"", board).is_err());
        assert!(admit(&state, marker, b"linux,dummy-virt\0").is_err());
        assert!(admit(&state, marker, b"pico,phoenix\0").is_err());
    }

    #[test]
    fn handoff_without_stream_or_retained_descriptor() {
        let root = std::env::temp_dir().join(format!("trial-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        for path in ["ram/upper", "ram/home", "run/frico-home", "sysroot/home"] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        check_backing(&root, Path::new("ram/upper"), Path::new("ram/home")).unwrap();
        let measured = format!("ram/state-{}", "b".repeat(64));
        for child in ["upper", "home"] {
            fs::create_dir_all(root.join(&measured).join(child)).unwrap();
        }
        check_backing(
            &root,
            &Path::new(&measured).join("upper"),
            &Path::new(&measured).join("home"),
        )
        .unwrap();
        fs::remove_dir(root.join("ram/home")).unwrap();
        std::os::unix::fs::symlink("upper", root.join("ram/home")).unwrap();
        assert!(check_backing(&root, Path::new("ram/upper"), Path::new("ram/home")).is_err());
        let run = root.join("run");
        let marker = run.join("frico-state.spec");
        assert!(handoff(&run, b"", false, || panic!("bound without mode")).is_err());
        assert!(handoff(&run, b"", true, || Err(io::ErrorKind::NotFound.into())).is_err());
        assert!(!marker.exists());
        let (mut peer, tty) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        handoff(&run, b"fixture\n", true, || {
            Ok(File::from(OwnedFd::from(tty)))
        })
        .unwrap();
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
        assert_eq!(fs::metadata(&marker).unwrap().mode() & 0o777, 0o400);
        assert!(handoff(&run, b"change", true, || File::open(&marker)).is_err());
        assert_eq!(fs::read(marker).unwrap(), b"fixture\n");
        fs::remove_dir_all(root).unwrap();
    }
}
