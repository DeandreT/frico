// SPDX-License-Identifier: MIT
//! One isolated RAM boot. The parent owns the hard deadline and the output pipe.
mod board;
mod wsi;

use ash::vk;
use std::{io::Write, process::ExitCode, time::Duration};

#[derive(Debug, PartialEq, Clone, Copy)]
enum Fault {
    Gate,
    Hardware,
    Access,
    Busy,
    Unsupported,
    Vulkan(vk::Result),
    Kms,
    Cleanup,
    Io,
}
type Result<T> = std::result::Result<T, Fault>;
impl From<vk::Result> for Fault {
    fn from(v: vk::Result) -> Self {
        Self::Vulkan(v)
    }
}
impl From<std::io::Error> for Fault {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

#[derive(Default)]
struct Evidence {
    stage: u8,
    hz: u8,
    ack: u8,
    kms: u8,
    release: u8,
    legacy: u8,
}

impl Evidence {
    fn line(&self, error: Option<Fault>) -> String {
        use Fault::*;
        let reason = match error {
            None if self.stage == 10 => 1,
            None => 0,
            Some(Gate) => 2,
            Some(Hardware) => 3,
            Some(Access) => 4,
            Some(Busy) => 5,
            Some(Unsupported) => 6,
            Some(Vulkan(vk::Result::TIMEOUT | vk::Result::NOT_READY)) => 8,
            Some(Vulkan(_)) => 7,
            Some(Kms) => 9,
            Some(Cleanup) => 10,
            Some(Io) => 11,
        };
        let code = match error {
            Some(Vulkan(v)) => v.as_raw().to_string(),
            _ => "?".into(),
        };
        format!(
            "FRICO_PRESENT_V2 {} {reason} {code} {} {} {} {} {}\n",
            self.stage, self.hz, self.ack, self.kms, self.release, self.legacy
        )
    }
    fn emit(&self, error: Option<Fault>) -> Result<()> {
        let mut out = std::io::stdout().lock();
        out.write_all(self.line(error).as_bytes())?;
        Ok(out.flush()?)
    }
    fn step(&mut self, stage: u8) -> Result<()> {
        self.stage = stage;
        self.emit(None)
    }

    // Keep the first failed stage even if cleanup itself fails.
    fn finish(&mut self, work: Result<()>, release: Result<()>) -> Result<()> {
        self.release = if release.is_ok() { 2 } else { 3 };
        work?;
        self.stage = 9;
        release?;
        if (self.hz, self.ack, self.kms) != (90, 3, 1) || !matches!(self.legacy, 1 | 2) {
            return Err(Fault::Cleanup);
        }
        Ok(())
    }
}

fn present(
    e: &mut Evidence,
    mut frame: impl FnMut(u64) -> Result<()>,
    active: impl Fn() -> (u8, u8),
    hold: impl FnOnce(),
) -> Result<()> {
    e.step(6)?;
    frame(1)?;
    e.ack = 1;
    (e.kms, e.legacy) = active();
    let observed = if e.kms == 1 && matches!(e.legacy, 1 | 2) {
        e.step(7).map(|_| hold())
    } else {
        Err(Fault::Kms)
    };
    // Even loss of the reader or a bad CRTC after a completed present must
    // not suppress the black frame. Don't resubmit after a failed Vulkan wait.
    let stage = e.stage;
    let reported = e.step(8);
    let black = frame(2);
    if black.is_ok() {
        e.ack |= 2;
    }
    if observed.is_err() {
        e.stage = stage;
    }
    observed?;
    black?;
    reported
}

fn run(e: &mut Evidence) -> Result<()> {
    board::gate()?;
    e.step(1)?;
    let node = board::Node::discover()?;
    e.step(2)?;
    let card = node.open_idle()?;
    e.step(3)?;
    wsi::run(e, &node, &card, || {
        std::thread::sleep(Duration::from_secs(8))
    })?;
    drop(card);
    e.step(10)
}

fn main() -> ExitCode {
    let mut e = Evidence::default();
    match run(&mut e) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = e.emit(Some(error));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn acquired() -> Evidence {
        Evidence {
            hz: 90,
            release: 1,
            ..Default::default()
        }
    }
    #[test]
    fn protocol() {
        let mut e = Evidence::default();
        assert_eq!(
            e.line(Some(Fault::Gate)),
            "FRICO_PRESENT_V2 0 2 ? 0 0 0 0 0\n"
        );
        e.stage = 1;
        assert_eq!(
            e.line(Some(Fault::Hardware)),
            "FRICO_PRESENT_V2 1 3 ? 0 0 0 0 0\n"
        );
        e = acquired();
        let mut ids = vec![];
        let r = present(
            &mut e,
            |id| {
                ids.push(id);
                Ok(())
            },
            || (1, 1),
            || {},
        );
        e.finish(r, Ok(())).unwrap();
        assert_eq!(ids, [1, 2]);
        e.stage = 10;
        assert_eq!(e.line(None), "FRICO_PRESENT_V2 10 1 ? 90 3 1 2 1\n");
    }
    #[test]
    fn crtc_failure_still_blacks_and_preserves_primary_error() {
        let mut e = acquired();
        let r = present(&mut e, |_| Ok(()), || (8, 2), || panic!());
        let error = e.finish(r, Err(Fault::Cleanup)).unwrap_err();
        assert_eq!(e.line(Some(error)), "FRICO_PRESENT_V2 6 9 ? 90 3 8 3 2\n");
    }
    #[test]
    fn failed_frame_is_never_acknowledged() {
        for id in [1, 2] {
            let mut e = acquired();
            let r = present(
                &mut e,
                |n| {
                    if n == id {
                        Err(vk::Result::TIMEOUT.into())
                    } else {
                        Ok(())
                    }
                },
                || (1, 2),
                || {},
            );
            let err = e.finish(r, Ok(())).unwrap_err();
            assert_eq!(e.ack, id as u8 - 1);
            assert!(e.line(Some(err)).contains(" 8 2 90 "));
            assert_eq!(e.release, 2);
        }
    }
    #[test]
    fn failed_release_or_partial_setup_cannot_pass() {
        let mut e = acquired();
        e.stage = 4;
        let err = e
            .finish(Err(vk::Result::ERROR_DEVICE_LOST.into()), Ok(()))
            .unwrap_err();
        assert_eq!(e.line(Some(err)), "FRICO_PRESENT_V2 4 7 -4 90 0 0 2 0\n");
        e.ack = 3;
        e.kms = 1;
        assert!(e.finish(Ok(()), Err(Fault::Cleanup)).is_err());
        assert_eq!((e.stage, e.release), (9, 3));
    }
}
