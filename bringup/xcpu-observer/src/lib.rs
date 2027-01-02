// SPDX-License-Identifier: MIT
//! Manual Linux engineering capture. Nothing starts an observer on import.
#![cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little"
))]

mod leaf;
mod perf;
mod records;

use std::fs::File;
use std::ops::Range;
use std::time::{Duration, Instant};

/// ControlGroup reported by the user manager, relative to the unified mount.
pub const UNIT: &str =
    "/user.slice/user-1000.slice/user@1000.service/session.slice/steamvr.service";
const EXE: &str = "/opt/steamvr/bin/linuxarm64/vrcompositor";

/// Construct only from a fresh manager observation of the exact active or
/// activating unit (also deactivating for the closing stop query).
/// Never infer an invocation from MainPID or NRestarts.
#[derive(PartialEq, Eq)]
pub struct Invocation([u8; 16]);

impl Invocation {
    pub fn new(group: &str, id: [u8; 16]) -> Option<Self> {
        (group == UNIT && id != [0; 16]).then_some(Self(id))
    }
}

/// A reviewed instruction range in the exact immutable executable, in file
/// bytes. The caller verifies the build before supplying the range.
pub struct Site {
    file: File,
    range: Range<u64>,
    rt: Option<RtSender>,
}

struct RtSender {
    send_signal_locked: Range<u64>,
    soft_return: u64,
    cpu_return: Option<u64>,
}

impl Site {
    pub fn new(file: File, range: Range<u64>) -> Option<Self> {
        let meta = file.metadata().ok()?;
        (meta.is_file()
            && !range.is_empty()
            && range.end <= meta.len()
            && range.start.is_multiple_of(4)
            && range.end.is_multiple_of(4))
        .then_some(Self {
            file,
            range,
            rt: None,
        })
    }

    /// Optional trusted, boot-specific reference. Supply only after verifying
    /// the running kernel image, symbol extent, relocation and the unique BL
    /// from the RT soft-limit branch. `soft_return` is the PC *after* that BL.
    /// Omit this for unavailable, redacted or uncertain references.
    pub fn with_rt_sender(mut self, send_signal_locked: Range<u64>, soft_return: u64) -> Self {
        self.rt = None;
        if send_signal_locked.start >> 63 == 1
            && soft_return >> 63 == 1
            && soft_return.is_multiple_of(4)
            && !send_signal_locked.contains(&soft_return)
            && matches!(
                send_signal_locked.end.checked_sub(send_signal_locked.start),
                Some(1..=65536)
            )
        {
            self.rt = Some(RtSender {
                send_signal_locked,
                soft_return,
                cpu_return: None,
            });
        }
        self
    }

    /// Optional distinct return PC from the verified process CPU soft-limit
    /// branch in the same image and relocation as `with_rt_sender`.
    pub fn with_cpu_sender(mut self, pc: u64) -> Self {
        if let Some(s) = &mut self.rt {
            s.cpu_return = (pc >> 63 == 1
                && pc.is_multiple_of(4)
                && pc != s.soft_return
                && !s.send_signal_locked.contains(&pc))
            .then_some(pc);
        }
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Frame {
    Pc,
    Caller,
    Unknown,
}

/// Private guest CLOCK_MONOTONIC nanoseconds, never included in `local`.
#[derive(Debug, PartialEq, Eq)]
pub struct Timing {
    /// Exact process CPU soft-limit sender match. False means unknown.
    pub cpu_soft: bool,
    pub armed: u64,
    pub exec: u64,
    pub generated: u64,
    pub delivered: u64,
    pub leader_exit: u64,
    pub closed: u64,
}

pub struct Summary {
    pid: u32,
    timing: Timing,
    restart: bool,
    different: bool,
    kernel: bool,
    rt: bool,
    frame: Frame,
}

impl Summary {
    /// Join only to a pidfd-pinned compositor sampled alive at `live_ns`.
    /// The caller separately verifies birth, executable and leaf membership.
    pub fn timing_for(&self, pid: u32, live_ns: u64) -> Option<&Timing> {
        (pid == self.pid && (self.timing.exec..self.timing.leader_exit).contains(&live_ns))
            .then_some(&self.timing)
    }

    pub fn local(result: Option<Self>) -> String {
        let Some(s) = result else {
            return "xcpu1 unavailable".into();
        };
        let invocation = if s.restart { "next" } else { "first" };
        let threads = if s.different { "different" } else { "same" };
        let signal = if s.kernel { "kernel" } else { "user" };
        let rt = if s.rt { "soft" } else { "unknown" };
        let site = match s.frame {
            Frame::Pc => "pc",
            Frame::Caller => "caller",
            Frame::Unknown => "unknown",
        };
        format!(
            "xcpu1 invocation={invocation} threads={threads} signal={signal} site={site} rt={rt} exit=unknown"
        )
    }
}

/// One boot, at most two distinct manager invocations.
#[derive(Default)]
pub struct Series {
    first: Option<Invocation>,
    done: bool,
}

impl Series {
    /// The caller provides two bounded, independent manager queries. They run
    /// outside the perf window. None means unavailable, never "no failure".
    pub fn observe(
        &mut self,
        site: &Site,
        manager: impl FnMut() -> Option<Invocation>,
    ) -> Option<Summary> {
        self.observe_for(site, Duration::from_secs(2), manager)
    }

    /// A longer window can span early exec through startup. Never infer
    /// uninterrupted coverage outside the fully armed interval.
    pub fn observe_for(
        &mut self,
        site: &Site,
        duration: Duration,
        manager: impl FnMut() -> Option<Invocation>,
    ) -> Option<Summary> {
        if self.done
            || !cfg!(target_arch = "aarch64")
            || !(Duration::from_secs(1)..=Duration::from_secs(25)).contains(&duration)
        {
            return None;
        }
        let leaf = leaf::Leaf::open()?;
        self.observe_leaf(leaf, site, duration, manager, || false)
    }

    /// Managed stop only. Arm independently at leaf discovery. Close promptly
    /// on a nonblocking pidfd exit check, before the manager removes the leaf.
    /// The closing query may see the same invocation deactivating.
    pub fn observe_until_exit(
        &mut self,
        site: &Site,
        manager: impl FnMut() -> Option<Invocation>,
        exited: impl FnMut() -> bool,
    ) -> Option<Summary> {
        if self.done || !cfg!(target_arch = "aarch64") {
            return None;
        }
        self.observe_leaf(
            leaf::Leaf::open()?,
            site,
            Duration::from_secs(60),
            manager,
            exited,
        )
    }

    fn observe_leaf(
        &mut self,
        leaf: leaf::Leaf,
        site: &Site,
        duration: Duration,
        mut manager: impl FnMut() -> Option<Invocation>,
        exited: impl FnMut() -> bool,
    ) -> Option<Summary> {
        let before = manager()?;
        if self.first.as_ref() == Some(&before) {
            return None;
        }
        let summary = capture(&leaf, site, duration, exited)?;
        let after = manager()?;
        self.accept(before, after, leaf.current(), summary)
    }

    fn accept(
        &mut self,
        before: Invocation,
        after: Invocation,
        same_leaf: bool,
        mut summary: Summary,
    ) -> Option<Summary> {
        if self.done || self.first.as_ref() == Some(&before) || after != before || !same_leaf {
            return None;
        }
        summary.restart = self.first.is_some();
        self.done = summary.restart;
        self.first = Some(before);
        Some(summary)
    }
}

/// Opt-in early caller for at most two distinct leaf appearances. Start
/// independently of the launcher. Never starts or waits on a service job.
#[derive(Default)]
pub struct Startup {
    series: Series,
    previous: Option<u64>,
    attempts: u8,
}

impl Startup {
    /// Poll only the fixed leaf, then run one manager-bracketed capture.
    /// `wait` and `window` are independently bounded; the caller must also
    /// bound each manager query. A failed capture consumes the appearance.
    pub fn observe_next(
        &mut self,
        site: &Site,
        wait: Duration,
        window: Duration,
        manager: impl FnMut() -> Option<Invocation>,
    ) -> Option<Summary> {
        if !cfg!(target_arch = "aarch64")
            || self.attempts >= 2
            || wait.is_zero()
            || wait > Duration::from_secs(25)
            || !(Duration::from_secs(1)..=Duration::from_secs(25)).contains(&window)
        {
            return None;
        }
        self.attempts += 1;
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if let Some(leaf) = leaf::Leaf::open()
                && self.previous != Some(leaf.id)
            {
                self.previous = Some(leaf.id);
                return self
                    .series
                    .observe_leaf(leaf, site, window, manager, || false);
            }
            std::thread::sleep(Duration::from_millis(3));
        }
        None
    }
}

fn capture(
    leaf: &leaf::Leaf,
    site: &Site,
    duration: Duration,
    mut exited: impl FnMut() -> bool,
) -> Option<Summary> {
    let meta = site.file.metadata().ok()?;
    let cpus = leaf::cpus()?;
    let ids = [perf::event(false)?, perf::event(true)?];
    let mut rings = Vec::new();
    for cpu in &cpus {
        for (index, id) in ids.iter().enumerate() {
            if !leaf.current() {
                return None;
            }
            rings.push(perf::Ring::new(leaf, *cpu, *id, index == 1)?);
        }
    }
    for ring in &rings {
        ring.enable()?;
    }
    let start = perf::clock()?;
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline && !exited() {
        if !leaf.current() || leaf::cpus()? != cpus {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let end = perf::clock()?;
    for ring in &rings {
        ring.disable()?;
    }
    if u128::from(end.checked_sub(start)?) > duration.as_nanos() + 250_000_000
        || !leaf.current()
        || leaf::cpus()? != cpus
    {
        return None;
    }
    let mut events = Vec::new();
    for ring in rings {
        records::read(
            ring.data()?,
            ring.delivery,
            leaf.id,
            &meta,
            site.rt.as_ref(),
            &mut events,
        )?;
    }
    records::resolve(&events, start..end, &site.range)
}

#[test]
fn require_matching_manager_and_leaf_for_each_distinct_result() {
    let mut series = Series::default();
    let id = |value| Invocation::new(UNIT, [value; 16]).unwrap();
    let sample = || Summary {
        pid: 1,
        timing: Timing {
            cpu_soft: false,
            armed: 0,
            exec: 1,
            generated: 2,
            delivered: 3,
            leader_exit: 4,
            closed: 5,
        },
        restart: false,
        different: true,
        kernel: true,
        rt: false,
        frame: Frame::Unknown,
    };
    assert!(series.accept(id(1), id(2), true, sample()).is_none());
    assert!(series.accept(id(1), id(1), false, sample()).is_none());
    assert!(!series.accept(id(1), id(1), true, sample()).unwrap().restart);
    assert!(series.accept(id(1), id(1), true, sample()).is_none());
    assert!(series.accept(id(2), id(2), true, sample()).unwrap().restart);
    assert!(series.accept(id(3), id(3), true, sample()).is_none());
}
