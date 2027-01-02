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
#[cfg(feature = "diagnostics")]
mod replacement;
#[cfg(feature = "diagnostics")]
pub use replacement::{LauncherPin, Replacement, RxFirst};

mod diagnostic {
    /// First failed lifetime check. Multiple records do not prove PID reuse
    /// or identify a launcher.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum LifetimeIssue {
        MissingExec,
        MultipleExecs,
        WrongLeaderExec,
        MissingBirth,
        MultipleBirths,
        MissingExit,
        MultipleExits,
        OutsideWindow,
        ThreadBeforeExec,
        BirthOrder,
        ExitOrder,
    }

    /// First failed check only. No event data, IDs or operating system errors.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Refusal {
        Setup,
        ManagerOpen,
        ManagerClose,
        Coverage,
        RingRead,
        Capacity,
        Loss,
        Decode,
        SignalPair,
        Lifetime,
        Mapping,
    }
}

#[cfg(not(feature = "diagnostics"))]
use diagnostic::{LifetimeIssue, Refusal};
#[cfg(feature = "diagnostics")]
pub use diagnostic::{LifetimeIssue, Refusal};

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
        self.observe_leaf(leaf, site, duration, manager, || false, &mut None)
            .ok()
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
        self.managed(site, manager, exited, &mut None).ok()
    }

    /// Private engineering alternative to `observe_until_exit`. Use once,
    /// in place of that call, never as a retry on the same observation.
    #[cfg(feature = "diagnostics")]
    pub fn diagnose_until_exit(
        &mut self,
        site: &Site,
        manager: impl FnMut() -> Option<Invocation>,
        exited: impl FnMut() -> bool,
    ) -> Result<Summary, Refusal> {
        self.managed(site, manager, exited, &mut None)
    }

    /// Use instead of `diagnose_until_exit` for one private observation.
    /// The second field is present only for `Refusal::Lifetime`.
    #[cfg(feature = "diagnostics")]
    pub fn diagnose_with_lifetime(
        &mut self,
        site: &Site,
        manager: impl FnMut() -> Option<Invocation>,
        exited: impl FnMut() -> bool,
    ) -> Result<Summary, (Refusal, Option<LifetimeIssue>)> {
        let mut detail = None;
        self.managed(site, manager, exited, &mut detail)
            .map_err(|reason| (reason, detail))
    }

    fn managed(
        &mut self,
        site: &Site,
        manager: impl FnMut() -> Option<Invocation>,
        exited: impl FnMut() -> bool,
        detail: &mut Option<LifetimeIssue>,
    ) -> Result<Summary, Refusal> {
        if self.done || !cfg!(target_arch = "aarch64") {
            return Err(Refusal::Setup);
        }
        self.observe_leaf(
            leaf::Leaf::open().ok_or(Refusal::Setup)?,
            site,
            Duration::from_secs(60),
            manager,
            exited,
            detail,
        )
    }

    fn observe_leaf(
        &mut self,
        leaf: leaf::Leaf,
        site: &Site,
        duration: Duration,
        manager: impl FnMut() -> Option<Invocation>,
        exited: impl FnMut() -> bool,
        detail: &mut Option<LifetimeIssue>,
    ) -> Result<Summary, Refusal> {
        self.bracket(
            manager,
            || {
                let (events, window) = snapshot(&leaf, site, duration, exited, None)?;
                records::resolve(&events, window, &site.range, detail)
            },
            || leaf.current(),
        )
    }

    fn bracket(
        &mut self,
        mut manager: impl FnMut() -> Option<Invocation>,
        record: impl FnOnce() -> Result<Summary, Refusal>,
        current: impl FnOnce() -> bool,
    ) -> Result<Summary, Refusal> {
        let before = manager().ok_or(Refusal::ManagerOpen)?;
        if self.first.as_ref() == Some(&before) {
            return Err(Refusal::ManagerOpen);
        }
        let summary = record()?;
        let after = manager().ok_or(Refusal::ManagerClose)?;
        self.accept(before, after, current(), summary)
    }

    fn accept(
        &mut self,
        before: Invocation,
        after: Invocation,
        same_leaf: bool,
        mut summary: Summary,
    ) -> Result<Summary, Refusal> {
        if self.done || self.first.as_ref() == Some(&before) || after != before {
            return Err(Refusal::ManagerClose);
        }
        if !same_leaf {
            return Err(Refusal::Coverage);
        }
        summary.restart = self.first.is_some();
        self.done = summary.restart;
        self.first = Some(before);
        Ok(summary)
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
                    .observe_leaf(leaf, site, window, manager, || false, &mut None)
                    .ok();
            }
            std::thread::sleep(Duration::from_millis(3));
        }
        None
    }
}

fn snapshot(
    leaf: &leaf::Leaf,
    site: &Site,
    duration: Duration,
    mut exited: impl FnMut() -> bool,
    launcher: Option<&std::fs::Metadata>,
) -> Result<(Vec<records::Record>, Range<u64>), Refusal> {
    use Refusal::{Coverage, Setup};
    let meta = site.file.metadata().map_err(|_| Setup)?;
    let cpus = leaf::cpus().ok_or(Setup)?;
    let ids = [
        perf::event(false).ok_or(Setup)?,
        perf::event(true).ok_or(Setup)?,
    ];
    let mut rings = Vec::new();
    for cpu in &cpus {
        for (index, id) in ids.iter().enumerate() {
            if !leaf.current() {
                return Err(Coverage);
            }
            rings.push(perf::Ring::new(leaf, *cpu, *id, index == 1).ok_or(Setup)?);
        }
    }
    for ring in &rings {
        ring.enable().ok_or(Setup)?;
    }
    let start = perf::clock().ok_or(Setup)?;
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline && !exited() {
        if !leaf.current() || leaf::cpus().ok_or(Coverage)? != cpus {
            return Err(Coverage);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let end = perf::clock().ok_or(Coverage)?;
    for ring in &rings {
        ring.disable().ok_or(Coverage)?;
    }
    if u128::from(end.checked_sub(start).ok_or(Coverage)?) > duration.as_nanos() + 250_000_000
        || !leaf.current()
        || leaf::cpus().ok_or(Coverage)? != cpus
    {
        return Err(Coverage);
    }
    let mut events = Vec::new();
    for ring in rings {
        records::read(
            ring.data()?,
            ring.delivery,
            leaf.id,
            (&meta, launcher),
            site.rt.as_ref(),
            &mut events,
        )?;
    }
    Ok((events, start..end))
}

#[test]
#[cfg(feature = "diagnostics")]
fn exhausted_series_has_the_same_public_verdict() {
    let site = Site::new(File::open("Cargo.toml").unwrap(), 0..4).unwrap();
    let mut series = Series {
        done: true,
        first: None,
    };
    let ordinary = series.observe_until_exit(&site, || unreachable!(), || unreachable!());
    let diagnostic = series.diagnose_until_exit(&site, || unreachable!(), || unreachable!());
    assert_eq!(diagnostic.as_ref().err(), Some(&Refusal::Setup));
    assert_eq!(Summary::local(ordinary), Summary::local(diagnostic.ok()));
}

#[test]
fn failed_capture_preserves_first_reason_without_closing_query() {
    let mut series = Series::default();
    assert_eq!(
        series
            .bracket(|| None, || unreachable!(), || unreachable!())
            .err(),
        Some(Refusal::ManagerOpen)
    );
    for reason in [
        Refusal::Setup,
        Refusal::Loss,
        Refusal::Decode,
        Refusal::Lifetime,
    ] {
        let mut queries = 0;
        let result = series.bracket(
            || {
                queries += 1;
                Invocation::new(UNIT, [1; 16])
            },
            || Err(reason),
            || unreachable!(),
        );
        assert_eq!(result.err(), Some(reason));
        assert_eq!(queries, 1);
        assert!(series.first.is_none());
    }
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
    assert_eq!(
        series.accept(id(1), id(2), true, sample()).err(),
        Some(Refusal::ManagerClose)
    );
    assert_eq!(
        series.accept(id(1), id(1), false, sample()).err(),
        Some(Refusal::Coverage)
    );
    let mut missing = [Some(id(1)), None].into_iter();
    assert_eq!(
        series
            .bracket(
                || missing.next().unwrap(),
                || Ok(sample()),
                || unreachable!()
            )
            .err(),
        Some(Refusal::ManagerClose)
    );
    assert!(
        !series
            .bracket(|| Some(id(1)), || Ok(sample()), || true)
            .unwrap()
            .restart
    );
    assert!(series.accept(id(1), id(1), true, sample()).is_err());
    assert!(series.accept(id(2), id(2), true, sample()).unwrap().restart);
    assert!(series.accept(id(3), id(3), true, sample()).is_err());
}
