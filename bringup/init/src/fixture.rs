// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

const MARKER: &str = "FRICO_ARM64_DIAG_INIT_QEMU_FIXTURE_V1";

fn main() {
    std::hint::black_box(MARKER);
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
    guest::run();
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")))]
    std::process::exit(126);
}

#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
mod guest {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::OnceLock;
    use std::time::Duration;

    use frico_diag_init::early::{
        ROOT_COMPATIBLE, Sampler, Terminal, boot_environment, boottime, console, mount_sys,
        read_small, read_sys, refuse_environment, supervise,
    };
    use frico_diag_init::policy::{
        Charge, DT_MAX, PMIC, SAMPLE_PERIOD, Stop, TSENS, Temperatures, compatible_tokens,
        is_phoenix,
    };

    static TERMINAL: Terminal = Terminal::new();
    static NO_OBSERVER: OnceLock<Stop> = OnceLock::new();

    #[derive(PartialEq, Eq)]
    enum Case {
        Deadline,
        Incompatible,
        Stalled,
        SlowSweep,
        MissingThermal,
        DuplicateThermal,
        OversizedThermal,
        TsensHot,
        PmicHot,
        MissingBattery,
        BatteryHot,
        BatteryLow,
    }

    impl Case {
        fn read() -> Result<Self, Stop> {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open("/frico-fixture-case")
                .map_err(|_| Stop::FixtureInvalid)?;
            match read_small(file, 32).as_deref() {
                Ok(b"deadline\n") => Ok(Self::Deadline),
                Ok(b"incompatible\n") => Ok(Self::Incompatible),
                Ok(b"stalled\n") => Ok(Self::Stalled),
                Ok(b"slow-sweep\n") => Ok(Self::SlowSweep),
                Ok(b"missing-thermal\n") => Ok(Self::MissingThermal),
                Ok(b"duplicate-thermal\n") => Ok(Self::DuplicateThermal),
                Ok(b"oversized-thermal\n") => Ok(Self::OversizedThermal),
                Ok(b"tsens-hot\n") => Ok(Self::TsensHot),
                Ok(b"pmic-hot\n") => Ok(Self::PmicHot),
                Ok(b"missing-battery\n") => Ok(Self::MissingBattery),
                Ok(b"battery-hot\n") => Ok(Self::BatteryHot),
                Ok(b"battery-low\n") => Ok(Self::BatteryLow),
                _ => Err(Stop::FixtureInvalid),
            }
        }
    }

    pub fn run() -> ! {
        if !boot_environment() {
            refuse_environment();
        }
        supervise(sample, super::MARKER, &TERMINAL, &NO_OBSERVER);
    }

    fn sample(sampler: &Sampler) -> Result<(), Stop> {
        let sys = mount_sys()?;
        let real_dt =
            read_sys(&sys, ROOT_COMPATIBLE, DT_MAX).map_err(|_| Stop::IncompatibleBoard)?;
        let Some(mut tokens) = compatible_tokens(&real_dt) else {
            return Err(Stop::IncompatibleBoard);
        };
        if tokens.next() != Some("linux,dummy-virt") || tokens.next().is_some() {
            return Err(Stop::IncompatibleBoard);
        }
        let case = Case::read()?;
        let mock_dt: &[u8] = if case == Case::Incompatible {
            b"qcom,kona-mtp\0qcom,sm8250\0"
        } else {
            b"pico,phoenix\0qcom,sm8250\0"
        };
        if !is_phoenix(mock_dt) {
            return Err(Stop::IncompatibleBoard);
        }

        let mut first = true;
        loop {
            let started = boottime().map_err(|_| Stop::Clock)?;
            readings(&case)?;
            if case == Case::SlowSweep {
                std::thread::sleep(Duration::from_millis(775));
            }
            sampler.heartbeat(started)?;
            if first {
                first = false;
                if let Ok(mut output) = console() {
                    let _ = output.write_all(b"FRICO_DIAG FIXTURE_SAMPLE=valid\n");
                }
                if case == Case::Stalled {
                    // Block only the sample worker. The PID 1 supervisor must
                    // request power-off before the full session deadline.
                    std::thread::sleep(Duration::from_secs(60));
                    return Err(Stop::FixtureInvalid);
                }
            }
            std::thread::sleep(SAMPLE_PERIOD);
        }
    }

    fn readings(case: &Case) -> Result<(), Stop> {
        let mut readings = Temperatures::default();
        for name in TSENS {
            if name == TSENS[0] {
                match case {
                    Case::MissingThermal => continue,
                    Case::DuplicateThermal => readings.add(name, || Some(b"33000".to_vec()))?,
                    Case::OversizedThermal => {
                        readings.add(name, || Some(vec![b'1'; 257]))?;
                    }
                    Case::TsensHot => {
                        readings.add(name, || Some(b"80000".to_vec()))?;
                        continue;
                    }
                    _ => {}
                }
            }
            readings.add(name, || Some(b"33000".to_vec()))?;
        }
        for name in PMIC {
            let temp: &[u8] = if name == PMIC[0] && *case == Case::PmicHot {
                b"95000"
            } else {
                b"35000"
            };
            readings.add(name, || Some(temp.to_vec()))?;
        }
        readings.finish()?;
        let (capacity, temp): (Option<&[u8]>, Option<&[u8]>) = match case {
            Case::MissingBattery => (None, None),
            Case::BatteryHot => (Some(b"52"), Some(b"580")),
            Case::BatteryLow => (Some(b"4"), Some(b"330")),
            _ => (Some(b"52"), Some(b"330")),
        };
        Charge::check(capacity, Some(b"Charging"), temp)?;
        Ok(())
    }
}
