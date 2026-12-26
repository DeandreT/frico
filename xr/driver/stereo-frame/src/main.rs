// SPDX-License-Identifier: MIT

#[cfg(all(feature = "visible-capture", feature = "audio-barrier"))]
compile_error!("features `visible-capture` and `audio-barrier` are mutually exclusive");

extern crate alloc;

#[cfg(all(
    feature = "fex-stereo",
    any(feature = "audio-barrier", feature = "visible-capture")
))]
compile_error!("fex-stereo requires the isolated two-frame protocol");

mod abi;
#[cfg(feature = "audio-barrier")]
mod audio_barrier;
mod dispatch;
mod gpu;
mod lifecycle;
mod openxr;
mod options;
mod pixels;
mod renderer;
mod report;
mod session;
mod xr_values;

use dispatch::XrLoader;
use gpu::{Gpu, VkLoader};
use openxr::{GraphicsFns, Instance};
use options::Options;
use report::Report;
use session::Session;
use std::process::ExitCode;

#[cfg(feature = "audio-barrier")]
fn check_audio_barrier_options(options: &Options) -> Result<(), &'static str> {
    if options.mode != options::Mode::Render || options.frames != 2 {
        return Err("audio-barrier requires --mode render --frames 2");
    }
    Ok(())
}

fn run(options: &mut Options, report: &mut Report) -> Result<(), &'static str> {
    #[cfg(feature = "audio-barrier")]
    check_audio_barrier_options(options)?;
    let xr_loader = XrLoader::open().ok_or("failed loading libopenxr_loader.so.1")?;
    report.loader_ok = true;
    let vk_loader = VkLoader::open().ok_or("failed loading libvulkan.so.1")?;
    report.vulkan_loader_ok = true;
    let instance = Instance::open(&xr_loader, report)?;
    let graphics = GraphicsFns::load(|symbol| instance.proc(symbol))
        .ok_or("failed resolving XR_KHR_vulkan_enable2 entry points")?;
    let version = instance.graphics_version(&graphics, options.mode, report)?;
    let gpu = Gpu::open(
        &vk_loader,
        &instance,
        &graphics,
        version,
        options.allow_software,
        report,
    )?;
    if let Some(mut session) = Session::create(&instance, &graphics, &gpu, options.mode, report)? {
        session.run(&gpu, options, report)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned());
    let mut options = match Options::parse(args) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let mut report = Report::new(options);
    if let Err(error) = run(&mut options, &mut report)
        && !error.is_empty()
    {
        report.error_detail = Some(error);
    }
    let passed = report.finish(options.mode, options.frames);
    if serde_json::to_writer_pretty(std::io::stdout().lock(), &report).is_err() {
        return ExitCode::FAILURE;
    }
    println!();
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(all(test, feature = "audio-barrier"))]
mod audio_barrier_tests {
    use super::*;

    #[test]
    fn audio_barrier_rejects_non_two_frame_render_options() {
        for args in [
            &["--frames", "1"][..],
            &["--frames", "3"][..],
            &["--mode", "negative-missing-graphics-req", "--frames", "2"][..],
            &["--mode", "negative-lifecycle-order", "--frames", "2"][..],
        ] {
            let mut options = Options::parse(args.iter().map(|arg| (*arg).into())).unwrap();
            let mut report = Report::new(options);
            let err = run(&mut options, &mut report).unwrap_err();
            assert_eq!(err, "audio-barrier requires --mode render --frames 2");
            assert!(!report.loader_ok);
            assert!(!report.finish(options.mode, options.frames));
        }

        let valid = Options::parse(
            ["--mode", "render", "--allow-software-gpu", "--frames", "2"]
                .into_iter()
                .map(Into::into),
        )
        .unwrap();
        assert!(check_audio_barrier_options(&valid).is_ok());
    }
}
