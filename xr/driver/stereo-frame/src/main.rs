// SPDX-License-Identifier: MIT

extern crate alloc;

mod abi;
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

fn run(options: &mut Options, report: &mut Report) -> Result<(), &'static str> {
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
