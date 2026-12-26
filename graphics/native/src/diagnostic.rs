// SPDX-License-Identifier: MIT
//! Offscreen measurements only. No platform surface, display or Linux readiness probes.
use crate::{abi::*, render, text};
use ash::{Entry, Instance, vk};

fn version(api: u32) -> String {
    format!(
        "{}.{}.{}",
        vk::api_version_major(api),
        vk::api_version_minor(api),
        vk::api_version_patch(api)
    )
}

pub fn measure(stale: bool, compat: bool) -> Result<bool, String> {
    let entry = Entry::linked();
    let loader = unsafe { entry.try_enumerate_instance_version() }
        .map_err(|e| format!("loader version: {e}"))?
        .unwrap_or(vk::API_VERSION_1_0);
    let api = if compat || loader < vk::API_VERSION_1_2 {
        vk::API_VERSION_1_0
    } else {
        vk::API_VERSION_1_2
    };
    println!(
        "diagnostic=frico-offscreen platform={} loader={} requested={} stale={stale}",
        std::env::consts::OS,
        version(loader),
        version(api)
    );
    let app = vk::ApplicationInfo::default()
        .application_name(c"frico-stereo")
        .api_version(api);
    let create = vk::InstanceCreateInfo::default().application_info(&app);
    let instance = unsafe { entry.create_instance(&create, None) }
        .map_err(|e| format!("vkCreateInstance: {e}"))?;
    let mut pending = false;
    let result = frames(&instance, api, stale, &mut pending);
    // A timed-out queue must survive until process exit.
    if !pending {
        unsafe { instance.destroy_instance(None) };
    }
    result
}

fn frames(instance: &Instance, api: u32, stale: bool, pending: &mut bool) -> Result<bool, String> {
    let devices = unsafe { instance.enumerate_physical_devices() }
        .map_err(|e| format!("vkEnumeratePhysicalDevices: {e}"))?;
    let gpu = *devices.first().ok_or("no Vulkan physical device")?;
    let props = unsafe { instance.get_physical_device_properties(gpu) };
    println!(
        "device={:?} vendor={:#x} id={:#x} api={} driver={:#x}",
        text(&props.device_name),
        props.vendor_id,
        props.device_id,
        version(props.api_version),
        props.driver_version
    );
    let queues = unsafe { instance.get_physical_device_queue_family_properties(gpu) };
    let (family, queue) = queues
        .iter()
        .enumerate()
        .find(|(_, q)| q.queue_count > 0 && q.queue_flags.contains(vk::QueueFlags::GRAPHICS))
        .ok_or("no graphics queue")?;
    let info = FricoVkDeviceInfo {
        graphics_queue_family: family as u32,
        graphics_queue_count: queue.queue_count,
        has_graphics_queue: true,
        max_image_dimension_2d: props.limits.max_image_dimension2_d,
        ..Default::default()
    };
    // The checked-in modules use SPIR-V 1.5. Older Android loaders/devices
    // need the same GLSL compiled against the Vulkan 1.0 environment.
    let fallback;
    let shaders = if api.min(props.api_version) >= vk::API_VERSION_1_2 {
        println!("shaders=checked-in-spv1.5");
        [render::shader(false), render::shader(true)]
    } else {
        println!("shaders=canonical-glsl-spv1.0");
        fallback = [
            include_bytes!(concat!(env!("OUT_DIR"), "/vert.spv")).as_slice(),
            include_bytes!(concat!(env!("OUT_DIR"), "/frag.spv")).as_slice(),
        ]
        .map(|bytes| {
            ash::util::read_spv(&mut std::io::Cursor::new(bytes)).expect("validated shader")
        });
        [fallback[0].as_slice(), fallback[1].as_slice()]
    };
    for frame in 0..2 {
        // Change both eye IDs on frame 1. The negative control repeats
        // frame 0 while the independent pixel oracle still expects the change.
        let cfg = FricoGfxConfig {
            width: FRICO_PICO4_SURFACE_WIDTH,
            height: FRICO_PICO4_SURFACE_HEIGHT,
            inject_fault: if frame == 1 && !stale {
                FRICO_FAULT_SWAP_EYES
            } else {
                FRICO_FAULT_NONE
            },
            ..Default::default()
        };
        let mut result = FricoRenderResult::default();
        *pending = render::run_pattern(
            instance,
            gpu,
            &info,
            &cfg,
            &mut result,
            render::Pattern {
                shaders,
                reversed: frame == 1,
                fence_ns: 3_000_000_000,
            },
        );
        if *pending || !result.attempted {
            return Err(format!("frame={frame} {}", text(&result.error)));
        }
        println!(
            "frame={frame} size={}x{} left={} right={} seam={} bad={} samples={:?}/{:?}",
            result.width,
            result.height,
            result.left_verified,
            result.right_verified,
            result.seam_verified,
            result.bad_pixels,
            result.sample_left_outer.rgba,
            result.sample_right_outer.rgba
        );
        if !result.passed {
            println!(
                "first={},{} expected={:?} actual={:?}",
                result.first_mismatch_x,
                result.first_mismatch_y,
                result.first_expected,
                result.first_actual
            );
            return Ok(false);
        }
    }
    Ok(true)
}
