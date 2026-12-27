// SPDX-License-Identifier: MIT
//! The instance outlives the acquisition, surface and device, in that order.
use super::{Evidence, Fault::*, Result, board::Node, present};
use ash::{Entry, Instance, ext, khr, vk};
use graphics_check::{abi::*, policy::mode_matches};
use std::{
    fs::File,
    os::fd::{AsRawFd, IntoRawFd, RawFd},
};

mod draw;
const EXTENT: vk::Extent2D = vk::Extent2D {
    width: 4320,
    height: 2160,
};

fn matches_gpu(
    id: u32,
    driver: vk::DriverId,
    drm: &vk::PhysicalDeviceDrmPropertiesEXT<'_>,
    primary: i64,
    render: i64,
) -> bool {
    driver == vk::DriverId::MESA_TURNIP
        && id & FRICO_ADRENO_650_CHIP_MASK == FRICO_ADRENO_650_CHIP_PREFIX
        && drm.has_primary == 1
        && drm.has_render == 1
        && (
            drm.primary_major,
            drm.primary_minor,
            drm.render_major,
            drm.render_minor,
        ) == (226, primary, 226, render)
}

fn select(instance: &Instance, node: &Node) -> Result<vk::PhysicalDevice> {
    let mut selected = None;
    // SAFETY: queries use handles from this instance and live output chains.
    unsafe {
        for gpu in instance.enumerate_physical_devices()? {
            let exts = instance.enumerate_device_extension_properties(gpu)?;
            if ![
                ext::physical_device_drm::NAME,
                khr::swapchain::NAME,
                khr::present_id::NAME,
                khr::present_wait::NAME,
            ]
            .iter()
            .all(|name| {
                exts.iter()
                    .any(|x| x.extension_name_as_c_str().ok() == Some(*name))
            }) {
                continue;
            }
            let mut drm = vk::PhysicalDeviceDrmPropertiesEXT::default();
            let mut driver = vk::PhysicalDeviceDriverProperties::default();
            let mut p = vk::PhysicalDeviceProperties2::default()
                .push_next(&mut drm)
                .push_next(&mut driver);
            instance.get_physical_device_properties2(gpu, &mut p);
            if !matches_gpu(
                p.properties.device_id,
                driver.driver_id,
                &drm,
                node.primary,
                node.render,
            ) {
                continue;
            }
            let mut id = vk::PhysicalDevicePresentIdFeaturesKHR::default();
            let mut wait = vk::PhysicalDevicePresentWaitFeaturesKHR::default();
            instance.get_physical_device_features2(
                gpu,
                &mut vk::PhysicalDeviceFeatures2::default()
                    .push_next(&mut id)
                    .push_next(&mut wait),
            );
            if id.present_id != 1 || wait.present_wait != 1 {
                return Err(Unsupported);
            }
            if selected.replace(gpu).is_some() {
                return Err(Hardware);
            }
        }
    }
    selected.ok_or(Unsupported)
}

// Vulkan requires a live fd through release. Mesa display WSI stores this
// number on success and can close it on release. Keep KMS on a separate fd.
fn acquire_with(
    card: &File,
    acquire: impl FnOnce(RawFd) -> ash::prelude::VkResult<()>,
) -> Result<()> {
    let duplicate = card.try_clone()?;
    acquire(duplicate.as_raw_fd())?;
    // No close-by-number after release: the slot could have been reused.
    // If WSI leaves it open, the one-shot process exits immediately after cleanup.
    let _ = duplicate.into_raw_fd();
    Ok(())
}

pub fn run(e: &mut Evidence, node: &Node, card: &File, hold: impl FnOnce()) -> Result<()> {
    let names = [
        khr::surface::NAME,
        khr::display::NAME,
        ext::direct_mode_display::NAME,
        ext::acquire_drm_display::NAME,
    ]
    .map(|s| s.as_ptr());
    let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_2);
    // SAFETY: only the system loader after the boot gate. Each successful
    // allocation has a matching unwind point, including on a partial failure.
    unsafe {
        let entry = Entry::load().map_err(|_| Unsupported)?;
        let instance = entry.create_instance(
            &vk::InstanceCreateInfo::default()
                .application_info(&app)
                .enabled_extension_names(&names),
            None,
        )?;
        let result = (|| {
            let gpu = select(&instance, node)?;
            let acquire = ext::acquire_drm_display::Instance::new(&entry, &instance);
            let release = ext::direct_mode_display::Instance::new(&entry, &instance);
            let display = acquire.get_drm_display(gpu, card.as_raw_fd(), node.connector)?;
            if display == vk::DisplayKHR::null() {
                return Err(Hardware);
            }
            acquire_with(card, |fd| acquire.acquire_drm_display(gpu, fd, display))?;
            e.release = 1;
            let work = (|| {
                e.step(4)?;
                let d = khr::display::Instance::new(&entry, &instance);
                let s = khr::surface::Instance::new(&entry, &instance);
                let surface = surface(&d, gpu, display)?;
                e.hz = 90;
                let result = (|| {
                    e.step(5)?;
                    let mut draw = draw::Draw::new(&instance, gpu, &s, surface)?;
                    present(e, |id| draw.frame(id), || node.check(card, true), hold)?;
                    draw.drain()?;
                    e.step(9)
                })();
                s.destroy_surface(surface, None);
                result
            })();
            let released = (release.fp().release_display_ext)(gpu, display)
                .result()
                .map_err(Into::into);
            e.finish(work, released)
        })();
        instance.destroy_instance(None);
        result
    }
}

fn surface(
    d: &khr::display::Instance,
    gpu: vk::PhysicalDevice,
    display: vk::DisplayKHR,
) -> Result<vk::SurfaceKHR> {
    // SAFETY: display acquired from this GPU; only enumerated modes and planes.
    unsafe {
        let prop = d
            .get_physical_device_display_properties(gpu)?
            .into_iter()
            .find(|p| p.display == display && p.physical_resolution == EXTENT)
            .ok_or(Hardware)?;
        if !prop
            .supported_transforms
            .contains(vk::SurfaceTransformFlagsKHR::IDENTITY)
        {
            return Err(Unsupported);
        }
        let mode = d
            .get_display_mode_properties(gpu, display)?
            .into_iter()
            .find(|m| {
                let p = m.parameters;
                mode_matches(
                    &FricoDisplayMode {
                        hdisplay: p.visible_region.width,
                        vdisplay: p.visible_region.height,
                        refresh_mhz: p.refresh_rate,
                        ..Default::default()
                    },
                    90,
                )
                .0
            })
            .ok_or(Unsupported)?
            .display_mode;
        for (index, plane) in d
            .get_physical_device_display_plane_properties(gpu)?
            .into_iter()
            .enumerate()
        {
            let index = index as u32;
            if plane.current_display != vk::DisplayKHR::null() && plane.current_display != display {
                continue;
            }
            if !d
                .get_display_plane_supported_displays(gpu, index)?
                .contains(&display)
            {
                continue;
            }
            let caps = d.get_display_plane_capabilities(gpu, mode, index)?;
            let alpha = vk::DisplayPlaneAlphaFlagsKHR::OPAQUE;
            if !caps.supported_alpha.contains(alpha) {
                continue;
            }
            return Ok(d.create_display_plane_surface(
                &vk::DisplaySurfaceCreateInfoKHR::default()
                    .display_mode(mode)
                    .plane_index(index)
                    .plane_stack_index(plane.current_stack_index)
                    .transform(vk::SurfaceTransformFlagsKHR::IDENTITY)
                    .alpha_mode(alpha)
                    .image_extent(EXTENT),
                None,
            )?);
        }
    }
    Err(Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::{
            fd::{FromRawFd, OwnedFd},
            unix::net::UnixStream,
        },
    };

    #[test]
    fn release_closes_only_the_transferred_duplicate() {
        let (writer, mut reader) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let mut card = File::from(OwnedFd::from(writer));
        let mut acquired = None;
        acquire_with(&card, |fd| {
            assert_ne!(card.as_raw_fd(), fd);
            acquired = Some(fd);
            Ok(())
        })
        .unwrap();
        // SAFETY: successful acquisition transferred this live duplicate.
        let mut wsi = unsafe { File::from_raw_fd(acquired.unwrap()) };
        wsi.write_all(b"a").unwrap();
        drop(wsi);
        card.write_all(b"b").unwrap();
        drop(card);
        let mut data = Vec::new();
        reader.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"ab");
    }

    #[test]
    fn rejected_acquisition_reclaims_duplicate() {
        let (writer, mut reader) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let mut card = File::from(OwnedFd::from(writer));
        let result = acquire_with(&card, |fd| {
            assert_ne!(card.as_raw_fd(), fd);
            Err(vk::Result::ERROR_INITIALIZATION_FAILED)
        });
        assert_eq!(result, Err(Vulkan(vk::Result::ERROR_INITIALIZATION_FAILED)));
        card.write_all(b"k").unwrap();
        drop(card);
        let mut data = Vec::new();
        reader.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"k");
    }
    #[test]
    fn require_same_primary_render_and_a650() {
        let drm = vk::PhysicalDeviceDrmPropertiesEXT::default()
            .has_primary(true)
            .has_render(true)
            .primary_major(226)
            .primary_minor(1)
            .render_major(226)
            .render_minor(129);
        let a = FRICO_ADRENO_650_SM8250_REV2;
        let t = vk::DriverId::MESA_TURNIP;
        assert!(matches_gpu(a, t, &drm, 1, 129));
        assert!(!matches_gpu(a, t, &drm, 0, 129));
        assert!(!matches_gpu(a, t, &drm, 1, 128));
        assert!(!matches_gpu(0, t, &drm, 1, 129));
        assert!(!matches_gpu(a, vk::DriverId::MESA_LLVMPIPE, &drm, 1, 129));
    }
}
