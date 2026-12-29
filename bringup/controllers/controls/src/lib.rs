// SPDX-License-Identifier: MIT
//! Two small Vulkan textures for the dashboard. Never use raw/file overlays
//! on Phoenix: they can crash the compositor during shutdown.
use ash::{Entry, vk, vk::Handle};
use std::ffi::{CStr, CString, c_char};
use std::ptr;

mod observation;
use observation::Observation;
#[cfg(test)]
mod generated;

type InstanceExtensions = unsafe extern "C" fn(*mut c_char, u32) -> u32;
type DeviceExtensions = unsafe extern "C" fn(vk::PhysicalDevice, *mut c_char, u32) -> u32;
type Present = unsafe extern "C" fn(u64, *const Texture) -> i32;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const FORMAT: vk::Format = vk::Format::R8G8B8A8_UNORM;

// OpenVR VRVulkanTextureData_t and Texture_t (64-bit Linux).
#[repr(C)]
struct ImageInfo {
    image: u64,
    device: vk::Device,
    physical: vk::PhysicalDevice,
    instance: vk::Instance,
    queue: vk::Queue,
    family: u32,
    width: u32,
    height: u32,
    format: vk::Format,
    samples: u32,
}
#[repr(C)]
pub struct Texture {
    handle: *const ImageInfo,
    kind: i32,
    color_space: i32,
}

fn extensions(
    query: impl FnOnce(*mut c_char, u32) -> u32,
    observation: &mut Observation,
    stage: &'static str,
) -> Result<Vec<CString>> {
    let mut buf = [0u8; 4096];
    if observation.enabled {
        // Detect a missing terminator even when the caller normally zero-fills.
        buf.fill(0xff);
    }
    let n = query(buf.as_mut_ptr().cast(), buf.len() as u32) as usize;
    if observation.enabled {
        observation.extensions(stage, n, &buf);
        // Restore the ordinary parser's zero padding after the written prefix.
        let used = buf.iter().rposition(|&b| b != 0xff).map_or(0, |i| i + 1);
        buf[used..].fill(0);
    }
    if n == 0 || n > buf.len() {
        return Err("missing Vulkan extensions".into());
    }
    Ok(CStr::from_bytes_until_nul(&buf)?
        .to_str()?
        .split_ascii_whitespace()
        .map(CString::new)
        .collect::<std::result::Result<_, _>>()?)
}

#[derive(Default)]
struct Surface {
    image: vk::Image,
    memory: vk::DeviceMemory,
    upload: vk::Buffer,
    host: vk::DeviceMemory,
}

pub struct Panel {
    _entry: Entry,
    instance: ash::Instance,
    gpu: vk::PhysicalDevice,
    device: ash::Device,
    family: u32,
    queue: vk::Queue,
    pool: vk::CommandPool,
    command: vk::CommandBuffer,
    surfaces: [Surface; 2],
    present: Present,
}

impl Panel {
    // SAFETY: the caller supplies live SteamVR FnTable functions on one thread.
    unsafe fn open(
        entry: Entry,
        instance_names: InstanceExtensions,
        device_names: DeviceExtensions,
        present: Present,
        mut observation: Observation,
    ) -> Result<Self> {
        unsafe {
            let names = extensions(
                |p, n| instance_names(p, n),
                &mut observation,
                "instance-list",
            )?;
            let list: Vec<_> = names.iter().map(|s| s.as_ptr()).collect();
            let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_1);
            let instance = observation.creation(
                "instance",
                entry.create_instance(
                    &vk::InstanceCreateInfo::default()
                        .application_info(&app)
                        .enabled_extension_names(&list),
                    None,
                ),
            )?;
            // Phoenix uses a single Turnip device. Don't submit on a software GPU.
            let devices = instance
                .enumerate_physical_devices()
                .inspect_err(|_| observation.emit("enumeration=failed"))?;
            let gpu = *devices
                .iter()
                .find(|&&d| instance.get_physical_device_properties(d).vendor_id == 0x5143)
                .ok_or_else(|| {
                    observation.emit("selection=absent");
                    "no Qualcomm device"
                })?;
            let family = instance
                .get_physical_device_queue_family_properties(gpu)
                .iter()
                .position(|q| q.queue_flags.contains(vk::QueueFlags::GRAPHICS))
                .ok_or_else(|| {
                    observation.emit("graphics=absent");
                    "no graphics queue"
                })? as u32;
            let output = observation;
            let names = extensions(
                |p, n| device_names(gpu, p, n),
                &mut observation,
                "device-list",
            )?;
            let list: Vec<_> = names.iter().map(|s| s.as_ptr()).collect();
            let queues = [vk::DeviceQueueCreateInfo::default()
                .queue_family_index(family)
                .queue_priorities(&[1.])];
            let device = observation.creation(
                "device",
                instance.create_device(
                    gpu,
                    &vk::DeviceCreateInfo::default()
                        .queue_create_infos(&queues)
                        .enabled_extension_names(&list),
                    None,
                ),
            );
            // Keep both existing extension and creation results ahead of
            // the one supplemental OpenVR call. Never use it for selection.
            output.output(instance.handle(), &devices, gpu);
            let device = device?;
            let queue = device.get_device_queue(family, 0);
            let pool = device.create_command_pool(
                &vk::CommandPoolCreateInfo::default()
                    .queue_family_index(family)
                    .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER),
                None,
            )?;
            let command = device.allocate_command_buffers(
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(pool)
                    .command_buffer_count(1),
            )?[0];
            Ok(Self {
                _entry: entry,
                instance,
                gpu,
                device,
                family,
                queue,
                pool,
                command,
                surfaces: Default::default(),
                present,
            })
        }
    }

    fn allocate(
        &self,
        req: vk::MemoryRequirements,
        flags: vk::MemoryPropertyFlags,
    ) -> Result<vk::DeviceMemory> {
        // SAFETY: use only compatible types from this physical device.
        unsafe {
            let props = self
                .instance
                .get_physical_device_memory_properties(self.gpu);
            let i = (0..props.memory_type_count)
                .find(|&i| {
                    req.memory_type_bits & (1 << i) != 0
                        && props.memory_types[i as usize]
                            .property_flags
                            .contains(flags)
                })
                .ok_or("no compatible memory")?;
            Ok(self.device.allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(req.size)
                    .memory_type_index(i),
                None,
            )?)
        }
    }

    fn show(&mut self, tab: u64, icon: bool, pixels: &[u8]) -> Result<()> {
        let (width, height) = if icon { (256, 256) } else { (1120, 600) };
        if pixels.len() != (width * height * 4) as usize {
            return Err("incorrect frame size".into());
        }
        let index = usize::from(icon);
        let d = &self.device;
        let extent = vk::Extent3D {
            width,
            height,
            depth: 1,
        };
        let size = pixels.len() as u64;
        // SAFETY: fixed dimensions per surface. One submission at a time;
        // the queue is idle before the next upload and before destruction.
        unsafe {
            let first = self.surfaces[index].image.is_null();
            if first {
                self.surfaces[index].image = d.create_image(
                    &vk::ImageCreateInfo::default()
                        .image_type(vk::ImageType::TYPE_2D)
                        .format(FORMAT)
                        .extent(extent)
                        .array_layers(1)
                        .mip_levels(1)
                        .samples(vk::SampleCountFlags::TYPE_1)
                        .usage(
                            vk::ImageUsageFlags::SAMPLED
                                | vk::ImageUsageFlags::TRANSFER_SRC
                                | vk::ImageUsageFlags::TRANSFER_DST,
                        ),
                    None,
                )?;
                let image = self.surfaces[index].image;
                self.surfaces[index].memory = self.allocate(
                    d.get_image_memory_requirements(image),
                    vk::MemoryPropertyFlags::DEVICE_LOCAL,
                )?;
                d.bind_image_memory(image, self.surfaces[index].memory, 0)?;
                self.surfaces[index].upload = d.create_buffer(
                    &vk::BufferCreateInfo::default()
                        .size(size)
                        .usage(vk::BufferUsageFlags::TRANSFER_SRC),
                    None,
                )?;
                let buffer = self.surfaces[index].upload;
                self.surfaces[index].host = self.allocate(
                    d.get_buffer_memory_requirements(buffer),
                    vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
                )?;
                d.bind_buffer_memory(buffer, self.surfaces[index].host, 0)?;
            }
            let s = &self.surfaces[index];
            let dst = d.map_memory(s.host, 0, size, vk::MemoryMapFlags::empty())?;
            ptr::copy_nonoverlapping(pixels.as_ptr(), dst.cast(), pixels.len());
            d.unmap_memory(s.host);
            let cmd = self.command;
            d.begin_command_buffer(
                cmd,
                &vk::CommandBufferBeginInfo::default()
                    .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            )?;
            let range = vk::ImageSubresourceRange::default()
                .aspect_mask(vk::ImageAspectFlags::COLOR)
                .level_count(1)
                .layer_count(1);
            let barrier = |old, new, src, dst| {
                let b = vk::ImageMemoryBarrier::default()
                    .image(s.image)
                    .subresource_range(range)
                    .old_layout(old)
                    .new_layout(new)
                    .src_access_mask(src)
                    .dst_access_mask(dst)
                    .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                    .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED);
                d.cmd_pipeline_barrier(
                    cmd,
                    vk::PipelineStageFlags::TRANSFER,
                    vk::PipelineStageFlags::TRANSFER,
                    vk::DependencyFlags::empty(),
                    &[],
                    &[],
                    &[b],
                );
            };
            use vk::{AccessFlags as A, ImageLayout as L};
            barrier(
                if first {
                    L::UNDEFINED
                } else {
                    L::TRANSFER_SRC_OPTIMAL
                },
                L::TRANSFER_DST_OPTIMAL,
                A::empty(),
                A::TRANSFER_WRITE,
            );
            let region = vk::BufferImageCopy::default()
                .image_extent(extent)
                .image_subresource(
                    vk::ImageSubresourceLayers::default()
                        .aspect_mask(vk::ImageAspectFlags::COLOR)
                        .layer_count(1),
                );
            d.cmd_copy_buffer_to_image(cmd, s.upload, s.image, L::TRANSFER_DST_OPTIMAL, &[region]);
            barrier(
                L::TRANSFER_DST_OPTIMAL,
                L::TRANSFER_SRC_OPTIMAL,
                A::TRANSFER_WRITE,
                A::TRANSFER_READ,
            );
            d.end_command_buffer(cmd)?;
            d.queue_submit(
                self.queue,
                &[vk::SubmitInfo::default().command_buffers(&[cmd])],
                vk::Fence::null(),
            )?;
            d.queue_wait_idle(self.queue)?;
            let data = ImageInfo {
                image: s.image.as_raw(),
                device: d.handle(),
                physical: self.gpu,
                instance: self.instance.handle(),
                queue: self.queue,
                family: self.family,
                width,
                height,
                format: FORMAT,
                samples: 1,
            };
            let texture = Texture {
                handle: &data,
                kind: 2,
                color_space: 0,
            };
            if (self.present)(tab, &texture) != 0 {
                return Err("SteamVR refused texture".into());
            }
            Ok(())
        }
    }
}

impl Drop for Panel {
    fn drop(&mut self) {
        // SAFETY: dashboard handles and OpenVR have been released by the caller.
        unsafe {
            let d = &self.device;
            let _ = d.device_wait_idle();
            d.destroy_command_pool(self.pool, None);
            for s in &self.surfaces {
                d.destroy_buffer(s.upload, None);
                d.destroy_image(s.image, None);
                d.free_memory(s.host, None);
                d.free_memory(s.memory, None);
            }
            d.destroy_device(None);
            self.instance.destroy_instance(None);
        }
    }
}

/// # Safety
/// Supply live IVRCompositor_028 extension queries and IVROverlay_028 SetOverlayTexture.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn panel_open(
    i: InstanceExtensions,
    d: DeviceExtensions,
    p: Present,
) -> *mut Panel {
    unsafe { open(i, d, p, Observation::OFF) }
}

/// # Safety
/// Same callbacks as panel_open, plus IVRSystem_023::GetOutputDevice or null.
#[cfg(feature = "observe-init")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn panel_open_observed_v1(
    i: InstanceExtensions,
    d: DeviceExtensions,
    p: Present,
    output: Option<observation::GetOutputDevice>,
) -> *mut Panel {
    unsafe {
        open(
            i,
            d,
            p,
            Observation {
                enabled: true,
                output,
            },
        )
    }
}

unsafe fn open(
    i: InstanceExtensions,
    d: DeviceExtensions,
    p: Present,
    observation: Observation,
) -> *mut Panel {
    #[cfg(not(test))]
    let entry: Result<Entry> = unsafe { Entry::load() }.map_err(Into::into);
    #[cfg(test)]
    let entry: Result<Entry> = Ok(generated::entry());
    let result = entry
        .inspect_err(|_| observation.emit("loader=failed"))
        .and_then(|entry| unsafe { Panel::open(entry, i, d, p, observation) });
    match result {
        Ok(panel) => Box::into_raw(Box::new(panel)),
        Err(e) => {
            if !observation.enabled {
                eprintln!("PICO panel: {e}");
            }
            ptr::null_mut()
        }
    }
}

/// # Safety
/// Single owner, live tab and readable RGBA buffer. Close on first error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn panel_show(
    panel: &mut Panel,
    tab: u64,
    icon: bool,
    pixels: *const u8,
    size: usize,
) -> bool {
    let bytes = unsafe { std::slice::from_raw_parts(pixels, size) };
    panel.show(tab, icon, bytes).is_ok()
}

/// # Safety
/// Call once per successful open after OpenVR shutdown.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn panel_close(panel: *mut Panel) {
    drop(unsafe { Box::from_raw(panel) });
}
