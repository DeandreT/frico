// SPDX-License-Identifier: MIT
use super::{EXTENT, Instance, Result, Unsupported, khr, vk};

const WAIT: u64 = 3_000_000_000;
const EYE: usize = 2160;
const BYTES: u64 = (EYE * EYE * 4) as u64;

// The same source rectangle is copied to both eyes. UNORM, not linear
// values passed through an sRGB attachment conversion.
fn paint(pixels: &mut [u32], pattern: bool) {
    pixels.fill(0xff000000);
    if pattern {
        for y in 840..1320 {
            let row = &mut pixels[y * EYE..][840..1320];
            if (1048..1112).contains(&y) {
                row.fill(0xff202020);
            } else {
                row[208..272].fill(0xff202020);
            }
        }
    }
}

pub(super) struct Draw {
    device: ash::Device,
    swap: khr::swapchain::Device,
    wait: khr::present_wait::Device,
    queue: vk::Queue,
    chain: vk::SwapchainKHR,
    buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    pool: vk::CommandPool,
    fence: vk::Fence,
    pending: bool,
}

impl Draw {
    pub(super) fn new(
        instance: &Instance,
        gpu: vk::PhysicalDevice,
        s: &khr::surface::Instance,
        surface: vk::SurfaceKHR,
    ) -> Result<Self> {
        // SAFETY: the acquired surface, GPU and instance stay live until Drop.
        unsafe {
            let caps = s.get_physical_device_surface_capabilities(gpu, surface)?;
            let usage = vk::ImageUsageFlags::TRANSFER_DST;
            if !caps.supported_usage_flags.contains(usage)
                || !caps
                    .supported_composite_alpha
                    .contains(vk::CompositeAlphaFlagsKHR::OPAQUE)
                || caps.current_extent != EXTENT
                || caps.current_transform != vk::SurfaceTransformFlagsKHR::IDENTITY
            {
                return Err(Unsupported);
            }
            let format = s
                .get_physical_device_surface_formats(gpu, surface)?
                .into_iter()
                .find(|f| {
                    matches!(
                        f.format,
                        vk::Format::B8G8R8A8_UNORM | vk::Format::R8G8B8A8_UNORM
                    ) && f.color_space == vk::ColorSpaceKHR::SRGB_NONLINEAR
                })
                .ok_or(Unsupported)?;
            let mut family = None;
            for (i, q) in instance
                .get_physical_device_queue_family_properties(gpu)
                .iter()
                .enumerate()
            {
                if q.queue_flags.contains(vk::QueueFlags::GRAPHICS)
                    && s.get_physical_device_surface_support(gpu, i as u32, surface)?
                {
                    family = Some(i as u32);
                    break;
                }
            }
            let family = family.ok_or(Unsupported)?;
            let queues = [vk::DeviceQueueCreateInfo::default()
                .queue_family_index(family)
                .queue_priorities(&[1.0])];
            let extensions = [
                khr::swapchain::NAME,
                khr::present_id::NAME,
                khr::present_wait::NAME,
            ]
            .map(|n| n.as_ptr());
            let mut id = vk::PhysicalDevicePresentIdFeaturesKHR::default().present_id(true);
            let mut wait = vk::PhysicalDevicePresentWaitFeaturesKHR::default().present_wait(true);
            let device = instance.create_device(
                gpu,
                &vk::DeviceCreateInfo::default()
                    .queue_create_infos(&queues)
                    .enabled_extension_names(&extensions)
                    .push_next(&mut id)
                    .push_next(&mut wait),
                None,
            )?;
            let mut draw = Self {
                queue: device.get_device_queue(family, 0),
                swap: khr::swapchain::Device::new(instance, &device),
                wait: khr::present_wait::Device::new(instance, &device),
                device,
                chain: vk::SwapchainKHR::null(),
                buffer: vk::Buffer::null(),
                memory: vk::DeviceMemory::null(),
                pool: vk::CommandPool::null(),
                fence: vk::Fence::null(),
                pending: false,
            };
            draw.chain = draw.swap.create_swapchain(
                &vk::SwapchainCreateInfoKHR::default()
                    .surface(surface)
                    .min_image_count(caps.min_image_count)
                    .image_format(format.format)
                    .image_color_space(format.color_space)
                    .image_extent(EXTENT)
                    .image_array_layers(1)
                    .image_usage(usage)
                    .pre_transform(caps.current_transform)
                    .composite_alpha(vk::CompositeAlphaFlagsKHR::OPAQUE)
                    .present_mode(vk::PresentModeKHR::FIFO),
                None,
            )?;
            let dev = &draw.device;
            draw.pool = dev.create_command_pool(
                &vk::CommandPoolCreateInfo::default().queue_family_index(family),
                None,
            )?;
            draw.fence = dev.create_fence(&vk::FenceCreateInfo::default(), None)?;
            draw.buffer = dev.create_buffer(
                &vk::BufferCreateInfo::default()
                    .size(BYTES)
                    .usage(vk::BufferUsageFlags::TRANSFER_SRC),
                None,
            )?;
            let req = dev.get_buffer_memory_requirements(draw.buffer);
            let mem = instance.get_physical_device_memory_properties(gpu);
            let flags =
                vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT;
            let index = (0..mem.memory_type_count)
                .find(|i| {
                    req.memory_type_bits & (1 << i) != 0
                        && mem.memory_types[*i as usize].property_flags.contains(flags)
                })
                .ok_or(Unsupported)?;
            draw.memory = dev.allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(req.size)
                    .memory_type_index(index),
                None,
            )?;
            dev.bind_buffer_memory(draw.buffer, draw.memory, 0)?;
            Ok(draw)
        }
    }

    pub(super) fn frame(&mut self, id: u64) -> Result<()> {
        let d = &self.device;
        // SAFETY: coherent host memory is only modified before submit or after
        // its fence. A fresh command buffer discards the whole acquired image.
        unsafe {
            let ptr = d.map_memory(self.memory, 0, BYTES, vk::MemoryMapFlags::empty())?;
            paint(
                std::slice::from_raw_parts_mut(ptr.cast(), EYE * EYE),
                id == 1,
            );
            d.unmap_memory(self.memory);
            let (index, _) = self.swap.acquire_next_image(
                self.chain,
                WAIT,
                vk::Semaphore::null(),
                self.fence,
            )?;
            self.pending = true;
            d.wait_for_fences(&[self.fence], true, WAIT)?;
            d.reset_fences(&[self.fence])?;
            let image = self.swap.get_swapchain_images(self.chain)?[index as usize];
            let cmd = d.allocate_command_buffers(
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(self.pool)
                    .command_buffer_count(1),
            )?[0];
            d.begin_command_buffer(cmd, &vk::CommandBufferBeginInfo::default())?;
            let color = vk::ImageAspectFlags::COLOR;
            let transfer = vk::PipelineStageFlags::TRANSFER;
            let write = vk::AccessFlags::TRANSFER_WRITE;
            let dst = vk::ImageLayout::TRANSFER_DST_OPTIMAL;
            let barrier = vk::ImageMemoryBarrier::default()
                .image(image)
                .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                .subresource_range(
                    vk::ImageSubresourceRange::default()
                        .aspect_mask(color)
                        .level_count(1)
                        .layer_count(1),
                );
            d.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::TOP_OF_PIPE,
                transfer,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &[barrier.new_layout(dst).dst_access_mask(write)],
            );
            let regions = [0, EYE as i32].map(|x| {
                vk::BufferImageCopy::default()
                    .image_subresource(
                        vk::ImageSubresourceLayers::default()
                            .aspect_mask(color)
                            .layer_count(1),
                    )
                    .image_offset(vk::Offset3D { x, y: 0, z: 0 })
                    .image_extent(vk::Extent3D {
                        width: EYE as u32,
                        height: EYE as u32,
                        depth: 1,
                    })
            });
            d.cmd_copy_buffer_to_image(cmd, self.buffer, image, dst, &regions);
            d.cmd_pipeline_barrier(
                cmd,
                transfer,
                vk::PipelineStageFlags::BOTTOM_OF_PIPE,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &[barrier
                    .old_layout(dst)
                    .new_layout(vk::ImageLayout::PRESENT_SRC_KHR)
                    .src_access_mask(write)],
            );
            d.end_command_buffer(cmd)?;
            d.queue_submit(
                self.queue,
                &[vk::SubmitInfo::default().command_buffers(&[cmd])],
                self.fence,
            )?;
            d.wait_for_fences(&[self.fence], true, WAIT)?;
            d.reset_fences(&[self.fence])?;
            let ids = [id];
            let mut present = vk::PresentIdKHR::default().present_ids(&ids);
            self.swap.queue_present(
                self.queue,
                &vk::PresentInfoKHR::default()
                    .swapchains(&[self.chain])
                    .image_indices(&[index])
                    .push_next(&mut present),
            )?;
            self.wait.wait_for_present(self.chain, id, WAIT)?;
        }
        Ok(())
    }
    pub(super) fn drain(&mut self) -> Result<()> {
        if self.pending {
            self.pending = false;
            // Vulkan provides no timeout for device idle. The independent
            // service deadline also covers driver calls during teardown.
            unsafe {
                self.device.device_wait_idle()?;
            }
        }
        Ok(())
    }
}

impl Drop for Draw {
    fn drop(&mut self) {
        let _ = self.drain();
        let d = &self.device;
        // SAFETY: all handles are owned here. Vulkan permits null destruction
        // handles for objects whose creation wasn't reached.
        unsafe {
            d.destroy_command_pool(self.pool, None);
            d.destroy_fence(self.fence, None);
            d.destroy_buffer(self.buffer, None);
            d.free_memory(self.memory, None);
            self.swap.destroy_swapchain(self.chain, None);
            d.destroy_device(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_dim_cross_then_black() {
        let mut pixels = vec![0; EYE * EYE];
        paint(&mut pixels, true);
        assert_eq!(pixels[1080 * EYE + 1080], 0xff202020);
        assert_eq!(pixels[0], 0xff000000);
        assert!(pixels.iter().all(|n| matches!(*n, 0xff000000 | 0xff202020)));
        paint(&mut pixels, false);
        assert!(pixels.iter().all(|n| *n == 0xff000000));
    }
}
