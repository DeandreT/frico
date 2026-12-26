// SPDX-License-Identifier: MIT
//! Render-pass clears and synchronized full-image readback for two swapchains.

use alloc::vec::Vec;
use core::ptr::{null, null_mut};

use crate::{
    abi::*,
    dispatch::call,
    gpu::Gpu,
    lifecycle::{Draw, Swapchain},
    pixels::Pattern,
    report::EyeReport,
};

#[derive(Default)]
pub(crate) struct EyeImages {
    pub swapchain: Swapchain,
    pub images: Vec<VkImage>,
}

#[derive(Default)]
struct Attachment {
    image: VkImage,
    view: VkImageView,
    framebuffer: VkFramebuffer,
}

pub(crate) struct Renderer<'a> {
    gpu: &'a Gpu<'a>,
    format: VkFormat,
    render_pass: VkRenderPass,
    command_pool: VkCommandPool,
    command: VkCommandBuffer,
    fence: VkFence,
    buffer: VkBuffer,
    memory: VkDeviceMemory,
    coherent: bool,
    eyes: [Vec<Attachment>; 2],
}

impl<'a> Renderer<'a> {
    pub(crate) fn create(
        gpu: &'a Gpu<'a>,
        format: VkFormat,
        eyes: &[EyeImages; 2],
    ) -> Result<Self, &'static str> {
        let mut renderer = Self {
            gpu,
            format,
            render_pass: null_mut(),
            command_pool: null_mut(),
            command: null_mut(),
            fence: null_mut(),
            buffer: null_mut(),
            memory: null_mut(),
            coherent: false,
            eyes: [Vec::new(), Vec::new()],
        };
        renderer.create_pass()?;
        for (eye, images) in eyes.iter().enumerate() {
            renderer.create_attachments(eye, images)?;
        }
        let bytes = eyes
            .iter()
            .map(|eye| eye_bytes(eye.swapchain))
            .max()
            .unwrap_or(0);
        renderer.create_staging(bytes)?;
        renderer.create_commands()?;
        Ok(renderer)
    }

    fn create_pass(&mut self) -> Result<(), &'static str> {
        let attachment = attachment_description(self.format);
        let color = VkAttachmentReference {
            attachment: 0,
            layout: VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
        };
        let subpass = VkSubpassDescription {
            pipelineBindPoint: VK_PIPELINE_BIND_POINT_GRAPHICS,
            colorAttachmentCount: 1,
            pColorAttachments: &color,
            ..Default::default()
        };
        let dependencies = subpass_dependencies();
        let info = VkRenderPassCreateInfo {
            sType: VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO,
            attachmentCount: 1,
            pAttachments: &attachment,
            subpassCount: 1,
            pSubpasses: &subpass,
            dependencyCount: dependencies.len() as u32,
            pDependencies: dependencies.as_ptr(),
            ..Default::default()
        };
        check(
            call!(self.gpu.fns().create_render_pass; self.gpu.device, &info, null(), &mut self.render_pass),
            "vkCreateRenderPass failed",
        )
    }

    fn create_attachments(&mut self, eye: usize, input: &EyeImages) -> Result<(), &'static str> {
        let vk = self.gpu.fns();
        for &image in &input.images {
            let info = VkImageViewCreateInfo {
                sType: VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
                image,
                viewType: VK_IMAGE_VIEW_TYPE_2D,
                format: self.format,
                subresourceRange: color_range(),
                ..Default::default()
            };
            self.eyes[eye].push(Attachment {
                image,
                ..Default::default()
            });
            let attachment = self.eyes[eye].last_mut().expect("attachment just inserted");
            check(
                call!(vk.create_image_view; self.gpu.device, &info, null(), &mut attachment.view),
                "vkCreateImageView failed",
            )?;
            let info = VkFramebufferCreateInfo {
                sType: VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO,
                renderPass: self.render_pass,
                attachmentCount: 1,
                pAttachments: &attachment.view,
                width: input.swapchain.width,
                height: input.swapchain.height,
                layers: 1,
                ..Default::default()
            };
            check(
                call!(vk.create_framebuffer; self.gpu.device, &info, null(), &mut attachment.framebuffer),
                "vkCreateFramebuffer failed",
            )?;
        }
        Ok(())
    }

    fn create_staging(&mut self, size: VkDeviceSize) -> Result<(), &'static str> {
        let vk = self.gpu.fns();
        let info = VkBufferCreateInfo {
            sType: VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
            size,
            usage: VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            sharingMode: VK_SHARING_MODE_EXCLUSIVE,
            ..Default::default()
        };
        check(
            call!(vk.create_buffer; self.gpu.device, &info, null(), &mut self.buffer),
            "vkCreateBuffer(staging) failed",
        )?;
        let mut requirements = VkMemoryRequirements::default();
        call!(vk.buffer_requirements; self.gpu.device, self.buffer, &mut requirements);
        let properties = self.gpu.memory_props();
        let memory = |mask| {
            properties
                .memoryTypes
                .iter()
                .take(properties.memoryTypeCount as usize)
                .enumerate()
                .position(|(i, kind)| {
                    requirements.memoryTypeBits & (1 << i) != 0 && kind.propertyFlags & mask == mask
                })
        };
        let coherent =
            memory(VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        self.coherent = coherent.is_some();
        let index = coherent
            .or_else(|| memory(VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT))
            .ok_or("no host-visible Vulkan memory type for readback")?;
        let info = VkMemoryAllocateInfo {
            sType: VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
            allocationSize: requirements.size,
            memoryTypeIndex: index as u32,
            ..Default::default()
        };
        let msg = "staging buffer memory allocation/bind failed";
        check(
            call!(vk.allocate_memory; self.gpu.device, &info, null(), &mut self.memory),
            msg,
        )?;
        check(
            call!(vk.bind_buffer_memory; self.gpu.device, self.buffer, self.memory, 0),
            msg,
        )
    }

    fn create_commands(&mut self) -> Result<(), &'static str> {
        let vk = self.gpu.fns();
        let pool = VkCommandPoolCreateInfo {
            sType: VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
            flags: VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
            queueFamilyIndex: self.gpu.queue_family,
            ..Default::default()
        };
        check(
            call!(vk.create_pool; self.gpu.device, &pool, null(), &mut self.command_pool),
            "vkCreateCommandPool failed",
        )?;
        let command = VkCommandBufferAllocateInfo {
            sType: VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
            commandPool: self.command_pool,
            level: VK_COMMAND_BUFFER_LEVEL_PRIMARY,
            commandBufferCount: 1,
            ..Default::default()
        };
        check(
            call!(vk.allocate_commands; self.gpu.device, &command, &mut self.command),
            "vkAllocateCommandBuffers failed",
        )?;
        let fence = VkFenceCreateInfo {
            sType: VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
            ..Default::default()
        };
        check(
            call!(vk.create_fence; self.gpu.device, &fence, null(), &mut self.fence),
            "vkCreateFence failed",
        )
    }

    pub(crate) fn render(
        &self,
        eye: usize,
        index: u32,
        swapchain: Swapchain,
        report: &mut EyeReport,
    ) -> Draw {
        let Some(attachment) = self.eyes[eye].get(index as usize) else {
            return Draw::Complete(false);
        };
        let (width, height) = (swapchain.width, swapchain.height);
        if width == 0 || height == 0 {
            return Draw::Complete(false);
        }
        #[cfg(not(feature = "fex-visible"))]
        let pattern = Pattern::new(eye, width, height);
        #[cfg(feature = "fex-visible")]
        let pattern = {
            static WORDS: std::sync::OnceLock<Option<[u8; 8]>> = std::sync::OnceLock::new();
            let Some(bytes) =
                WORDS.get_or_init(|| std::fs::read("/challenge").ok()?.try_into().ok())
            else {
                return Draw::Complete(false);
            };
            if (width, height) != (896, 1007) {
                return Draw::Complete(false);
            }
            let start = eye * 4;
            let word = u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
            if word & 0x81000081 != 1 {
                return Draw::Complete(false);
            }
            Pattern::guarded(eye, word)
        };
        if !self.record(attachment, &pattern, width, height) {
            return Draw::Complete(false);
        }
        let vk = self.gpu.fns();
        let submit = VkSubmitInfo {
            sType: VK_STRUCTURE_TYPE_SUBMIT_INFO,
            commandBufferCount: 1,
            pCommandBuffers: &self.command,
            ..Default::default()
        };
        if call!(vk.submit; self.gpu.queue, 1, &submit, self.fence) != VK_SUCCESS {
            return Draw::Complete(false);
        }
        report.render_submitted = true;
        if call!(vk.wait_fence; self.gpu.device, 1, &self.fence, VK_TRUE, 15_000_000_000)
            != VK_SUCCESS
        {
            return Draw::Pending;
        }

        let bytes = eye_bytes(swapchain);
        let mapped_size = if self.coherent {
            bytes
        } else {
            VK_WHOLE_SIZE as VkDeviceSize
        };
        let mut mapped = null_mut();
        if call!(vk.map_memory; self.gpu.device, self.memory, 0, mapped_size, 0, &mut mapped)
            != VK_SUCCESS
        {
            return Draw::Complete(false);
        }
        let verified = !mapped.is_null() && self.invalidate_if_needed() && {
            // SAFETY: the host-read barrier, fence and any invalidation have
            // completed; the mapped allocation covers the entire packed image.
            let data = unsafe { core::slice::from_raw_parts(mapped.cast::<u8>(), bytes as usize) };
            let bgra = matches!(
                self.format,
                VK_FORMAT_B8G8R8A8_UNORM | VK_FORMAT_B8G8R8A8_SRGB
            );
            pattern.verify(data, width, height, bgra, report)
        };
        call!(vk.unmap_memory; self.gpu.device, self.memory);
        Draw::Complete(verified)
    }

    fn invalidate_if_needed(&self) -> bool {
        if self.coherent {
            return true;
        }
        if self.gpu.invalidate.is_none() {
            return false;
        }
        let range = VkMappedMemoryRange {
            sType: VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE,
            memory: self.memory,
            offset: 0,
            size: VK_WHOLE_SIZE as VkDeviceSize,
            ..Default::default()
        };
        call!(self.gpu.invalidate; self.gpu.device, 1, &range) == VK_SUCCESS
    }

    fn record(&self, attachment: &Attachment, pattern: &Pattern, width: u32, height: u32) -> bool {
        #[cfg(feature = "visible-capture")]
        let Some((bg_rects, bg_count, center_rect)) = visible_clear_batches(pattern, width, height)
        else {
            return false;
        };
        let vk = self.gpu.fns();
        if call!(vk.reset_fence; self.gpu.device, 1, &self.fence) != VK_SUCCESS
            || call!(vk.reset_command; self.command, 0) != VK_SUCCESS
        {
            return false;
        }
        let begin = VkCommandBufferBeginInfo {
            sType: VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
            flags: VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
            ..Default::default()
        };
        if call!(vk.begin_command; self.command, &begin) != VK_SUCCESS {
            return false;
        }
        #[cfg(not(feature = "visible-capture"))]
        let background = VkClearValue {
            color: VkClearColorValue {
                float32: pattern.background,
            },
        };
        #[cfg(feature = "visible-capture")]
        let pass = VkRenderPassBeginInfo {
            sType: VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO,
            renderPass: self.render_pass,
            framebuffer: attachment.framebuffer,
            renderArea: rect(0, 0, width, height),
            clearValueCount: 0,
            pClearValues: null(),
            ..Default::default()
        };
        #[cfg(not(feature = "visible-capture"))]
        let pass = VkRenderPassBeginInfo {
            sType: VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO,
            renderPass: self.render_pass,
            framebuffer: attachment.framebuffer,
            renderArea: rect(0, 0, width, height),
            clearValueCount: 1,
            pClearValues: &background,
            ..Default::default()
        };
        call!(vk.begin_render_pass; self.command, &pass, VK_SUBPASS_CONTENTS_INLINE);
        #[cfg(feature = "visible-capture")]
        {
            if bg_count > 0 {
                let bg_clear = color_clear(pattern.background);
                call!(vk.clear_attachments; self.command, 1, &bg_clear, bg_count, bg_rects.as_ptr());
            }
            #[cfg(feature = "fex-visible")]
            for alternate in [false, true] {
                // Only two bridge calls for the grid. Rectangles are disjoint,
                // so batching by color cannot expose an intermediate clear.
                let mut tiles = [center_rect; 32];
                let mut count = 0;
                let mut color = pattern.center;
                for index in 0..32 {
                    let cell = pattern.cell(index);
                    if (cell != pattern.center) == alternate {
                        color = cell;
                        tiles[count] = challenge_rect(pattern, index);
                        count += 1;
                    }
                }
                if count != 0 {
                    let clear = color_clear(color);
                    call!(vk.clear_attachments; self.command, 1, &clear, count as u32, tiles.as_ptr());
                }
            }
            #[cfg(not(feature = "fex-visible"))]
            {
                let center = color_clear(pattern.center);
                call!(vk.clear_attachments; self.command, 1, &center, 1, &center_rect);
            }
        }
        #[cfg(not(feature = "visible-capture"))]
        {
            let center = color_clear(pattern.center);
            let area = VkClearRect {
                rect: rect(pattern.x, pattern.y, pattern.width, pattern.height),
                baseArrayLayer: 0,
                layerCount: 1,
            };
            call!(vk.clear_attachments; self.command, 1, &center, 1, &area);
        }
        call!(vk.end_render_pass; self.command);
        let copy = VkBufferImageCopy {
            imageSubresource: VkImageSubresourceLayers {
                aspectMask: VK_IMAGE_ASPECT_COLOR_BIT,
                mipLevel: 0,
                baseArrayLayer: 0,
                layerCount: 1,
            },
            imageExtent: VkExtent3D {
                width,
                height,
                depth: 1,
            },
            ..Default::default()
        };
        call!(vk.copy_image_to_buffer; self.command, attachment.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, self.buffer, 1, &copy);
        // Restore the layout expected by the OpenXR compositor before release.
        let barrier = VkImageMemoryBarrier {
            sType: VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
            srcAccessMask: VK_ACCESS_TRANSFER_READ_BIT,
            dstAccessMask: VK_ACCESS_COLOR_ATTACHMENT_READ_BIT
                | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
            oldLayout: VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
            newLayout: VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
            srcQueueFamilyIndex: VK_QUEUE_FAMILY_IGNORED as u32,
            dstQueueFamilyIndex: VK_QUEUE_FAMILY_IGNORED as u32,
            image: attachment.image,
            subresourceRange: color_range(),
            ..Default::default()
        };
        let readback = VkBufferMemoryBarrier {
            sType: VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER,
            srcAccessMask: VK_ACCESS_TRANSFER_WRITE_BIT,
            dstAccessMask: VK_ACCESS_HOST_READ_BIT,
            srcQueueFamilyIndex: VK_QUEUE_FAMILY_IGNORED as u32,
            dstQueueFamilyIndex: VK_QUEUE_FAMILY_IGNORED as u32,
            buffer: self.buffer,
            offset: 0,
            size: u64::from(width) * u64::from(height) * 4,
            ..Default::default()
        };
        call!(vk.barrier; self.command, VK_PIPELINE_STAGE_TRANSFER_BIT,
            VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT | VK_PIPELINE_STAGE_HOST_BIT,
            0, 0, null(), 1, &readback, 1, &barrier);
        call!(vk.end_command; self.command) == VK_SUCCESS
    }
}

impl Drop for Renderer<'_> {
    fn drop(&mut self) {
        let vk = self.gpu.fns();
        let device = self.gpu.device;
        call!(vk.idle; device);
        if !self.fence.is_null() {
            call!(vk.destroy_fence; device, self.fence, null());
        }
        if !self.command_pool.is_null() {
            call!(vk.destroy_pool; device, self.command_pool, null());
        }
        if !self.buffer.is_null() {
            call!(vk.destroy_buffer; device, self.buffer, null());
        }
        if !self.memory.is_null() {
            call!(vk.free_memory; device, self.memory, null());
        }
        for attachment in self.eyes.iter().flatten() {
            if !attachment.framebuffer.is_null() {
                call!(vk.destroy_framebuffer; device, attachment.framebuffer, null());
            }
            if !attachment.view.is_null() {
                call!(vk.destroy_image_view; device, attachment.view, null());
            }
        }
        if !self.render_pass.is_null() {
            call!(vk.destroy_render_pass; device, self.render_pass, null());
        }
    }
}

fn attachment_description(format: VkFormat) -> VkAttachmentDescription {
    VkAttachmentDescription {
        format,
        samples: VK_SAMPLE_COUNT_1_BIT,
        loadOp: if cfg!(feature = "visible-capture") {
            VK_ATTACHMENT_LOAD_OP_DONT_CARE
        } else {
            VK_ATTACHMENT_LOAD_OP_CLEAR
        },
        storeOp: VK_ATTACHMENT_STORE_OP_STORE,
        stencilLoadOp: VK_ATTACHMENT_LOAD_OP_DONT_CARE,
        stencilStoreOp: VK_ATTACHMENT_STORE_OP_DONT_CARE,
        initialLayout: VK_IMAGE_LAYOUT_UNDEFINED,
        finalLayout: VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
        ..Default::default()
    }
}

fn subpass_dependencies() -> [VkSubpassDependency; 2] {
    [
        VkSubpassDependency {
            srcSubpass: VK_SUBPASS_EXTERNAL as u32,
            dstSubpass: 0,
            srcStageMask: VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
            dstStageMask: VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
            srcAccessMask: 0,
            dstAccessMask: VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
            ..Default::default()
        },
        VkSubpassDependency {
            srcSubpass: 0,
            dstSubpass: VK_SUBPASS_EXTERNAL as u32,
            srcStageMask: VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
            dstStageMask: VK_PIPELINE_STAGE_TRANSFER_BIT,
            srcAccessMask: VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
            dstAccessMask: VK_ACCESS_TRANSFER_READ_BIT,
            ..Default::default()
        },
    ]
}

fn color_clear(color: [f32; 4]) -> VkClearAttachment {
    VkClearAttachment {
        aspectMask: VK_IMAGE_ASPECT_COLOR_BIT,
        colorAttachment: 0,
        clearValue: VkClearValue {
            color: VkClearColorValue { float32: color },
        },
    }
}

#[cfg(feature = "fex-visible")]
fn challenge_rect(pattern: &Pattern, index: u32) -> VkClearRect {
    let (col, row) = (index % 8, index / 8);
    // Pad the four exterior edges, without moving any interior cell boundary.
    let edge = |i: u32, n: u32, length: u32| match i {
        0 => 0,
        k if k == n => length,
        k => 4 + k * (length - 8) / n,
    };
    let x = edge(col, 8, pattern.width);
    let y = edge(row, 4, pattern.height);
    VkClearRect {
        rect: rect(
            pattern.x + x,
            pattern.y + y,
            edge(col + 1, 8, pattern.width) - x,
            edge(row + 1, 4, pattern.height) - y,
        ),
        baseArrayLayer: 0,
        layerCount: 1,
    }
}

#[cfg(all(feature = "fex-visible", test))]
#[test]
fn challenge_partition_matches_full_odd_height_readback() {
    for eye in 0..2 {
        let p = Pattern::guarded(eye, [0x427cd235, 0x56240f6b][eye]);
        for bgra in [false, true] {
            let mut data = Pattern::channels(p.background, bgra).repeat(896 * 1007);
            for i in 0..32 {
                let r = challenge_rect(&p, i).rect;
                for y in r.offset.y as u32..r.offset.y as u32 + r.extent.height {
                    for x in r.offset.x as u32..r.offset.x as u32 + r.extent.width {
                        let n = ((y * 896 + x) * 4) as usize;
                        assert_eq!(data[n..n + 4], Pattern::channels(p.background, bgra));
                        data[n..n + 4].copy_from_slice(&Pattern::channels(p.cell(i), bgra));
                    }
                }
            }
            let mut report = EyeReport::default();
            assert!(p.verify(&data, 896, 1007, bgra, &mut report));
            assert_eq!(
                (report.bg_pixels_verified, report.center_pixels_verified),
                (669256, 233016)
            );
            assert_eq!(
                report.pixel_fnv1a,
                [
                    [0x95295db2215c70e5, 0x4f1849f81956df85],
                    [0x6ea7391177488025, 0x1c17e1cb9750c365]
                ][bgra as usize][eye]
            );
            let n = 4 * (500 * 896 + 224);
            data[n] ^= 1;
            assert!(!p.verify(&data, 896, 1007, bgra, &mut report));
            data[n] ^= 1;
            for index in [0, 495 * 896 + 895, 496 * 896 + 220, 1006 * 896 + 675] {
                data[4 * index + 3] ^= 1;
                assert!(!p.verify(&data, 896, 1007, bgra, &mut report));
                data[4 * index + 3] ^= 1;
            }
            data[4 * (1006 * 896 + 895)] ^= 1;
            assert!(!p.verify(&data, 896, 1007, bgra, &mut report));
        }
    }
}

#[cfg(any(feature = "visible-capture", test))]
fn visible_clear_batches(
    pattern: &Pattern,
    width: u32,
    height: u32,
) -> Option<([VkClearRect; 4], u32, VkClearRect)> {
    let (regions, len) = pattern.clear_regions(width, height);
    if len == 0 {
        return None;
    }
    let mut bg_rects = [VkClearRect::default(); 4];
    let mut bg_count = 0usize;
    let mut center_rect = None;
    for region in &regions[..len] {
        let clear_rect = VkClearRect {
            rect: rect(
                region.rect.x,
                region.rect.y,
                region.rect.width,
                region.rect.height,
            ),
            baseArrayLayer: 0,
            layerCount: 1,
        };
        if region.color == pattern.background {
            if bg_count >= bg_rects.len() {
                return None;
            }
            bg_rects[bg_count] = clear_rect;
            bg_count += 1;
        } else if region.color == pattern.center && center_rect.is_none() {
            center_rect = Some(clear_rect);
        } else {
            return None;
        }
    }
    Some((bg_rects, bg_count as u32, center_rect?))
}

fn eye_bytes(swapchain: Swapchain) -> u64 {
    u64::from(swapchain.width) * u64::from(swapchain.height) * 4
}

fn color_range() -> VkImageSubresourceRange {
    VkImageSubresourceRange {
        aspectMask: VK_IMAGE_ASPECT_COLOR_BIT,
        baseMipLevel: 0,
        levelCount: 1,
        baseArrayLayer: 0,
        layerCount: 1,
    }
}

fn rect(x: u32, y: u32, width: u32, height: u32) -> VkRect2D {
    VkRect2D {
        offset: VkOffset2D {
            x: x as i32,
            y: y as i32,
        },
        extent: VkExtent2D { width, height },
    }
}

fn check(code: VkResult, message: &'static str) -> Result<(), &'static str> {
    if code == VK_SUCCESS {
        Ok(())
    } else {
        Err(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_pass_load_op_and_dependencies_match_feature_mode() {
        let attachment = attachment_description(VK_FORMAT_R8G8B8A8_UNORM);
        let expected_load_op = if cfg!(feature = "visible-capture") {
            VK_ATTACHMENT_LOAD_OP_DONT_CARE
        } else {
            VK_ATTACHMENT_LOAD_OP_CLEAR
        };
        assert_eq!(attachment.loadOp, expected_load_op);
        assert_eq!(attachment.storeOp, VK_ATTACHMENT_STORE_OP_STORE);
        assert_eq!(attachment.initialLayout, VK_IMAGE_LAYOUT_UNDEFINED);
        assert_eq!(attachment.finalLayout, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);

        let deps = subpass_dependencies();
        assert_eq!(deps[0].srcSubpass, VK_SUBPASS_EXTERNAL as u32);
        assert_eq!(deps[0].dstSubpass, 0);
        assert_eq!(
            deps[0].srcStageMask,
            VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT
        );
        assert_eq!(
            deps[0].dstStageMask,
            VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT
        );
        assert_eq!(deps[0].srcAccessMask, 0);
        assert_eq!(deps[0].dstAccessMask, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT);
        assert_eq!(deps[1].srcSubpass, 0);
        assert_eq!(deps[1].dstSubpass, VK_SUBPASS_EXTERNAL as u32);
        assert_eq!(
            deps[1].srcStageMask,
            VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT
        );
        assert_eq!(deps[1].dstStageMask, VK_PIPELINE_STAGE_TRANSFER_BIT);
        assert_eq!(deps[1].srcAccessMask, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT);
        assert_eq!(deps[1].dstAccessMask, VK_ACCESS_TRANSFER_READ_BIT);
    }

    #[test]
    fn visible_clear_batches_emit_valid_non_overlapping_vk_rects() {
        for (width, height) in [
            (1, 1),
            (1, 5),
            (5, 1),
            (2, 3),
            (3, 2),
            (4, 4),
            (15, 16),
            (16, 15),
            (896, 1007),
        ] {
            for eye in 0..2 {
                let pattern = Pattern::new(eye, width, height);
                let (bg_rects, bg_count, center_rect) =
                    visible_clear_batches(&pattern, width, height)
                        .expect("valid extent must produce visible clear batches");
                let total = (width as usize) * (height as usize);
                let mut image = alloc::vec![0_u8; total * 4];
                let mut writes = alloc::vec![0_u8; total];
                let mut paint = |clear_rect: VkClearRect, color: [f32; 4]| {
                    assert_eq!(clear_rect.baseArrayLayer, 0);
                    assert_eq!(clear_rect.layerCount, 1);
                    let r = clear_rect.rect;
                    assert!(r.offset.x >= 0 && r.offset.y >= 0);
                    assert!(r.extent.width > 0 && r.extent.height > 0);
                    let x0 = r.offset.x as u32;
                    let y0 = r.offset.y as u32;
                    assert!(x0 + r.extent.width <= width && y0 + r.extent.height <= height);
                    let bytes = Pattern::channels(color, false);
                    for y in y0..y0 + r.extent.height {
                        for x in x0..x0 + r.extent.width {
                            let idx = y as usize * width as usize + x as usize;
                            writes[idx] = writes[idx].saturating_add(1);
                            image[idx * 4..idx * 4 + 4].copy_from_slice(&bytes);
                        }
                    }
                };
                for &bg_rect in &bg_rects[..bg_count as usize] {
                    paint(bg_rect, pattern.background);
                }
                paint(center_rect, pattern.center);
                assert!(writes.iter().all(|&count| count == 1));
                if width > 1 || height > 1 {
                    let mut report = EyeReport::default();
                    assert!(pattern.verify(&image, width, height, false, &mut report));
                    assert_eq!(report.mismatched_pixels, 0);
                    if (width, height) == (896, 1007) {
                        assert_eq!(bg_count, 4);
                        let expected_hash = if eye == 0 {
                            0x4865df2df1edae25
                        } else {
                            0x0a76670a0e0cdb25
                        };
                        assert_eq!(report.pixel_fnv1a, expected_hash);
                    }
                } else {
                    assert_eq!(bg_count, 0);
                }
            }
        }
        assert!(visible_clear_batches(&Pattern::new(0, 0, 0), 0, 0).is_none());
        assert!(visible_clear_batches(&Pattern::new(0, 0, 16), 0, 16).is_none());
        assert!(visible_clear_batches(&Pattern::new(0, 16, 0), 16, 0).is_none());
    }
}
