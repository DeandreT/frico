// SPDX-License-Identifier: MIT

use crate::{abi::*, pixels, put};
use ash::{Device, Instance, vk};
use std::ffi::CStr;

const FORMAT: vk::Format = vk::Format::R8G8B8A8_UNORM;
pub(crate) struct Pattern<'a> {
    pub shaders: [&'a [u32]; 2],
    pub reversed: bool,
    pub fence_ns: u64,
}
const DEVICE_CALLS: &[&CStr] = &[
    c"vkDestroyDevice",
    c"vkGetDeviceQueue",
    c"vkCreateImage",
    c"vkDestroyImage",
    c"vkGetImageMemoryRequirements",
    c"vkAllocateMemory",
    c"vkFreeMemory",
    c"vkBindImageMemory",
    c"vkCreateImageView",
    c"vkDestroyImageView",
    c"vkCreateBuffer",
    c"vkDestroyBuffer",
    c"vkGetBufferMemoryRequirements",
    c"vkBindBufferMemory",
    c"vkMapMemory",
    c"vkUnmapMemory",
    c"vkInvalidateMappedMemoryRanges",
    c"vkCreateRenderPass",
    c"vkDestroyRenderPass",
    c"vkCreateFramebuffer",
    c"vkDestroyFramebuffer",
    c"vkCreateShaderModule",
    c"vkDestroyShaderModule",
    c"vkCreatePipelineLayout",
    c"vkDestroyPipelineLayout",
    c"vkCreateGraphicsPipelines",
    c"vkDestroyPipeline",
    c"vkCreateCommandPool",
    c"vkDestroyCommandPool",
    c"vkAllocateCommandBuffers",
    c"vkBeginCommandBuffer",
    c"vkEndCommandBuffer",
    c"vkCmdBeginRenderPass",
    c"vkCmdEndRenderPass",
    c"vkCmdBindPipeline",
    c"vkCmdSetViewport",
    c"vkCmdSetScissor",
    c"vkCmdPushConstants",
    c"vkCmdDraw",
    c"vkCmdCopyImageToBuffer",
    c"vkCmdPipelineBarrier",
    c"vkCreateFence",
    c"vkDestroyFence",
    c"vkQueueSubmit",
    c"vkWaitForFences",
];

struct Objects<'a> {
    dev: &'a Device,
    image: vk::Image,
    image_memory: vk::DeviceMemory,
    view: vk::ImageView,
    buffer: vk::Buffer,
    buffer_memory: vk::DeviceMemory,
    pass: vk::RenderPass,
    frame: vk::Framebuffer,
    vertex: vk::ShaderModule,
    fragment: vk::ShaderModule,
    pipeline_layout: vk::PipelineLayout,
    pipeline: vk::Pipeline,
    pool: vk::CommandPool,
    fence: vk::Fence,
    mapped: bool,
    pending: bool,
}

macro_rules! handles {
    ($dev:ident; $($field:ident: $ty:path => $destroy:ident),+ $(,)?) => {
        fn objects($dev: &Device) -> Objects<'_> {
            Objects { dev: $dev, $($field: <$ty>::null()),+, mapped: false, pending: false }
        }
        impl Drop for Objects<'_> {
            fn drop(&mut self) {
                if self.pending { return; }
                // Only successfully created objects are non-null. The submission
                // completed or the device is lost, so objects are no longer in use.
                unsafe {
                    if self.mapped { self.dev.unmap_memory(self.buffer_memory); }
                    $(if self.$field != <$ty>::null() { self.dev.$destroy(self.$field, None); })+
                    self.dev.destroy_device(None);
                }
            }
        }
    };
}
handles!(dev;
    fence: vk::Fence => destroy_fence,
    pool: vk::CommandPool => destroy_command_pool,
    pipeline: vk::Pipeline => destroy_pipeline,
    pipeline_layout: vk::PipelineLayout => destroy_pipeline_layout,
    fragment: vk::ShaderModule => destroy_shader_module,
    vertex: vk::ShaderModule => destroy_shader_module,
    frame: vk::Framebuffer => destroy_framebuffer,
    pass: vk::RenderPass => destroy_render_pass,
    buffer: vk::Buffer => destroy_buffer,
    buffer_memory: vk::DeviceMemory => free_memory,
    view: vk::ImageView => destroy_image_view,
    image: vk::Image => destroy_image,
    image_memory: vk::DeviceMemory => free_memory,
);

fn checked<T>(result: Result<T, vk::Result>, call: &str) -> Result<T, String> {
    result.map_err(|rc| format!("{call}: {}", rc.as_raw()))
}

unsafe extern "C" {
    fn gfx_shader_words(fragment: bool, count: *mut usize) -> *const u32;
}

pub(crate) fn shader(fragment: bool) -> &'static [u32] {
    let mut count = 0;
    // The adapter returns an immutable static array from the checked-in SPIR-V header.
    let words = unsafe { gfx_shader_words(fragment, &mut count) };
    unsafe { std::slice::from_raw_parts(words, count) }
}

fn memory_type(
    mp: &vk::PhysicalDeviceMemoryProperties,
    bits: u32,
    required: vk::MemoryPropertyFlags,
    preferred: vk::MemoryPropertyFlags,
) -> Option<(u32, vk::MemoryPropertyFlags)> {
    let available = mp
        .memory_types
        .iter()
        .take(mp.memory_type_count as usize)
        .enumerate()
        .filter(|(i, m)| bits & (1 << i) != 0 && m.property_flags.contains(required));
    available
        .clone()
        .find(|(_, m)| m.property_flags.contains(preferred))
        .or_else(|| available.into_iter().next())
        .map(|(i, m)| (i as u32, m.property_flags))
}

fn setup_buffers(
    objects: &mut Objects<'_>,
    extent: vk::Extent3D,
    mp: &vk::PhysicalDeviceMemoryProperties,
) -> Result<bool, String> {
    let d = objects.dev;
    let bytes = u64::from(extent.width) * u64::from(extent.height) * 4;
    let image = vk::ImageCreateInfo::default()
        .image_type(vk::ImageType::TYPE_2D)
        .format(FORMAT)
        .extent(extent)
        .mip_levels(1)
        .array_layers(1)
        .samples(vk::SampleCountFlags::TYPE_1)
        .tiling(vk::ImageTiling::OPTIMAL)
        // Turnip UBWC does not support STORAGE_IMAGE.
        .usage(vk::ImageUsageFlags::COLOR_ATTACHMENT | vk::ImageUsageFlags::TRANSFER_SRC);
    // These calls share a live device and all resources are tracked by Objects.
    objects.image = checked(
        unsafe { d.create_image(&image, None) },
        "vkCreateImage failed",
    )?;
    let req = unsafe { d.get_image_memory_requirements(objects.image) };
    let (index, _) = memory_type(
        mp,
        req.memory_type_bits,
        vk::MemoryPropertyFlags::DEVICE_LOCAL,
        vk::MemoryPropertyFlags::empty(),
    )
    .ok_or("no DEVICE_LOCAL memory type for stereo image")?;
    let memory = vk::MemoryAllocateInfo::default()
        .allocation_size(req.size)
        .memory_type_index(index);
    objects.image_memory = checked(
        unsafe { d.allocate_memory(&memory, None) },
        "image memory alloc/bind failed",
    )?;
    checked(
        unsafe { d.bind_image_memory(objects.image, objects.image_memory, 0) },
        "image memory alloc/bind failed",
    )?;
    let color = vk::ImageSubresourceRange::default()
        .aspect_mask(vk::ImageAspectFlags::COLOR)
        .level_count(1)
        .layer_count(1);
    let view = vk::ImageViewCreateInfo::default()
        .image(objects.image)
        .view_type(vk::ImageViewType::TYPE_2D)
        .format(FORMAT)
        .subresource_range(color);
    objects.view = checked(
        unsafe { d.create_image_view(&view, None) },
        "vkCreateImageView failed",
    )?;
    let buffer = vk::BufferCreateInfo::default()
        .size(bytes)
        .usage(vk::BufferUsageFlags::TRANSFER_DST);
    objects.buffer = checked(
        unsafe { d.create_buffer(&buffer, None) },
        "vkCreateBuffer failed",
    )?;
    let req = unsafe { d.get_buffer_memory_requirements(objects.buffer) };
    let (index, flags) = memory_type(
        mp,
        req.memory_type_bits,
        vk::MemoryPropertyFlags::HOST_VISIBLE,
        vk::MemoryPropertyFlags::HOST_COHERENT,
    )
    .ok_or("no HOST_VISIBLE memory type for readback buffer")?;
    let memory = vk::MemoryAllocateInfo::default()
        .allocation_size(req.size)
        .memory_type_index(index);
    objects.buffer_memory = checked(
        unsafe { d.allocate_memory(&memory, None) },
        "staging buffer memory alloc/bind failed",
    )?;
    checked(
        unsafe { d.bind_buffer_memory(objects.buffer, objects.buffer_memory, 0) },
        "staging buffer memory alloc/bind failed",
    )?;
    Ok(flags.contains(vk::MemoryPropertyFlags::HOST_COHERENT))
}

fn setup_pipeline(
    o: &mut Objects<'_>,
    extent: vk::Extent3D,
    shaders: [&[u32]; 2],
) -> Result<(), String> {
    let d = o.dev;
    let attachment = vk::AttachmentDescription::default()
        .format(FORMAT)
        .samples(vk::SampleCountFlags::TYPE_1)
        .load_op(vk::AttachmentLoadOp::CLEAR)
        .store_op(vk::AttachmentStoreOp::STORE)
        .stencil_load_op(vk::AttachmentLoadOp::DONT_CARE)
        .stencil_store_op(vk::AttachmentStoreOp::DONT_CARE)
        .initial_layout(vk::ImageLayout::UNDEFINED)
        .final_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL);
    let refs = [vk::AttachmentReference::default()
        .attachment(0)
        .layout(vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL)];
    let subpass = vk::SubpassDescription::default()
        .pipeline_bind_point(vk::PipelineBindPoint::GRAPHICS)
        .color_attachments(&refs);
    let deps = [
        vk::SubpassDependency::default()
            .src_subpass(vk::SUBPASS_EXTERNAL)
            .dst_subpass(0)
            .src_stage_mask(vk::PipelineStageFlags::COLOR_ATTACHMENT_OUTPUT)
            .dst_stage_mask(vk::PipelineStageFlags::COLOR_ATTACHMENT_OUTPUT)
            .dst_access_mask(vk::AccessFlags::COLOR_ATTACHMENT_WRITE),
        vk::SubpassDependency::default()
            .src_subpass(0)
            .dst_subpass(vk::SUBPASS_EXTERNAL)
            .src_stage_mask(vk::PipelineStageFlags::COLOR_ATTACHMENT_OUTPUT)
            .dst_stage_mask(vk::PipelineStageFlags::TRANSFER)
            .src_access_mask(vk::AccessFlags::COLOR_ATTACHMENT_WRITE)
            .dst_access_mask(vk::AccessFlags::TRANSFER_READ),
    ];
    let pass = vk::RenderPassCreateInfo::default()
        .attachments(std::slice::from_ref(&attachment))
        .subpasses(std::slice::from_ref(&subpass))
        .dependencies(&deps);
    o.pass = checked(
        unsafe { d.create_render_pass(&pass, None) },
        "vkCreateRenderPass failed",
    )?;
    let frame = vk::FramebufferCreateInfo::default()
        .render_pass(o.pass)
        .attachments(std::slice::from_ref(&o.view))
        .width(extent.width)
        .height(extent.height)
        .layers(1);
    o.frame = checked(
        unsafe { d.create_framebuffer(&frame, None) },
        "vkCreateFramebuffer failed",
    )?;
    o.vertex = checked(
        unsafe {
            d.create_shader_module(
                &vk::ShaderModuleCreateInfo::default().code(shaders[0]),
                None,
            )
        },
        "vkCreateShaderModule failed",
    )?;
    o.fragment = checked(
        unsafe {
            d.create_shader_module(
                &vk::ShaderModuleCreateInfo::default().code(shaders[1]),
                None,
            )
        },
        "vkCreateShaderModule failed",
    )?;
    let constants = [vk::PushConstantRange::default()
        .stage_flags(vk::ShaderStageFlags::FRAGMENT)
        .size(16)];
    let layout = vk::PipelineLayoutCreateInfo::default().push_constant_ranges(&constants);
    o.pipeline_layout = checked(
        unsafe { d.create_pipeline_layout(&layout, None) },
        "vkCreatePipelineLayout failed",
    )?;
    let stages = [
        vk::PipelineShaderStageCreateInfo::default()
            .stage(vk::ShaderStageFlags::VERTEX)
            .module(o.vertex)
            .name(c"main"),
        vk::PipelineShaderStageCreateInfo::default()
            .stage(vk::ShaderStageFlags::FRAGMENT)
            .module(o.fragment)
            .name(c"main"),
    ];
    let vertex = vk::PipelineVertexInputStateCreateInfo::default();
    let assembly = vk::PipelineInputAssemblyStateCreateInfo::default()
        .topology(vk::PrimitiveTopology::TRIANGLE_LIST);
    let viewport = vk::PipelineViewportStateCreateInfo::default()
        .viewport_count(1)
        .scissor_count(1);
    let dynamic_states = [vk::DynamicState::VIEWPORT, vk::DynamicState::SCISSOR];
    let dynamic = vk::PipelineDynamicStateCreateInfo::default().dynamic_states(&dynamic_states);
    let raster = vk::PipelineRasterizationStateCreateInfo::default()
        .polygon_mode(vk::PolygonMode::FILL)
        .cull_mode(vk::CullModeFlags::NONE)
        .front_face(vk::FrontFace::COUNTER_CLOCKWISE)
        .line_width(1.0);
    let sampling = vk::PipelineMultisampleStateCreateInfo::default()
        .rasterization_samples(vk::SampleCountFlags::TYPE_1);
    let attachment = [vk::PipelineColorBlendAttachmentState::default()
        .color_write_mask(vk::ColorComponentFlags::RGBA)];
    let blend = vk::PipelineColorBlendStateCreateInfo::default().attachments(&attachment);
    let pipeline = vk::GraphicsPipelineCreateInfo::default()
        .stages(&stages)
        .vertex_input_state(&vertex)
        .input_assembly_state(&assembly)
        .viewport_state(&viewport)
        .rasterization_state(&raster)
        .multisample_state(&sampling)
        .color_blend_state(&blend)
        .dynamic_state(&dynamic)
        .layout(o.pipeline_layout)
        .render_pass(o.pass);
    match unsafe { d.create_graphics_pipelines(vk::PipelineCache::null(), &[pipeline], None) } {
        Ok(pipelines) => o.pipeline = pipelines[0],
        Err((pipelines, rc)) => {
            o.pipeline = pipelines.first().copied().unwrap_or_default();
            return Err(format!("vkCreateGraphicsPipelines failed: {}", rc.as_raw()));
        }
    }
    Ok(())
}

fn draw(o: &Objects<'_>, cmd: vk::CommandBuffer, eye: FricoEyeRect, width: u32, index: u32) {
    let viewport = vk::Viewport::default()
        .x(eye.x as f32)
        .y(eye.y as f32)
        .width(width as f32)
        .height(eye.height as f32)
        .max_depth(1.0);
    let scissor = vk::Rect2D {
        offset: vk::Offset2D {
            x: eye.x as i32,
            y: eye.y as i32,
        },
        extent: vk::Extent2D {
            width,
            height: eye.height,
        },
    };
    let constants = [index, eye.x, eye.width, eye.height].map(u32::to_ne_bytes);
    // The render pass is active, and the bound pipeline declares these dynamic states.
    unsafe {
        o.dev.cmd_set_viewport(cmd, 0, &[viewport]);
        o.dev.cmd_set_scissor(cmd, 0, &[scissor]);
        o.dev.cmd_push_constants(
            cmd,
            o.pipeline_layout,
            vk::ShaderStageFlags::FRAGMENT,
            0,
            constants.as_flattened(),
        );
        o.dev.cmd_draw(cmd, 3, 1, 0, 0);
    }
}

fn submit(
    o: &mut Objects<'_>,
    extent: vk::Extent3D,
    family: u32,
    layout: &FricoStereoLayout,
    fault: FricoFaultInject,
    fence_ns: u64,
) -> Result<(), String> {
    let d = o.dev;
    let queue = unsafe { d.get_device_queue(family, 0) };
    let pool = vk::CommandPoolCreateInfo::default().queue_family_index(family);
    o.pool = checked(
        unsafe { d.create_command_pool(&pool, None) },
        "vkCreateCommandPool failed",
    )?;
    let commands = vk::CommandBufferAllocateInfo::default()
        .command_pool(o.pool)
        .level(vk::CommandBufferLevel::PRIMARY)
        .command_buffer_count(1);
    let cmd = checked(
        unsafe { d.allocate_command_buffers(&commands) },
        "vkAllocateCommandBuffers failed",
    )?[0];
    let begin =
        vk::CommandBufferBeginInfo::default().flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT);
    checked(
        unsafe { d.begin_command_buffer(cmd, &begin) },
        "vkBeginCommandBuffer failed",
    )?;
    let clear = [vk::ClearValue {
        color: vk::ClearColorValue { float32: [0.0; 4] },
    }];
    let region = vk::Rect2D::default().extent(vk::Extent2D {
        width: extent.width,
        height: extent.height,
    });
    let pass = vk::RenderPassBeginInfo::default()
        .render_pass(o.pass)
        .framebuffer(o.frame)
        .render_area(region)
        .clear_values(&clear);
    unsafe {
        d.cmd_begin_render_pass(cmd, &pass, vk::SubpassContents::INLINE);
        d.cmd_bind_pipeline(cmd, vk::PipelineBindPoint::GRAPHICS, o.pipeline);
    }
    let left_shader = u32::from(fault == FRICO_FAULT_SWAP_EYES);
    let right_shader = 1 - left_shader;
    if fault == FRICO_FAULT_BLEED_SEAM {
        draw(o, cmd, layout.right, layout.right.width, right_shader);
        let bleed = if layout.right.width >= 64 {
            64
        } else {
            layout.right.width / 2
        };
        draw(o, cmd, layout.left, layout.left.width + bleed, left_shader);
    } else {
        draw(o, cmd, layout.left, layout.left.width, left_shader);
        if fault != FRICO_FAULT_ZERO_RIGHT {
            draw(o, cmd, layout.right, layout.right.width, right_shader);
        }
    }
    let subresource = vk::ImageSubresourceLayers::default()
        .aspect_mask(vk::ImageAspectFlags::COLOR)
        .layer_count(1);
    let copy = vk::BufferImageCopy::default()
        .image_subresource(subresource)
        .image_extent(extent);
    let barrier = vk::MemoryBarrier::default()
        .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
        .dst_access_mask(vk::AccessFlags::HOST_READ);
    unsafe {
        d.cmd_end_render_pass(cmd);
        d.cmd_copy_image_to_buffer(
            cmd,
            o.image,
            vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
            o.buffer,
            &[copy],
        );
        d.cmd_pipeline_barrier(
            cmd,
            vk::PipelineStageFlags::TRANSFER,
            vk::PipelineStageFlags::HOST,
            vk::DependencyFlags::empty(),
            &[barrier],
            &[],
            &[],
        );
    }
    checked(
        unsafe { d.end_command_buffer(cmd) },
        "vkEndCommandBuffer failed",
    )?;
    o.fence = checked(
        unsafe { d.create_fence(&vk::FenceCreateInfo::default(), None) },
        "vkCreateFence failed",
    )?;
    let submit = vk::SubmitInfo::default().command_buffers(std::slice::from_ref(&cmd));
    checked(
        unsafe { d.queue_submit(queue, &[submit], o.fence) },
        "vkQueueSubmit failed",
    )?;
    let waited = unsafe { d.wait_for_fences(&[o.fence], true, fence_ns) };
    // On a timeout the queue can still be executing. Keep the instance, loader
    // and device alive and report failure instead of destroying in-flight objects.
    o.pending = matches!(waited, Err(rc) if rc != vk::Result::ERROR_DEVICE_LOST);
    checked(waited, "vkWaitForFences failed/timed out")?;
    Ok(())
}

fn execute(
    o: &mut Objects<'_>,
    layout: &FricoStereoLayout,
    properties: &vk::PhysicalDeviceMemoryProperties,
    family: u32,
    fault: FricoFaultInject,
    out: &mut FricoRenderResult,
    pattern: Pattern<'_>,
) -> Result<(), String> {
    let extent = vk::Extent3D {
        width: layout.surface_width,
        height: layout.surface_height,
        depth: 1,
    };
    let coherent = setup_buffers(o, extent, properties)?;
    setup_pipeline(o, extent, pattern.shaders)?;
    submit(o, extent, family, layout, fault, pattern.fence_ns)?;
    let data = checked(
        unsafe {
            o.dev.map_memory(
                o.buffer_memory,
                0,
                vk::WHOLE_SIZE,
                vk::MemoryMapFlags::empty(),
            )
        },
        "vkMapMemory failed",
    )?;
    o.mapped = true;
    if data.is_null() {
        return Err("vkMapMemory failed: 0".into());
    }
    if !coherent {
        let range = vk::MappedMemoryRange::default()
            .memory(o.buffer_memory)
            .size(vk::WHOLE_SIZE);
        checked(
            unsafe { o.dev.invalidate_mapped_memory_ranges(&[range]) },
            "vkInvalidateMappedMemoryRanges failed",
        )?;
    }
    // Time-bounded fence and transfer-to-host barrier make the readback visible.
    // The allocation covers the full extent and stays mapped through verification.
    let len = extent.width as usize * extent.height as usize * 4;
    pixels::verify_pattern(
        unsafe { std::slice::from_raw_parts(data.cast(), len) },
        layout,
        out,
        pattern.reversed,
    );
    Ok(())
}

/// Returns true if in-flight work prevents destroying the Vulkan instance.
#[cfg(not(target_os = "android"))]
pub fn run(
    instance: &Instance,
    gpu: vk::PhysicalDevice,
    info: &FricoVkDeviceInfo,
    cfg: &FricoGfxConfig,
    out: &mut FricoRenderResult,
) -> bool {
    run_pattern(
        instance,
        gpu,
        info,
        cfg,
        out,
        Pattern {
            shaders: [shader(false), shader(true)],
            reversed: false,
            fence_ns: 30_000_000_000,
        },
    )
}

pub(crate) fn run_pattern(
    instance: &Instance,
    gpu: vk::PhysicalDevice,
    info: &FricoVkDeviceInfo,
    cfg: &FricoGfxConfig,
    out: &mut FricoRenderResult,
    pattern: Pattern<'_>,
) -> bool {
    *out = FricoRenderResult {
        injected_fault: cfg.inject_fault,
        ..Default::default()
    };
    let Some(layout) = pixels::layout(cfg.width, cfg.height) else {
        put(
            &mut out.error,
            &format!(
                "invalid stereo dimensions {}x{} (must be even width >= 64, height >= 64)",
                cfg.width, cfg.height
            ),
        );
        return false;
    };
    if !info.has_graphics_queue || info.graphics_queue_count == 0 {
        put(
            &mut out.error,
            "selected Vulkan device has no graphics queue",
        );
        return false;
    }
    if info.max_image_dimension_2d < cfg.width.max(cfg.height) {
        put(
            &mut out.error,
            &format!(
                "maxImageDimension2D={} smaller than stereo surface {}x{}",
                info.max_image_dimension_2d, cfg.width, cfg.height
            ),
        );
        return false;
    }
    let family = info.graphics_queue_family;
    let queue = vk::DeviceQueueCreateInfo::default()
        .queue_family_index(family)
        .queue_priorities(&[1.0]);
    let create = vk::DeviceCreateInfo::default().queue_create_infos(std::slice::from_ref(&queue));
    let device = match unsafe { instance.create_device(gpu, &create, None) } {
        Ok(device) => device,
        Err(rc) => {
            put(
                &mut out.error,
                &format!("vkCreateDevice failed: VkResult={}", rc.as_raw()),
            );
            return false;
        }
    };
    for (i, symbol) in DEVICE_CALLS.iter().enumerate() {
        if unsafe { instance.get_device_proc_addr(device.handle(), symbol.as_ptr()) }.is_none() {
            put(
                &mut out.error,
                &format!("Vulkan device missing {}", symbol.to_string_lossy()),
            );
            if i != 0 {
                unsafe { device.destroy_device(None) };
            }
            return i == 0;
        }
    }
    let properties = unsafe { instance.get_physical_device_memory_properties(gpu) };
    let mut objects = objects(&device);
    if let Err(error) = execute(
        &mut objects,
        &layout,
        &properties,
        family,
        cfg.inject_fault,
        out,
        pattern,
    ) {
        put(&mut out.error, &error);
    }
    objects.pending
}
