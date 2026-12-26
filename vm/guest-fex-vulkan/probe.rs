// SPDX-License-Identifier: MIT
//! Linked only into the fixed x86-64 FEX guest executable, using guest crt1.o.
use ash::{vk, Device, Entry};
use std::ffi::CStr;
use std::io::{Read, Write};

const W: u32 = 16;
const H: u32 = 8;
const BYTES: usize = (W * H * 4) as usize;
const FORMAT: vk::Format = vk::Format::R8G8B8A8_UINT;

fn memory(
    device: &Device,
    props: &vk::PhysicalDeviceMemoryProperties,
    req: vk::MemoryRequirements,
    flags: vk::MemoryPropertyFlags,
) -> Result<vk::DeviceMemory, vk::Result> {
    let index = (0..props.memory_type_count)
        .find(|&i| {
            req.memory_type_bits & (1 << i) != 0
                && props.memory_types[i as usize]
                    .property_flags
                    .contains(flags)
        })
        .ok_or(vk::Result::ERROR_FEATURE_NOT_PRESENT)?;
    // SAFETY: the index and size come from this device's requirements.
    unsafe {
        device.allocate_memory(
            &vk::MemoryAllocateInfo::default()
                .allocation_size(req.size)
                .memory_type_index(index),
            None,
        )
    }
}

fn pipeline(d: &Device, layout: vk::PipelineLayout) -> Result<vk::Pipeline, vk::Result> {
    let module = |bytes: &[u8]| {
        let words: Vec<_> = bytes
            .chunks_exact(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();
        // SAFETY: the fixed shaders are compiled from the accompanying GLSL.
        unsafe { d.create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&words), None) }
    };
    let vert = module(include_bytes!("vert.spv"))?;
    let frag = module(include_bytes!("frag.spv"))?;
    let stages = [
        vk::PipelineShaderStageCreateInfo::default()
            .stage(vk::ShaderStageFlags::VERTEX)
            .module(vert)
            .name(c"main"),
        vk::PipelineShaderStageCreateInfo::default()
            .stage(vk::ShaderStageFlags::FRAGMENT)
            .module(frag)
            .name(c"main"),
    ];
    let vertex = vk::PipelineVertexInputStateCreateInfo::default();
    let assembly = vk::PipelineInputAssemblyStateCreateInfo::default()
        .topology(vk::PrimitiveTopology::TRIANGLE_LIST);
    let rect = vk::Rect2D::default().extent(vk::Extent2D {
        width: W,
        height: H,
    });
    let viewports = [vk::Viewport::default()
        .width(W as f32)
        .height(H as f32)
        .max_depth(1.)];
    let scissors = [vk::Rect2D::default().extent(vk::Extent2D {
        width: W / 2,
        ..rect.extent
    })];
    let viewport = vk::PipelineViewportStateCreateInfo::default()
        .viewports(&viewports)
        .scissors(&scissors);
    let raster = vk::PipelineRasterizationStateCreateInfo::default().line_width(1.);
    let samples = vk::PipelineMultisampleStateCreateInfo::default()
        .rasterization_samples(vk::SampleCountFlags::TYPE_1);
    let attachments = [vk::PipelineColorBlendAttachmentState::default()
        .color_write_mask(vk::ColorComponentFlags::RGBA)];
    let blend = vk::PipelineColorBlendStateCreateInfo::default().attachments(&attachments);
    let formats = [FORMAT];
    let mut render = vk::PipelineRenderingCreateInfo::default().color_attachment_formats(&formats);
    let info = vk::GraphicsPipelineCreateInfo::default()
        .push_next(&mut render)
        .stages(&stages)
        .vertex_input_state(&vertex)
        .input_assembly_state(&assembly)
        .viewport_state(&viewport)
        .rasterization_state(&raster)
        .multisample_state(&samples)
        .color_blend_state(&blend)
        .layout(layout);
    // SAFETY: all references live through creation; the pipeline owns compiled code.
    unsafe {
        let p = d
            .create_graphics_pipelines(vk::PipelineCache::null(), &[info], None)
            .map_err(|e| e.1)?[0];
        d.destroy_shader_module(vert, None);
        d.destroy_shader_module(frag, None);
        Ok(p)
    }
}

// SAFETY: callers keep the entry, instance, logical device and queue live until
// the copy fence completes and the observer acknowledges the process mappings.
unsafe fn submit(
    d: &Device,
    props: &vk::PhysicalDeviceMemoryProperties,
    family: u32,
    colors: [u8; 8],
) -> Result<(), vk::Result> {
    let image = d.create_image(
        &vk::ImageCreateInfo::default()
            .image_type(vk::ImageType::TYPE_2D)
            .extent(vk::Extent3D {
                width: W,
                height: H,
                depth: 1,
            })
            .array_layers(1)
            .mip_levels(1)
            .samples(vk::SampleCountFlags::TYPE_1)
            .format(FORMAT)
            .usage(
                vk::ImageUsageFlags::COLOR_ATTACHMENT
                    | vk::ImageUsageFlags::TRANSFER_SRC
                    | vk::ImageUsageFlags::TRANSFER_DST,
            ),
        None,
    )?;
    let im = memory(
        d,
        props,
        d.get_image_memory_requirements(image),
        vk::MemoryPropertyFlags::empty(),
    )?;
    d.bind_image_memory(image, im, 0)?;
    let range = vk::ImageSubresourceRange::default()
        .aspect_mask(vk::ImageAspectFlags::COLOR)
        .level_count(1)
        .layer_count(1);
    let view = d.create_image_view(
        &vk::ImageViewCreateInfo::default()
            .image(image)
            .format(FORMAT)
            .view_type(vk::ImageViewType::TYPE_2D)
            .subresource_range(range),
        None,
    )?;
    let buffer = d.create_buffer(
        &vk::BufferCreateInfo::default()
            .size(BYTES as u64)
            .usage(vk::BufferUsageFlags::TRANSFER_DST),
        None,
    )?;
    let bm = memory(
        d,
        props,
        d.get_buffer_memory_requirements(buffer),
        vk::MemoryPropertyFlags::HOST_COHERENT | vk::MemoryPropertyFlags::HOST_VISIBLE,
    )?;
    d.bind_buffer_memory(buffer, bm, 0)?;
    let ranges = [vk::PushConstantRange::default()
        .stage_flags(vk::ShaderStageFlags::FRAGMENT)
        .size(4)];
    let layout = d.create_pipeline_layout(
        &vk::PipelineLayoutCreateInfo::default().push_constant_ranges(&ranges),
        None,
    )?;
    let pipe = pipeline(d, layout)?;
    let pool = d.create_command_pool(
        &vk::CommandPoolCreateInfo::default().queue_family_index(family),
        None,
    )?;
    let cmd = d.allocate_command_buffers(
        &vk::CommandBufferAllocateInfo::default()
            .command_pool(pool)
            .command_buffer_count(1),
    )?[0];
    d.begin_command_buffer(cmd, &vk::CommandBufferBeginInfo::default())?;
    use vk::{AccessFlags as A, ImageLayout as L, PipelineStageFlags as S};
    let transition = |old, new, src, dst, before, after| {
        let barrier = vk::ImageMemoryBarrier::default()
            .image(image)
            .subresource_range(range)
            .old_layout(old)
            .new_layout(new)
            .src_access_mask(src)
            .dst_access_mask(dst)
            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED);
        d.cmd_pipeline_barrier(
            cmd,
            before,
            after,
            vk::DependencyFlags::empty(),
            &[],
            &[],
            &[barrier],
        );
    };
    transition(
        L::UNDEFINED,
        L::TRANSFER_DST_OPTIMAL,
        A::empty(),
        A::TRANSFER_WRITE,
        S::TOP_OF_PIPE,
        S::TRANSFER,
    );
    let clear = vk::ClearColorValue {
        uint32: std::array::from_fn(|i| colors[i] as u32),
    };
    d.cmd_clear_color_image(cmd, image, L::TRANSFER_DST_OPTIMAL, &clear, &[range]);
    transition(
        L::TRANSFER_DST_OPTIMAL,
        L::COLOR_ATTACHMENT_OPTIMAL,
        A::TRANSFER_WRITE,
        A::COLOR_ATTACHMENT_READ | A::COLOR_ATTACHMENT_WRITE,
        S::TRANSFER,
        S::COLOR_ATTACHMENT_OUTPUT,
    );
    let attachments = [vk::RenderingAttachmentInfo::default()
        .image_view(view)
        .image_layout(L::COLOR_ATTACHMENT_OPTIMAL)
        .load_op(vk::AttachmentLoadOp::LOAD)
        .store_op(vk::AttachmentStoreOp::STORE)];
    d.cmd_begin_rendering(
        cmd,
        &vk::RenderingInfo::default()
            .layer_count(1)
            .color_attachments(&attachments)
            .render_area(vk::Rect2D::default().extent(vk::Extent2D {
                width: W,
                height: H,
            })),
    );
    d.cmd_bind_pipeline(cmd, vk::PipelineBindPoint::GRAPHICS, pipe);
    d.cmd_push_constants(cmd, layout, vk::ShaderStageFlags::FRAGMENT, 0, &colors[4..]);
    d.cmd_draw(cmd, 3, 1, 0, 0);
    d.cmd_end_rendering(cmd);
    transition(
        L::COLOR_ATTACHMENT_OPTIMAL,
        L::TRANSFER_SRC_OPTIMAL,
        A::COLOR_ATTACHMENT_WRITE,
        A::TRANSFER_READ,
        S::COLOR_ATTACHMENT_OUTPUT,
        S::TRANSFER,
    );
    let copy = vk::BufferImageCopy::default()
        .image_extent(vk::Extent3D {
            width: W,
            height: H,
            depth: 1,
        })
        .image_subresource(
            vk::ImageSubresourceLayers::default()
                .aspect_mask(vk::ImageAspectFlags::COLOR)
                .layer_count(1),
        );
    d.cmd_copy_image_to_buffer(cmd, image, L::TRANSFER_SRC_OPTIMAL, buffer, &[copy]);
    let host = vk::MemoryBarrier::default()
        .src_access_mask(A::TRANSFER_WRITE)
        .dst_access_mask(A::HOST_READ);
    d.cmd_pipeline_barrier(
        cmd,
        S::TRANSFER,
        S::HOST,
        vk::DependencyFlags::empty(),
        &[host],
        &[],
        &[],
    );
    d.end_command_buffer(cmd)?;
    let cmds = [cmd];
    let fence = d.create_fence(&vk::FenceCreateInfo::default(), None)?;
    d.queue_submit(
        d.get_device_queue(family, 0),
        &[vk::SubmitInfo::default().command_buffers(&cmds)],
        fence,
    )?;
    d.wait_for_fences(&[fence], true, 30_000_000_000)?;
    let mapped = d.map_memory(bm, 0, BYTES as u64, vk::MemoryMapFlags::empty())?;
    let mut out = std::io::stdout().lock();
    out.write_all(std::slice::from_raw_parts(mapped.cast::<u8>(), BYTES))
        .unwrap();
    out.flush().unwrap();
    let mut ack = [0];
    std::io::stdin().read_exact(&mut ack).unwrap();
    assert!(ack == [1]);
    d.unmap_memory(bm);
    d.destroy_fence(fence, None);
    d.destroy_command_pool(pool, None);
    d.destroy_pipeline(pipe, None);
    d.destroy_pipeline_layout(layout, None);
    d.destroy_buffer(buffer, None);
    d.free_memory(bm, None);
    d.destroy_image_view(view, None);
    d.destroy_image(image, None);
    d.free_memory(im, None);
    Ok(())
}

unsafe fn run(colors: [u8; 8]) -> Result<(), vk::Result> {
    let entry = Entry::linked();
    let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3);
    let instance = entry.create_instance(
        &vk::InstanceCreateInfo::default().application_info(&app),
        None,
    )?;
    let devices = instance.enumerate_physical_devices()?;
    assert_eq!(devices.len(), 1);
    let gpu = devices[0];
    let props = instance.get_physical_device_properties(gpu);
    assert!(
        props.device_type == vk::PhysicalDeviceType::CPU
            && CStr::from_ptr(props.device_name.as_ptr())
                .to_bytes()
                .starts_with(b"llvmpipe")
    );
    let family = instance
        .get_physical_device_queue_family_properties(gpu)
        .iter()
        .position(|q| q.queue_flags.contains(vk::QueueFlags::GRAPHICS))
        .unwrap() as u32;
    let queues = [vk::DeviceQueueCreateInfo::default()
        .queue_family_index(family)
        .queue_priorities(&[1.])];
    let mut features =
        vk::PhysicalDeviceDynamicRenderingFeatures::default().dynamic_rendering(true);
    let d = instance.create_device(
        gpu,
        &vk::DeviceCreateInfo::default()
            .queue_create_infos(&queues)
            .push_next(&mut features),
        None,
    )?;
    submit(
        &d,
        &instance.get_physical_device_memory_properties(gpu),
        family,
        colors,
    )?;
    d.destroy_device(None);
    instance.destroy_instance(None);
    Ok(())
}

#[no_mangle]
pub extern "C" fn main() -> i32 {
    let mut colors = [0; 8];
    std::io::stdin().read_exact(&mut colors).unwrap();
    // SAFETY: vkGetInstanceProcAddr is linked to the approved guest bridge.
    match unsafe { run(colors) } {
        Ok(()) => 0,
        Err(vk::Result::ERROR_INCOMPATIBLE_DRIVER) => 42,
        Err(e) => {
            eprintln!("Vulkan error {}", e.as_raw());
            43
        }
    }
}
