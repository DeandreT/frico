// SPDX-License-Identifier: MIT
//! Guest-only x86-64 XCB Vulkan client. XCB creates a window; only Vulkan paints it.
use ash::{vk, Device, Entry};
use std::{
    ffi::{c_void, CStr},
    fs, ptr, thread,
    time::{Duration, Instant},
};

const SIZE: vk::Extent2D = vk::Extent2D {
    width: 320,
    height: 240,
};
type Connection = *mut c_void;
#[repr(C)]
struct Screens {
    data: *const u32,
    remaining: i32,
    index: i32,
}
#[repr(transparent)]
#[derive(Copy, Clone)]
struct Cookie(u32);
extern "C" {
    fn xcb_connect(display: *const u8, screen: *mut i32) -> Connection;
    fn xcb_connection_has_error(c: Connection) -> i32;
    fn xcb_get_setup(c: Connection) -> *const c_void;
    fn xcb_setup_roots_iterator(s: *const c_void) -> Screens;
    fn xcb_generate_id(c: Connection) -> u32;
    fn xcb_create_window_checked(
        c: Connection,
        depth: u8,
        id: u32,
        parent: u32,
        x: i16,
        y: i16,
        w: u16,
        h: u16,
        border: u16,
        class: u16,
        visual: u32,
        mask: u32,
        values: *const c_void,
    ) -> Cookie;
    fn xcb_change_property_checked(
        c: Connection,
        mode: u8,
        id: u32,
        property: u32,
        kind: u32,
        format: u8,
        len: u32,
        data: *const u8,
    ) -> Cookie;
    fn xcb_map_window_checked(c: Connection, id: u32) -> Cookie;
    fn xcb_request_check(c: Connection, cookie: Cookie) -> *mut c_void;
    fn xcb_get_window_attributes(c: Connection, id: u32) -> Cookie;
    fn xcb_get_window_attributes_reply(
        c: Connection,
        cookie: Cookie,
        error: *mut *mut c_void,
    ) -> *mut u8;
    fn xcb_disconnect(c: Connection);
    fn free(p: *mut c_void);
}

struct Window {
    c: Connection,
    id: u32,
}
impl Window {
    // SAFETY: only called on the local Gamescope Xwayland. XCB checked requests
    // round-trip before FEX opens its separate native connection on DISPLAY.
    unsafe fn open() -> Self {
        let mut screen = 0;
        let c = xcb_connect(ptr::null(), &mut screen);
        assert!(!c.is_null() && xcb_connection_has_error(c) == 0 && screen == 0);
        let roots = xcb_setup_roots_iterator(xcb_get_setup(c));
        assert!(roots.remaining > 0 && !roots.data.is_null());
        // The first field of xcb_screen_t is the root XID.
        let root = *roots.data;
        let id = xcb_generate_id(c);
        assert!(id != 0 && id != u32::MAX);
        let check = |cookie| assert!(xcb_request_check(c, cookie).is_null());
        check(xcb_create_window_checked(
            c,
            0,
            id,
            root,
            0,
            0,
            320,
            240,
            0,
            1,
            0,
            0,
            ptr::null(),
        ));
        let name = b"Frico Vulkan";
        check(xcb_change_property_checked(
            c,
            0,
            id,
            39,
            31,
            8,
            name.len() as u32,
            name.as_ptr(),
        ));
        check(xcb_map_window_checked(c, id));
        let w = Self { c, id };
        let deadline = Instant::now() + Duration::from_secs(12);
        while !w.visible() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(40));
        }
        w
    }
    unsafe fn visible(&self) -> bool {
        let reply = xcb_get_window_attributes_reply(
            self.c,
            xcb_get_window_attributes(self.c, self.id),
            ptr::null_mut(),
        );
        assert!(!reply.is_null());
        // X11 GetWindowAttributes reply: map_state byte 26, IsViewable = 2.
        let mapped = *reply.add(26) == 2;
        free(reply.cast());
        mapped
    }
}

// SAFETY: command buffer is recording for a graphics queue; view and image
// refer to the same acquired swapchain image and live through presentation.
unsafe fn record(
    d: &Device,
    cmd: vk::CommandBuffer,
    image: vk::Image,
    view: vk::ImageView,
    challenge: &[u8],
) {
    use vk::{AccessFlags as A, ImageLayout as L, PipelineStageFlags as S};
    let transition = |old, new, src, dst, before, after| {
        let barrier = vk::ImageMemoryBarrier::default()
            .image(image)
            .subresource_range(
                vk::ImageSubresourceRange::default()
                    .aspect_mask(vk::ImageAspectFlags::COLOR)
                    .level_count(1)
                    .layer_count(1),
            )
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
        L::COLOR_ATTACHMENT_OPTIMAL,
        A::empty(),
        A::COLOR_ATTACHMENT_WRITE,
        S::TOP_OF_PIPE,
        S::COLOR_ATTACHMENT_OUTPUT,
    );
    let attachments = [vk::RenderingAttachmentInfo::default()
        .image_view(view)
        .image_layout(L::COLOR_ATTACHMENT_OPTIMAL)
        .load_op(vk::AttachmentLoadOp::DONT_CARE)
        .store_op(vk::AttachmentStoreOp::STORE)];
    d.cmd_begin_rendering(
        cmd,
        &vk::RenderingInfo::default()
            .layer_count(1)
            .color_attachments(&attachments)
            .render_area(vk::Rect2D::default().extent(SIZE)),
    );
    for (y, row) in challenge.iter().enumerate() {
        for x in 0..8 {
            let rgba = if row & (1 << x) != 0 {
                [1., 0., 0., 1.]
            } else {
                [0., 0., 1., 1.]
            };
            let clear = vk::ClearAttachment::default()
                .aspect_mask(vk::ImageAspectFlags::COLOR)
                .clear_value(vk::ClearValue {
                    color: vk::ClearColorValue { float32: rgba },
                });
            let area = vk::ClearRect::default().layer_count(1).rect(vk::Rect2D {
                offset: vk::Offset2D {
                    x: x * 40,
                    y: y as i32 * 40,
                },
                extent: vk::Extent2D {
                    width: 40,
                    height: 40,
                },
            });
            d.cmd_clear_attachments(cmd, &[clear], &[area]);
        }
    }
    d.cmd_end_rendering(cmd);
    transition(
        L::COLOR_ATTACHMENT_OPTIMAL,
        L::PRESENT_SRC_KHR,
        A::COLOR_ATTACHMENT_WRITE,
        A::empty(),
        S::COLOR_ATTACHMENT_OUTPUT,
        S::BOTTOM_OF_PIPE,
    );
}

unsafe fn present(w: &Window, challenge: &[u8]) -> Result<(), vk::Result> {
    let entry = Entry::linked();
    let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_3);
    let extensions = [
        ash::khr::surface::NAME.as_ptr(),
        ash::khr::xcb_surface::NAME.as_ptr(),
    ];
    let instance = match entry.create_instance(
        &vk::InstanceCreateInfo::default()
            .application_info(&app)
            .enabled_extension_names(&extensions),
        None,
    ) {
        Err(vk::Result::ERROR_INCOMPATIBLE_DRIVER) => std::process::exit(42),
        Err(e) => return Err(e),
        Ok(i) => i,
    };
    let surface = ash::khr::xcb_surface::Instance::new(&entry, &instance).create_xcb_surface(
        &vk::XcbSurfaceCreateInfoKHR::default()
            .connection(w.c.cast())
            .window(w.id),
        None,
    )?;
    let khr = ash::khr::surface::Instance::new(&entry, &instance);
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
    assert!(khr.get_physical_device_surface_support(gpu, family, surface)?);
    let caps = khr.get_physical_device_surface_capabilities(gpu, surface)?;
    assert!(
        caps.current_extent == SIZE
            && caps
                .supported_usage_flags
                .contains(vk::ImageUsageFlags::COLOR_ATTACHMENT)
    );
    let format = khr
        .get_physical_device_surface_formats(gpu, surface)?
        .into_iter()
        .find(|f| {
            matches!(
                f.format,
                vk::Format::B8G8R8A8_UNORM | vk::Format::B8G8R8A8_SRGB
            ) && f.color_space == vk::ColorSpaceKHR::SRGB_NONLINEAR
        })
        .unwrap();
    let alpha = [
        vk::CompositeAlphaFlagsKHR::OPAQUE,
        vk::CompositeAlphaFlagsKHR::INHERIT,
    ]
    .into_iter()
    .find(|a| caps.supported_composite_alpha.contains(*a))
    .unwrap();
    let queues = [vk::DeviceQueueCreateInfo::default()
        .queue_family_index(family)
        .queue_priorities(&[1.])];
    let swap = [ash::khr::swapchain::NAME.as_ptr()];
    let mut rendering =
        vk::PhysicalDeviceDynamicRenderingFeatures::default().dynamic_rendering(true);
    let d = instance.create_device(
        gpu,
        &vk::DeviceCreateInfo::default()
            .queue_create_infos(&queues)
            .enabled_extension_names(&swap)
            .push_next(&mut rendering),
        None,
    )?;
    let queue = d.get_device_queue(family, 0);
    let ext = ash::khr::swapchain::Device::new(&instance, &d);
    let chain = ext.create_swapchain(
        &vk::SwapchainCreateInfoKHR::default()
            .surface(surface)
            .min_image_count(caps.min_image_count)
            .image_format(format.format)
            .image_color_space(format.color_space)
            .image_extent(SIZE)
            .image_array_layers(1)
            .image_usage(vk::ImageUsageFlags::COLOR_ATTACHMENT)
            .pre_transform(caps.current_transform)
            .composite_alpha(alpha)
            .present_mode(vk::PresentModeKHR::FIFO)
            .clipped(true),
        None,
    )?;
    let images = ext.get_swapchain_images(chain)?;
    let pool = d.create_command_pool(
        &vk::CommandPoolCreateInfo::default().queue_family_index(family),
        None,
    )?;
    let cmd = d.allocate_command_buffers(
        &vk::CommandBufferAllocateInfo::default()
            .command_pool(pool)
            .command_buffer_count(1),
    )?[0];
    let fence = d.create_fence(&vk::FenceCreateInfo::default(), None)?;
    let deadline = Instant::now() + Duration::from_secs(130);
    let mut frames = 0;
    loop {
        assert!(Instant::now() < deadline);
        let (index, suboptimal) =
            ext.acquire_next_image(chain, 10_000_000_000, vk::Semaphore::null(), fence)?;
        assert!(!suboptimal);
        d.wait_for_fences(&[fence], true, 10_000_000_000)?;
        d.reset_fences(&[fence])?;
        let image = images[index as usize];
        let view = d.create_image_view(
            &vk::ImageViewCreateInfo::default()
                .image(image)
                .format(format.format)
                .view_type(vk::ImageViewType::TYPE_2D)
                .subresource_range(
                    vk::ImageSubresourceRange::default()
                        .aspect_mask(vk::ImageAspectFlags::COLOR)
                        .level_count(1)
                        .layer_count(1),
                ),
            None,
        )?;
        d.begin_command_buffer(cmd, &vk::CommandBufferBeginInfo::default())?;
        record(&d, cmd, image, view, challenge);
        d.end_command_buffer(cmd)?;
        let cmds = [cmd];
        d.queue_submit(
            queue,
            &[vk::SubmitInfo::default().command_buffers(&cmds)],
            fence,
        )?;
        d.wait_for_fences(&[fence], true, 10_000_000_000)?;
        d.reset_fences(&[fence])?;
        // The rendering fence has completed, so the present has no outstanding waits.
        let suboptimal = ext.queue_present(
            queue,
            &vk::PresentInfoKHR::default()
                .swapchains(&[chain])
                .image_indices(&[index]),
        )?;
        assert!(!suboptimal && w.visible());
        d.queue_wait_idle(queue)?;
        d.reset_command_pool(pool, vk::CommandPoolResetFlags::empty())?;
        d.destroy_image_view(view, None);
        frames += 1;
        if frames == 3 {
            let record = format!(
                "{} {} {}",
                std::process::id(),
                w.id,
                std::env::var("DISPLAY").unwrap()
            );
            fs::write("/run/gfx/ready.tmp", record).unwrap();
            fs::rename("/run/gfx/ready.tmp", "/run/gfx/presented").unwrap();
        }
        if fs::metadata("/run/gfx/captured").is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    d.device_wait_idle()?;
    d.destroy_fence(fence, None);
    d.destroy_command_pool(pool, None);
    ext.destroy_swapchain(chain, None);
    d.destroy_device(None);
    khr.destroy_surface(surface, None);
    instance.destroy_instance(None);
    Ok(())
}

#[no_mangle]
pub extern "C" fn main() -> i32 {
    let challenge = fs::read("/challenge").unwrap();
    assert_eq!(challenge.len(), 6);
    // SAFETY: single-threaded XCB owner; connection outlives the Vulkan surface.
    unsafe {
        let window = Window::open();
        let result = present(&window, &challenge);
        xcb_disconnect(window.c);
        if let Err(e) = result {
            eprintln!("Vulkan result {}", e.as_raw());
            return 43;
        }
    }
    0
}
