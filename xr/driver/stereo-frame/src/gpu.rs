// SPDX-License-Identifier: MIT
//! Vulkan instance/device negotiation and resource lifetime.

use core::{
    ffi::CStr,
    ptr::{null, null_mut},
};
use libloading::os::unix::Library;

use crate::{
    abi::*,
    dispatch::{self, call, dispatch_table, proc_address},
    openxr::{GraphicsFns, Instance, name},
    report::{Report, VkCode, XrCode, device_type_name, succeeded},
};

pub(crate) struct VkLoader {
    _library: Library,
    pub get: PFN_vkGetInstanceProcAddr,
}

impl VkLoader {
    pub(crate) fn open() -> Option<Self> {
        let library = dispatch::open("libvulkan.so.1", "libvulkan.so")?;
        // SAFETY: Khronos declares the loader entry point with this ABI.
        let get =
            *unsafe { library.get::<PFN_vkGetInstanceProcAddr>(b"vkGetInstanceProcAddr") }.ok()?;
        get?;
        Some(Self {
            _library: library,
            get,
        })
    }

    pub(crate) fn proc(&self, instance: VkInstance, name: &CStr) -> PFN_vkVoidFunction {
        call!(self.get; instance, name.as_ptr())
    }
}

dispatch_table!(InstanceFns {
    props: PFN_vkGetPhysicalDeviceProperties = c"vkGetPhysicalDeviceProperties",
    queue_families: PFN_vkGetPhysicalDeviceQueueFamilyProperties =
        c"vkGetPhysicalDeviceQueueFamilyProperties",
    memory_props: PFN_vkGetPhysicalDeviceMemoryProperties = c"vkGetPhysicalDeviceMemoryProperties",
    device_proc: PFN_vkGetDeviceProcAddr = c"vkGetDeviceProcAddr",
});

dispatch_table!(DeviceFns {
    idle: PFN_vkDeviceWaitIdle = c"vkDeviceWaitIdle",
    queue: PFN_vkGetDeviceQueue = c"vkGetDeviceQueue",
    create_render_pass: PFN_vkCreateRenderPass = c"vkCreateRenderPass",
    destroy_render_pass: PFN_vkDestroyRenderPass = c"vkDestroyRenderPass",
    create_image_view: PFN_vkCreateImageView = c"vkCreateImageView",
    destroy_image_view: PFN_vkDestroyImageView = c"vkDestroyImageView",
    create_framebuffer: PFN_vkCreateFramebuffer = c"vkCreateFramebuffer",
    destroy_framebuffer: PFN_vkDestroyFramebuffer = c"vkDestroyFramebuffer",
    create_buffer: PFN_vkCreateBuffer = c"vkCreateBuffer",
    destroy_buffer: PFN_vkDestroyBuffer = c"vkDestroyBuffer",
    buffer_requirements: PFN_vkGetBufferMemoryRequirements = c"vkGetBufferMemoryRequirements",
    allocate_memory: PFN_vkAllocateMemory = c"vkAllocateMemory",
    free_memory: PFN_vkFreeMemory = c"vkFreeMemory",
    bind_buffer_memory: PFN_vkBindBufferMemory = c"vkBindBufferMemory",
    map_memory: PFN_vkMapMemory = c"vkMapMemory",
    unmap_memory: PFN_vkUnmapMemory = c"vkUnmapMemory",
    create_pool: PFN_vkCreateCommandPool = c"vkCreateCommandPool",
    destroy_pool: PFN_vkDestroyCommandPool = c"vkDestroyCommandPool",
    allocate_commands: PFN_vkAllocateCommandBuffers = c"vkAllocateCommandBuffers",
    reset_command: PFN_vkResetCommandBuffer = c"vkResetCommandBuffer",
    begin_command: PFN_vkBeginCommandBuffer = c"vkBeginCommandBuffer",
    end_command: PFN_vkEndCommandBuffer = c"vkEndCommandBuffer",
    begin_render_pass: PFN_vkCmdBeginRenderPass = c"vkCmdBeginRenderPass",
    clear_attachments: PFN_vkCmdClearAttachments = c"vkCmdClearAttachments",
    end_render_pass: PFN_vkCmdEndRenderPass = c"vkCmdEndRenderPass",
    copy_image_to_buffer: PFN_vkCmdCopyImageToBuffer = c"vkCmdCopyImageToBuffer",
    barrier: PFN_vkCmdPipelineBarrier = c"vkCmdPipelineBarrier",
    create_fence: PFN_vkCreateFence = c"vkCreateFence",
    destroy_fence: PFN_vkDestroyFence = c"vkDestroyFence",
    reset_fence: PFN_vkResetFences = c"vkResetFences",
    wait_fence: PFN_vkWaitForFences = c"vkWaitForFences",
    submit: PFN_vkQueueSubmit = c"vkQueueSubmit",
});

pub(crate) struct Gpu<'a> {
    _loader: &'a VkLoader,
    pub instance: VkInstance,
    pub physical: VkPhysicalDevice,
    pub device: VkDevice,
    pub queue_family: u32,
    pub queue: VkQueue,
    instance_fns: Option<InstanceFns>,
    device_fns: Option<DeviceFns>,
    destroy_instance: PFN_vkDestroyInstance,
    destroy_device: PFN_vkDestroyDevice,
    pub invalidate: PFN_vkInvalidateMappedMemoryRanges,
}

impl<'a> Gpu<'a> {
    pub(crate) fn open(
        loader: &'a VkLoader,
        xr: &Instance<'_>,
        xr_fns: &GraphicsFns,
        version: u32,
        allow_software: bool,
        report: &mut Report,
    ) -> Result<Self, &'static str> {
        let app = VkApplicationInfo {
            sType: VK_STRUCTURE_TYPE_APPLICATION_INFO,
            pApplicationName: c"frico-xr-stereo-frame".as_ptr(),
            applicationVersion: 1,
            pEngineName: c"frico".as_ptr(),
            engineVersion: 1,
            apiVersion: version,
            ..Default::default()
        };
        let info = VkInstanceCreateInfo {
            sType: VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
            pApplicationInfo: &app,
            ..Default::default()
        };
        let create = XrVulkanInstanceCreateInfoKHR {
            type_: XR_TYPE_VULKAN_INSTANCE_CREATE_INFO_KHR,
            systemId: xr.system,
            pfnGetInstanceProcAddr: loader.get,
            vulkanCreateInfo: &info,
            ..Default::default()
        };
        let mut instance = null_mut();
        let mut vk_code = VK_ERROR_INITIALIZATION_FAILED;
        let code = call!(xr_fns.create_instance; xr.handle, &create, &mut instance, &mut vk_code);
        report.xr_create_vulkan_instance_result = Some(XrCode(code));
        report.vk_create_instance_result = Some(VkCode(vk_code));
        if !succeeded(code) || vk_code != VK_SUCCESS || instance.is_null() {
            return Err("xrCreateVulkanInstanceKHR failed");
        }
        let destroy_instance = proc_address!(
            loader.proc(instance, c"vkDestroyInstance"),
            PFN_vkDestroyInstance
        );
        let mut gpu = Self {
            _loader: loader,
            instance,
            physical: null_mut(),
            device: null_mut(),
            queue_family: u32::MAX,
            queue: null_mut(),
            instance_fns: None,
            device_fns: None,
            destroy_instance,
            destroy_device: None,
            invalidate: None,
        };
        if destroy_instance.is_none() {
            return Err("");
        }
        gpu.instance_fns = Some(InstanceFns::load(|name| loader.proc(instance, name)).ok_or("")?);
        gpu.select_device(xr, xr_fns, allow_software, report)?;
        gpu.create_device(loader, xr, xr_fns, report)?;
        Ok(gpu)
    }

    fn select_device(
        &mut self,
        xr: &Instance<'_>,
        xr_fns: &GraphicsFns,
        allow_software: bool,
        report: &mut Report,
    ) -> Result<(), &'static str> {
        let info = XrVulkanGraphicsDeviceGetInfoKHR {
            type_: XR_TYPE_VULKAN_GRAPHICS_DEVICE_GET_INFO_KHR,
            systemId: xr.system,
            vulkanInstance: self.instance,
            ..Default::default()
        };
        let code = call!(xr_fns.get_device; xr.handle, &info, &mut self.physical);
        report.xr_get_vulkan_device_result = Some(XrCode(code));
        if !succeeded(code) || self.physical.is_null() {
            return Err("xrGetVulkanGraphicsDevice2KHR failed");
        }
        let fns = self
            .instance_fns
            .as_ref()
            .expect("instance dispatch loaded");
        let mut props = VkPhysicalDeviceProperties::default();
        call!(fns.props; self.physical, &mut props);
        report.vulkan_device_name = Some(name(&props.deviceName).unwrap_or_default());
        report.vulkan_device_type = Some(device_type_name(props.deviceType));
        report.software_renderer = props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU;
        if report.software_renderer && !allow_software {
            report.software_renderer_rejected = true;
            return Err("software Vulkan CPU renderer rejected without --allow-software-gpu");
        }
        let mut count = 0;
        call!(fns.queue_families; self.physical, &mut count, null_mut());
        if !(1..=64).contains(&count) {
            return Err("no Vulkan queue families");
        }
        let mut queues = [VkQueueFamilyProperties::default(); 64];
        call!(fns.queue_families; self.physical, &mut count, queues.as_mut_ptr());
        self.queue_family = queues
            .iter()
            .take(count as usize)
            .position(|queue| queue.queueFlags & VK_QUEUE_GRAPHICS_BIT != 0 && queue.queueCount > 0)
            .ok_or("no Vulkan graphics queue family")? as u32;
        Ok(())
    }

    fn create_device(
        &mut self,
        loader: &VkLoader,
        xr: &Instance<'_>,
        fns: &GraphicsFns,
        report: &mut Report,
    ) -> Result<(), &'static str> {
        let priority = 1.0_f32;
        let queue = VkDeviceQueueCreateInfo {
            sType: VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
            queueFamilyIndex: self.queue_family,
            queueCount: 1,
            pQueuePriorities: &priority,
            ..Default::default()
        };
        let info = VkDeviceCreateInfo {
            sType: VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
            queueCreateInfoCount: 1,
            pQueueCreateInfos: &queue,
            ..Default::default()
        };
        let create = XrVulkanDeviceCreateInfoKHR {
            type_: XR_TYPE_VULKAN_DEVICE_CREATE_INFO_KHR,
            systemId: xr.system,
            pfnGetInstanceProcAddr: loader.get,
            vulkanPhysicalDevice: self.physical,
            vulkanCreateInfo: &info,
            ..Default::default()
        };
        let mut vk_code = VK_ERROR_INITIALIZATION_FAILED;
        let code = call!(fns.create_device; xr.handle, &create, &mut self.device, &mut vk_code);
        report.xr_create_vulkan_device_result = Some(XrCode(code));
        report.vk_create_device_result = Some(VkCode(vk_code));
        if !succeeded(code) || vk_code != VK_SUCCESS || self.device.is_null() {
            return Err("xrCreateVulkanDeviceKHR failed");
        }
        self.destroy_device = proc_address!(self.proc(c"vkDestroyDevice"), PFN_vkDestroyDevice);
        if self.destroy_device.is_none() {
            return Err("failed resolving Vulkan device functions");
        }
        self.device_fns = Some(
            DeviceFns::load(|name| self.proc(name))
                .ok_or("failed resolving Vulkan device functions")?,
        );
        self.invalidate = proc_address!(
            self.proc(c"vkInvalidateMappedMemoryRanges"),
            PFN_vkInvalidateMappedMemoryRanges
        );
        let get = self.fns().queue;
        call!(get; self.device, self.queue_family, 0, &mut self.queue);
        if self.queue.is_null() {
            return Err("failed resolving Vulkan device functions");
        }
        Ok(())
    }

    fn proc(&self, name: &CStr) -> PFN_vkVoidFunction {
        let fn_addr = self
            .instance_fns
            .as_ref()
            .expect("instance dispatch loaded")
            .device_proc;
        call!(fn_addr; self.device, name.as_ptr())
    }

    pub(crate) fn fns(&self) -> &DeviceFns {
        self.device_fns.as_ref().expect("device dispatch loaded")
    }

    pub(crate) fn memory_props(&self) -> VkPhysicalDeviceMemoryProperties {
        let mut props = VkPhysicalDeviceMemoryProperties::default();
        let query = self
            .instance_fns
            .as_ref()
            .expect("instance dispatch loaded")
            .memory_props;
        call!(query; self.physical, &mut props);
        props
    }
}

impl Drop for Gpu<'_> {
    fn drop(&mut self) {
        if !self.device.is_null() {
            if let Some(fns) = &self.device_fns {
                call!(fns.idle; self.device);
            }
            if self.destroy_device.is_some() {
                call!(self.destroy_device; self.device, null());
            }
        }
        if self.destroy_instance.is_some() {
            call!(self.destroy_instance; self.instance, null());
        }
    }
}
