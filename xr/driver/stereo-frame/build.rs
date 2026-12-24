// SPDX-License-Identifier: MIT

use std::{env, error::Error, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=STEREO_FRAME_HEADERS");
    let headers = env::var("STEREO_FRAME_HEADERS").unwrap_or_else(|_| "/usr/include".into());
    for header in [
        "openxr/openxr.h",
        "openxr/openxr_platform.h",
        "openxr/openxr_platform_defines.h",
        "vulkan/vulkan.h",
        "vulkan/vulkan_core.h",
        "vulkan/vk_platform.h",
    ] {
        println!("cargo:rerun-if-changed={headers}/{header}");
    }
    let bindings = bindgen::Builder::default()
        .header_contents(
            "stereo_abi.h",
            "#define VK_NO_PROTOTYPES\n\
             #define XR_NO_PROTOTYPES\n\
             #define XR_USE_GRAPHICS_API_VULKAN\n\
             #include <vulkan/vulkan.h>\n\
             #include <openxr/openxr.h>\n\
             #include <openxr/openxr_platform.h>\n\
             static const uint64_t stereo_xr_api_1_0 = XR_API_VERSION_1_0;\n\
             #ifdef XR_API_VERSION_1_1\n\
             static const uint64_t stereo_xr_api_1_1 = XR_API_VERSION_1_1;\n\
             #else\n\
             static const uint64_t stereo_xr_api_1_1 = 0;\n\
             #endif\n\
             static const uint32_t stereo_vk_api_1_1 = VK_API_VERSION_1_1;\n\
             static const uint32_t stereo_vk_api_1_2 = VK_API_VERSION_1_2;\n",
        )
        .clang_args(["-ffreestanding", "-I", &headers])
        .clang_arg(format!("--target={}", env::var("TARGET")?))
        .allowlist_type(concat!(
            "PFN_xr(VoidFunction|GetInstanceProcAddr|EnumerateInstanceExtensionProperties|CreateInstance|",
            "Destroy(Instance|Session|Space|Swapchain)|Get(InstanceProperties|System|SystemProperties|",
            "VulkanGraphicsRequirements2KHR|VulkanGraphicsDevice2KHR)|Enumerate(ViewConfigurationViews|",
            "SwapchainFormats|SwapchainImages)|Create(VulkanInstanceKHR|VulkanDeviceKHR|Session|Swapchain|",
            "ReferenceSpace)|AcquireSwapchainImage|Wait(SwapchainImage|Frame)|ReleaseSwapchainImage|PollEvent|",
            "Begin(Session|Frame)|End(Session|Frame)|RequestExitSession|Locate(Views|Space))",
        ))
        .allowlist_type(concat!(
            "PFN_vk(VoidFunction|Get(InstanceProcAddr|DeviceProcAddr|PhysicalDevice(Properties|",
            "QueueFamilyProperties|MemoryProperties)|DeviceQueue|BufferMemoryRequirements)|",
            "Destroy(Instance|Device|RenderPass|ImageView|Framebuffer|Buffer|CommandPool|Fence)|",
            "Create(RenderPass|ImageView|Framebuffer|Buffer|CommandPool|Fence)|DeviceWaitIdle|",
            "Allocate(Memory|CommandBuffers)|FreeMemory|BindBufferMemory|MapMemory|UnmapMemory|",
            "InvalidateMappedMemoryRanges|Reset(CommandBuffer|Fences)|BeginCommandBuffer|EndCommandBuffer|",
            "Cmd(BeginRenderPass|ClearAttachments|EndRenderPass|CopyImageToBuffer|PipelineBarrier)|",
            "WaitForFences|QueueSubmit)",
        ))
        .allowlist_type(concat!(
            "Xr(EventDataSessionStateChanged|GraphicsBindingVulkan2KHR|SwapchainImageVulkan2KHR|",
            "GraphicsRequirementsVulkan2KHR|CompositionLayerProjection|CompositionLayerProjectionView)",
        ))
        .allowlist_type(concat!(
            "Vk(Access|BufferUsage|CommandBufferUsage|CommandPoolCreate|ImageAspect|",
            "MemoryProperty|PipelineStage|Queue)FlagBits",
        ))
        .allowlist_var("(XR|VK)_.*|stereo_(xr|vk)_api_.*")
        .prepend_enum_name(false)
        .derive_default(true)
        .use_core()
        .layout_tests(false)
        .generate_comments(false)
        .formatter(bindgen::Formatter::None)
        .generate()?;
    bindings.write_to_file(
        PathBuf::from(env::var_os("OUT_DIR").ok_or("missing OUT_DIR")?).join("abi.rs"),
    )?;
    Ok(())
}
