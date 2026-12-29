// SPDX-License-Identifier: MIT
//! Disconnected Vulkan dispatch. No loader, driver, compositor or GPU.
use super::*;
use std::cell::{Cell, RefCell};

thread_local! {
    static LOG: RefCell<String> = const { RefCell::new(String::new()) };
    static OUTPUT: Cell<u64> = const { Cell::new(22) };
    static FAIL: Cell<&'static str> = const { Cell::new("") };
}

pub fn record(line: String) {
    LOG.with_borrow_mut(|s| s.push_str(&line));
}

fn log() -> String {
    LOG.take()
}

pub fn entry() -> Entry {
    unsafe {
        Entry::from_static_fn(ash::StaticFn {
            get_instance_proc_addr: lookup,
        })
    }
}

unsafe extern "system" fn lookup(_: vk::Instance, name: *const c_char) -> vk::PFN_vkVoidFunction {
    // Check every function against ash's actual ABI before erasing the type.
    macro_rules! dispatch {
        ($($name:literal => $ty:ident: $f:ident),*) => {
            match unsafe { CStr::from_ptr(name) }.to_bytes() {
                $($name => unsafe { std::mem::transmute::<vk::$ty, vk::PFN_vkVoidFunction>($f) },)*
                _ => None,
            }
        };
    }
    dispatch! {
        b"vkCreateInstance" => PFN_vkCreateInstance: create,
        b"vkEnumeratePhysicalDevices" => PFN_vkEnumeratePhysicalDevices: enumerate,
        b"vkGetPhysicalDeviceProperties" => PFN_vkGetPhysicalDeviceProperties: properties,
        b"vkGetPhysicalDeviceQueueFamilyProperties" => PFN_vkGetPhysicalDeviceQueueFamilyProperties: families,
        b"vkCreateDevice" => PFN_vkCreateDevice: device,
        b"vkGetDeviceProcAddr" => PFN_vkGetDeviceProcAddr: device_lookup,
        b"vkGetDeviceQueue" => PFN_vkGetDeviceQueue: queue,
        b"vkCreateCommandPool" => PFN_vkCreateCommandPool: pool
    }
}

unsafe extern "system" fn device_lookup(
    _: vk::Device,
    name: *const c_char,
) -> vk::PFN_vkVoidFunction {
    unsafe { lookup(vk::Instance::null(), name) }
}

unsafe extern "system" fn create(
    info: *const vk::InstanceCreateInfo<'_>,
    _: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::Instance,
) -> vk::Result {
    if FAIL.get() == "instance" {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    }
    unsafe {
        if (*info).enabled_extension_count != 2 {
            return vk::Result::ERROR_INITIALIZATION_FAILED;
        }
        *out = vk::Instance::from_raw(71);
    }
    vk::Result::SUCCESS
}

unsafe extern "system" fn enumerate(
    instance: vk::Instance,
    count: *mut u32,
    out: *mut vk::PhysicalDevice,
) -> vk::Result {
    if instance.as_raw() != 71 || FAIL.get() == "enumeration" {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    }
    unsafe {
        *count = 3;
        if !out.is_null() {
            for (i, id) in [11, 22, 33].into_iter().enumerate() {
                *out.add(i) = vk::PhysicalDevice::from_raw(id);
            }
        }
    }
    vk::Result::SUCCESS
}

unsafe extern "system" fn properties(
    gpu: vk::PhysicalDevice,
    out: *mut vk::PhysicalDeviceProperties,
) {
    let vendor = if gpu.as_raw() == 11 || FAIL.get() == "selection" {
        0
    } else {
        0x5143
    };
    unsafe {
        *out = vk::PhysicalDeviceProperties {
            vendor_id: vendor,
            ..Default::default()
        }
    };
}

unsafe extern "system" fn families(
    _: vk::PhysicalDevice,
    n: *mut u32,
    out: *mut vk::QueueFamilyProperties,
) {
    unsafe {
        *n = 1;
        if !out.is_null() {
            *out = vk::QueueFamilyProperties {
                queue_flags: vk::QueueFlags::GRAPHICS,
                ..Default::default()
            };
        }
    }
}

unsafe extern "system" fn device(
    gpu: vk::PhysicalDevice,
    info: *const vk::DeviceCreateInfo<'_>,
    _: *const vk::AllocationCallbacks<'_>,
    out: *mut vk::Device,
) -> vk::Result {
    if FAIL.get() == "device" {
        return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
    }
    if gpu.as_raw() != 22 || unsafe { (*info).enabled_extension_count } != 0 {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    }
    unsafe { *out = vk::Device::from_raw(4) };
    vk::Result::SUCCESS
}

unsafe extern "system" fn queue(_: vk::Device, _: u32, _: u32, out: *mut vk::Queue) {
    unsafe { *out = vk::Queue::from_raw(5) };
}

unsafe extern "system" fn pool(
    _: vk::Device,
    _: *const vk::CommandPoolCreateInfo<'_>,
    _: *const vk::AllocationCallbacks<'_>,
    _: *mut vk::CommandPool,
) -> vk::Result {
    // A later failure must not erase either successful creation.
    vk::Result::ERROR_OUT_OF_HOST_MEMORY
}

unsafe extern "C" fn instance_list(p: *mut c_char, n: u32) -> u32 {
    let bytes = b"VK_TEST_private VK_KHR_surface \0";
    if n != 4096 {
        return 0;
    }
    unsafe {
        p.cast::<u8>()
            .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len())
    };
    // Advertise a short length despite an otherwise usable panel string.
    bytes.len() as u32 - u32::from(FAIL.get() == "short")
}

unsafe extern "C" fn device_list(gpu: vk::PhysicalDevice, p: *mut c_char, n: u32) -> u32 {
    if gpu.as_raw() != 22 || n != 4096 {
        return 0;
    }
    unsafe { *p = 0 };
    1
}

unsafe extern "C" fn present(_: u64, _: *const Texture) -> i32 {
    -1
}

#[test]
fn ordinary_entry_is_silent() {
    assert!(unsafe { panel_open(instance_list, device_list, present) }.is_null());
    assert!(log().is_empty());
}

#[test]
fn classification_does_not_replace_the_panel_parser() {
    for (bytes, n, status, accepted) in [
        (&b""[..], 0, "absent", false),
        (b"\0", 1, "empty", true),
        (b"", 4097, "oversize", false),
        (b"VK_KHR_surface", 15, "bad-length", true),
        (b"a\0b\0", 4, "bad-length", true),
        (b"PRIVATE\0", 8, "bad-token", true),
        (b" \0", 2, "bad-token", true),
        (b" VK_A_B\0", 8, "bad-token", true),
        (b"VK_A_B  \0", 9, "bad-token", true),
        (b"VK_A_B  VK_C_D\0", 15, "bad-token", true),
        (b"VK_A_B \0", 8, "valid", true),
        (b"VK_A_B\0", 7, "valid", true),
    ] {
        let mut obs = Observation {
            enabled: true,
            output: None,
        };
        let result = extensions(
            |p, _| {
                unsafe {
                    p.cast::<u8>()
                        .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len())
                };
                n
            },
            &mut obs,
            "instance-list",
        );
        assert_eq!(result.is_ok(), accepted);
        let row = log();
        assert!(row.contains(status), "{row}");
        assert!(!row.contains("PRIVATE"));
    }
}

#[cfg(feature = "observe-init")]
mod observed {
    use super::*;
    unsafe extern "C" fn output(p: *mut u64, kind: i32, instance: vk::Instance) {
        if kind == 2 && instance.as_raw() == 71 {
            unsafe { *p = OUTPUT.get() };
        }
    }

    fn attempt(callback: Option<observation::GetOutputDevice>) -> String {
        assert!(
            unsafe { panel_open_observed_v1(instance_list, device_list, present, callback) }
                .is_null()
        );
        log()
    }

    #[test]
    fn same_instance_and_unchanged_first_qualcomm() {
        for (id, state) in [
            (22, "selected"),
            (33, "other"),
            (0, "unknown"),
            (99, "unmatched"),
        ] {
            OUTPUT.set(id);
            let rows = attempt(Some(output));
            assert_eq!(
                rows,
                format!(
                    "PICO_INIT_V1 instance-list=valid bytes=32 tokens=2\n\
                     PICO_INIT_V1 instance=ok\n\
                     PICO_INIT_V1 device-list=empty bytes=1 tokens=0\n\
                     PICO_INIT_V1 device=ok\n\
                     PICO_INIT_V1 output={state} adapters=3\n"
                )
            );
        }
        let rows = attempt(None);
        assert!(rows.contains("output=unavailable"));
        assert!(rows.contains("device=ok\n"));
    }

    #[test]
    fn partial_attempts_are_independent() {
        for (stage, last) in [
            ("instance", "instance=unsupported"),
            ("enumeration", "enumeration=failed"),
            ("selection", "selection=absent"),
            ("device", "device=unsupported"),
        ] {
            FAIL.set(stage);
            let rows = attempt(Some(output));
            assert!(rows.contains(last), "{rows}");
            assert!(!rows.contains("device=ok"));
            assert_eq!(rows.contains("device-list="), stage == "device");
        }
        FAIL.set("short");
        let rows = attempt(Some(output));
        assert!(rows.contains("instance-list=bad-length"));
        assert!(rows.contains("output=unavailable"));
        assert!(rows.contains("device=ok"));
    }
}
