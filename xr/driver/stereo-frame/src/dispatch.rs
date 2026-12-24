// SPDX-License-Identifier: MIT
//! Loader lifetime and typed dispatch for the two dynamically linked Linux APIs.

use core::ffi::CStr;

use libloading::os::unix::{Library, RTLD_LOCAL, RTLD_NOW};

use crate::abi::*;

// Khronos exposes typed entry points through a generic C function pointer. The
// tables below resolve by the matching Khronos name and reject null before use.
macro_rules! proc_address {
    ($raw:expr, $kind:ty) => {{
        let raw: Option<unsafe extern "C" fn()> = $raw;
        // SAFETY: the symbol's header declaration supplies the matching ABI.
        unsafe { core::mem::transmute::<_, $kind>(raw) }
    }};
}

macro_rules! dispatch_table {
    ($name:ident { $($field:ident : $kind:ty = $symbol:literal),+ $(,)? }) => {
        pub(crate) struct $name { $(pub $field: $kind),+ }
        impl $name {
            pub(crate) fn load(
                mut get: impl FnMut(&core::ffi::CStr) -> Option<unsafe extern "C" fn()>,
            ) -> Option<Self> {
                $(
                    let $field = $crate::dispatch::proc_address!(get($symbol), $kind);
                    $field?;
                )+
                Some(Self { $($field),+ })
            }
        }
    };
}

macro_rules! call {
    ($function:expr; $($value:expr),* $(,)?) => {{
        let function = ($function).expect("required Khronos function was resolved");
        // SAFETY: callers supply live handles, sized buffers, and pointers valid
        // for this call according to the Khronos function's header signature.
        unsafe { function($($value),*) }
    }};
}

pub(crate) use {call, dispatch_table, proc_address};

pub(crate) struct XrLoader {
    _library: Library,
    get: PFN_xrGetInstanceProcAddr,
}

impl XrLoader {
    pub(crate) fn open() -> Option<Self> {
        let library = open("libopenxr_loader.so.1", "libopenxr_loader.so")?;
        // SAFETY: Khronos declares the loader entry point with this ABI.
        let get =
            *unsafe { library.get::<PFN_xrGetInstanceProcAddr>(b"xrGetInstanceProcAddr") }.ok()?;
        get?;
        Some(Self {
            _library: library,
            get,
        })
    }

    pub(crate) fn proc(&self, instance: XrInstance, name: &CStr) -> PFN_xrVoidFunction {
        let mut proc = None;
        let code = call!(self.get; instance, name.as_ptr(), &mut proc);
        if code < 0 { None } else { proc }
    }
}

pub(crate) struct VkLoader {
    _library: Library,
    pub get: PFN_vkGetInstanceProcAddr,
}

impl VkLoader {
    pub(crate) fn open() -> Option<Self> {
        let library = open("libvulkan.so.1", "libvulkan.so")?;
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

fn open(versioned: &str, fallback: &str) -> Option<Library> {
    // SAFETY: the harness sets trusted library paths for the isolated runtime.
    unsafe { Library::open(Some(versioned), RTLD_NOW | RTLD_LOCAL) }
        .or_else(|_| unsafe { Library::open(Some(fallback), RTLD_NOW | RTLD_LOCAL) })
        .ok()
}
