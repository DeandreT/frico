// SPDX-License-Identifier: MIT

use crate::ffi::*;
use core::ffi::CStr;

pub(crate) struct Loader {
    gipa: PFN_xrGetInstanceProcAddr,
    #[cfg(feature = "dlopen")]
    handle: *mut core::ffi::c_void,
}

#[cfg(feature = "dlopen")]
unsafe extern "C" {
    fn dlopen(
        filename: *const core::ffi::c_char,
        flags: core::ffi::c_int,
    ) -> *mut core::ffi::c_void;
    fn dlsym(
        handle: *mut core::ffi::c_void,
        name: *const core::ffi::c_char,
    ) -> *mut core::ffi::c_void;
    fn dlclose(handle: *mut core::ffi::c_void) -> core::ffi::c_int;
}

pub(crate) const DYNAMIC: bool = cfg!(feature = "dlopen");

impl Loader {
    pub(crate) unsafe fn open(opts: &FricoXrProbeOptions, report: &mut FricoXrReport) -> Self {
        let mut loader = Self {
            gipa: opts.injected_get_instance_proc_addr,
            #[cfg(feature = "dlopen")]
            handle: core::ptr::null_mut(),
        };
        if loader.gipa.is_some() {
            report.loader_mode = FRICO_XR_LOADER_INJECTED;
            report.loader_available = true;
            return loader;
        }

        #[cfg(feature = "dlopen")]
        {
            report.loader_mode = FRICO_XR_LOADER_DLOPEN;
            // RTLD_NOW | RTLD_LOCAL on the supported Linux and Android ABIs.
            const FLAGS: core::ffi::c_int = 2;
            let path = opts.loader_library_path;
            if !path.is_null() && unsafe { *path != 0 } {
                loader.handle = unsafe { dlopen(path, FLAGS) };
            } else {
                let names = if cfg!(target_os = "android") {
                    [c"libopenxr_loader.so", c"libopenxr_loader.so.1"]
                } else {
                    [c"libopenxr_loader.so.1", c"libopenxr_loader.so"]
                };
                for name in names {
                    loader.handle = unsafe { dlopen(name.as_ptr(), FLAGS) };
                    if !loader.handle.is_null() {
                        break;
                    }
                }
            }
            if loader.handle.is_null() {
                report.loader_status = FRICO_XR_LOADER_STATUS_OPEN_FAILED;
                return loader;
            }
            let symbol = unsafe { dlsym(loader.handle, c"xrGetInstanceProcAddr".as_ptr()) };
            if symbol.is_null() {
                report.loader_status = FRICO_XR_LOADER_STATUS_SYMBOL_MISSING;
                return loader;
            }
            // Khronos defines the dynamic loader entry point with this exact type.
            loader.gipa = unsafe { core::mem::transmute::<_, PFN_xrGetInstanceProcAddr>(symbol) };
        }
        #[cfg(all(feature = "linked-loader", not(feature = "dlopen")))]
        {
            report.loader_mode = FRICO_XR_LOADER_DIRECT;
            loader.gipa = Some(xrGetInstanceProcAddr);
        }
        report.loader_available = loader.gipa.is_some();
        loader
    }

    pub(crate) fn lookup(&self, instance: XrInstance, name: &CStr) -> PFN_xrVoidFunction {
        let mut function = None;
        let result = unsafe { (self.gipa?)(instance, name.as_ptr(), &mut function) };
        if result < 0 { None } else { function }
    }
}

impl Drop for Loader {
    fn drop(&mut self) {
        #[cfg(feature = "dlopen")]
        if !self.handle.is_null() {
            unsafe { dlclose(self.handle) };
        }
    }
}

// Keep Khronos symbol names paired with their generated function pointer types.
macro_rules! xr_proc {
    ($loader:expr, $instance:expr, $symbol:literal, $ty:ty) => {{
        let name = core::ffi::CStr::from_bytes_with_nul(concat!($symbol, "\0").as_bytes())
            .expect("literal command name");
        let function = $loader.lookup($instance, name);
        // The caller supplies the official PFN type for this name.
        unsafe { core::mem::transmute::<PFN_xrVoidFunction, $ty>(function) }
    }};
}
pub(crate) use xr_proc;
