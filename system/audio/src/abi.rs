// SPDX-License-Identifier: MIT
//! The Linux dynamic loader and the SPA v1 ABI subset used by this executable.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};

#[repr(C)]
struct DlInfo {
    filename: *const c_char,
    base: *mut c_void,
    symbol_name: *const c_char,
    symbol_address: *mut c_void,
}

#[link(name = "dl")]
unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dladdr(address: *const c_void, info: *mut DlInfo) -> c_int;
}

unsafe extern "C" {
    fn calloc(count: usize, size: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
}

// Provider libraries live until process exit, as in the original probe. PipeWire
// and SPA may retain function pointers in process-wide state.
pub(crate) struct Library(NonNull<c_void>);

impl Library {
    pub(crate) fn open(name: &CStr) -> Option<Self> {
        const RTLD_NOW: c_int = 2;
        const RTLD_LOCAL: c_int = 0;
        // SAFETY: name is NUL-terminated and flags are glibc RTLD constants.
        NonNull::new(unsafe { dlopen(name.as_ptr(), RTLD_NOW | RTLD_LOCAL) }).map(Self)
    }

    pub(crate) fn address(&self, name: &CStr) -> Option<NonNull<c_void>> {
        // SAFETY: self holds a live dlopen handle and name is NUL-terminated.
        NonNull::new(unsafe { dlsym(self.0.as_ptr(), name.as_ptr()) })
    }
}

// Every call declares the exact signature for the named symbol in the pinned
// provider's Linux C ABI. POSIX dlsym addresses can be used as function pointers.
macro_rules! symbol {
    ($lib:expr, $name:literal, $signature:ty) => {
        $lib.address($name).map(|address| unsafe {
            core::mem::transmute::<*mut core::ffi::c_void, $signature>(address.as_ptr())
        })
    };
}
pub(crate) use symbol;

/// `value` must be null or point to provider-owned NUL-terminated storage for 'a.
pub(crate) unsafe fn string<'a>(value: *const c_char) -> Option<&'a CStr> {
    NonNull::new(value.cast_mut()).map(|value| {
        // SAFETY: the calling FFI boundary guarantees storage and lifetime.
        unsafe { CStr::from_ptr(value.as_ptr()) }
    })
}

pub(crate) fn provider_path(address: InterfaceFn) -> Option<PathBuf> {
    let mut info = DlInfo {
        filename: ptr::null(),
        base: ptr::null_mut(),
        symbol_name: ptr::null(),
        symbol_address: ptr::null_mut(),
    };
    // SAFETY: info is an initialized dladdr out-parameter and address comes
    // from a live plugin handle, which remains loaded until this call returns.
    if unsafe { dladdr(address as *const c_void, &mut info) } == 0 {
        return None;
    }
    let filename = unsafe { string(info.filename) }?.to_bytes();
    if filename.is_empty() {
        return None;
    }
    let path = Path::new(std::ffi::OsStr::from_bytes(filename));
    Some(path.canonicalize().unwrap_or_else(|_| path.to_owned()))
}

#[repr(C)]
pub(crate) struct DictItem {
    key: *const c_char,
    value: *const c_char,
}

#[repr(C)]
pub(crate) struct Dict {
    flags: u32,
    n_items: u32,
    items: *const DictItem,
}

impl Dict {
    pub(crate) fn new(items: &[DictItem]) -> Self {
        Self {
            flags: 0,
            n_items: items.len().try_into().expect("small SPA dictionary"),
            items: items.as_ptr(),
        }
    }
}

pub(crate) fn null_properties() -> [DictItem; 4] {
    [
        (c"api.alsa.path", c"null"),
        (c"api.alsa.period-size", c"1024"),
        (c"api.alsa.headroom", c"2048"),
        (c"api.alsa.disable-batch", c"true"),
    ]
    .map(|(key, value)| DictItem {
        key: key.as_ptr(),
        value: value.as_ptr(),
    })
}

#[repr(C)]
pub(crate) struct Support {
    type_: *const c_char,
    data: *mut c_void,
}

impl Support {
    pub(crate) fn new(type_: &'static CStr, data: *mut c_void) -> Self {
        Self {
            type_: type_.as_ptr(),
            data,
        }
    }
}

type InterfaceFn = unsafe extern "C" fn(*mut Handle, *const c_char, *mut *mut c_void) -> c_int;

#[repr(C)]
pub(crate) struct Handle {
    version: u32,
    get_interface: Option<InterfaceFn>,
    clear: Option<unsafe extern "C" fn(*mut Handle) -> c_int>,
}

pub(crate) type EnumFactory = unsafe extern "C" fn(*mut *const Factory, *mut u32) -> c_int;

#[repr(C)]
pub(crate) struct Factory {
    version: u32,
    name: *const c_char,
    info: *const Dict,
    get_size: Option<unsafe extern "C" fn(*const Factory, *const Dict) -> usize>,
    init: Option<
        unsafe extern "C" fn(
            *const Factory,
            *mut Handle,
            *const Dict,
            *const Support,
            u32,
        ) -> c_int,
    >,
    // Opaque spa_interface_info: this diagnostic never invokes enum_interface_info.
    enum_interface_info:
        Option<unsafe extern "C" fn(*const Factory, *mut *const c_void, *mut u32) -> c_int>,
}

/// The provider's enumerate symbol must have the declared ABI, and its library
/// must remain loaded. A successful enumeration returns provider-owned storage.
pub(crate) unsafe fn next_factory(
    enumerate: EnumFactory,
    index: &mut u32,
) -> Option<Option<&'static Factory>> {
    let mut factory = ptr::null();
    // SAFETY: provider contract above; index and factory are live out-parameters.
    if unsafe { enumerate(&mut factory, index) } != 1 {
        return None;
    }
    // SAFETY: factories are static in these process-lifetime pinned providers.
    Some(unsafe { factory.as_ref() })
}

impl Factory {
    pub(crate) fn name(&self) -> Option<&CStr> {
        // SAFETY: the plugin owns the immutable factory-name string.
        unsafe { string(self.name) }
    }

    /// Any pointed-to information and support interfaces must be live during
    /// initialization; support handles must outlive the returned handle.
    pub(crate) unsafe fn create(
        &self,
        info: Option<&Dict>,
        support: &[Support],
    ) -> Result<OwnedHandle, c_int> {
        let size = self.get_size.ok_or(-22)?;
        let init = self.init.ok_or(-22)?;
        let info = info.map_or(ptr::null(), ptr::from_ref);
        let support_ptr = if support.is_empty() {
            ptr::null()
        } else {
            support.as_ptr()
        };
        // SAFETY: the factory and its callback types come from the pinned SPA v1
        // provider; info and support storage are valid under the calling contract.
        let handle = unsafe {
            let bytes = size(self, info).max(size_of::<Handle>());
            NonNull::new(calloc(1, bytes).cast::<Handle>()).ok_or(-12)?
        };
        // SAFETY: the allocation has the size and alignment required by SPA.
        let rc = unsafe {
            init(
                self,
                handle.as_ptr(),
                info,
                support_ptr,
                support.len() as u32,
            )
        };
        if rc < 0 {
            // SAFETY: init failed and the probe still owns the original allocation.
            unsafe { free(handle.as_ptr().cast()) };
            return Err(rc);
        }
        Ok(OwnedHandle(handle))
    }
}

/// `handle` must be a live, initialized SPA v1 handle.
pub(crate) unsafe fn interface(
    handle: NonNull<Handle>,
    type_: &CStr,
) -> (c_int, *mut c_void, Option<InterfaceFn>) {
    // SAFETY: the caller provides a live handle owned by its SPA provider.
    let method = unsafe { handle.as_ref().get_interface };
    let mut out = ptr::null_mut();
    let Some(get) = method else {
        return (-22, out, None);
    };
    // SAFETY: type_ is NUL-terminated and out is a live out-parameter.
    let rc = unsafe { get(handle.as_ptr(), type_.as_ptr(), &mut out) };
    (rc, out, method)
}

pub(crate) struct OwnedHandle(NonNull<Handle>);

impl OwnedHandle {
    pub(crate) fn get(&self, type_: &CStr) -> (c_int, *mut c_void) {
        // SAFETY: a successfully initialized handle is owned until Drop.
        let (rc, out, _) = unsafe { interface(self.0, type_) };
        (rc, out)
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: self owns this initialized handle and its calloc allocation.
        unsafe {
            if let Some(clear) = self.0.as_ref().clear {
                clear(self.0.as_ptr());
            }
            free(self.0.as_ptr().cast());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn linux_64_bit_spa_layout() {
        assert_eq!(size_of::<DictItem>(), 16);
        assert_eq!(size_of::<Dict>(), 16);
        assert_eq!(size_of::<Support>(), 16);
        assert_eq!(offset_of!(Handle, get_interface), 8);
        assert_eq!(offset_of!(Handle, clear), 16);
        assert_eq!(size_of::<Handle>(), 24);
        assert_eq!(offset_of!(Factory, get_size), 24);
        assert_eq!(offset_of!(Factory, init), 32);
        assert_eq!(offset_of!(Factory, enum_interface_info), 40);
        assert_eq!(size_of::<Factory>(), 48);
    }
}
