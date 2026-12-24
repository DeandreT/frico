// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::ffi::{CStr, c_int, c_void};
use std::ptr::NonNull;

pub(crate) struct Library(NonNull<c_void>);

fn error() -> Option<String> {
    // SAFETY: dlerror returns null or a valid thread-local NUL-terminated string.
    let error = unsafe { libc::dlerror() };
    (!error.is_null()).then(|| {
        unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned()
    })
}

impl Library {
    pub(crate) fn open(path: &CStr) -> Result<Self, String> {
        // SAFETY: path is NUL-terminated; this process runs in the caller's isolation boundary.
        let handle = unsafe {
            libc::dlerror();
            libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL)
        };
        NonNull::new(handle)
            .map(Self)
            .ok_or_else(|| error().unwrap_or_else(|| "unknown dlopen failure".into()))
    }

    pub(crate) fn symbol(&self, name: &CStr) -> Result<NonNull<c_void>, Option<String>> {
        // SAFETY: self owns a live dlopen handle and the symbol name is NUL-terminated.
        let address = unsafe {
            libc::dlerror();
            libc::dlsym(self.0.as_ptr(), name.as_ptr())
        };
        match (NonNull::new(address), error()) {
            (Some(symbol), None) => Ok(symbol),
            (_, error) => Err(error),
        }
    }

    pub(crate) fn close(self) -> Result<(), String> {
        // SAFETY: this consumes the only owner of the live handle.
        if unsafe { libc::dlclose(self.0.as_ptr()) } == 0 {
            Ok(())
        } else {
            Err(error().unwrap_or_else(|| "unknown dlclose failure".into()))
        }
    }
}

pub(crate) fn loaded_objects() -> Vec<String> {
    unsafe extern "C" fn collect(
        info: *mut libc::dl_phdr_info,
        _: usize,
        context: *mut c_void,
    ) -> c_int {
        // SAFETY: the loader supplies the record during this callback and context is our Vec.
        let names = unsafe { &mut *context.cast::<Vec<String>>() };
        if let Some(info) = unsafe { info.as_ref() }
            && !info.dlpi_name.is_null()
            && names.len() < 256
        {
            let name = unsafe { CStr::from_ptr(info.dlpi_name) };
            if !name.is_empty() {
                names.push(name.to_string_lossy().into_owned());
            }
        }
        0
    }
    let mut names = Vec::new();
    // SAFETY: the callback is synchronous, with an exclusive pointer to names.
    unsafe { libc::dl_iterate_phdr(Some(collect), (&raw mut names).cast()) };
    names
}
