// SPDX-License-Identifier: MIT

use crate::{
    abi::*,
    gles, optional,
    pixels::{HEIGHT, WIDTH},
    report::{Report, Surface, copied_string},
};
use libloading::os::unix::Library;
use std::{
    ffi::{CStr, c_char},
    mem,
    ptr::{null, null_mut},
};

pub(crate) fn probe(egl: &Library, gles: &Library, report: &mut Report) -> Result<(), String> {
    report.stage = "egl_symbols";
    // All function signatures come from the staged Khronos headers. Only
    // checked pointers and values created by this display are sent back to it.
    unsafe {
        macro_rules! opt {
            ($name:literal, $ty:ty) => {{
                let symbol: $ty = optional(egl, $name);
                symbol
            }};
        }
        macro_rules! req {
            ($name:literal, $ty:ty) => {
                opt!($name, $ty).ok_or("missing core EGL symbols")?
            };
        }
        let platform = opt!(c"eglGetPlatformDisplay", PFNEGLGETPLATFORMDISPLAYPROC);
        let terminate = opt!(c"eglTerminate", PFNEGLTERMINATEPROC);
        let choose_config = opt!(c"eglChooseConfig", PFNEGLCHOOSECONFIGPROC);
        let create_pbuffer = opt!(c"eglCreatePbufferSurface", PFNEGLCREATEPBUFFERSURFACEPROC);
        let initialize = req!(c"eglInitialize", PFNEGLINITIALIZEPROC);
        let bind_api = req!(c"eglBindAPI", PFNEGLBINDAPIPROC);
        let create_context = req!(c"eglCreateContext", PFNEGLCREATECONTEXTPROC);
        let make_current = req!(c"eglMakeCurrent", PFNEGLMAKECURRENTPROC);
        let get_error = req!(c"eglGetError", PFNEGLGETERRORPROC);
        let query_string = req!(c"eglQueryString", PFNEGLQUERYSTRINGPROC);
        let get_proc = req!(c"eglGetProcAddress", PFNEGLGETPROCADDRESSPROC);

        let client_exts = query_string(null_mut(), EGL_EXTENSIONS as EGLint);
        report.client_ext_surfaceless = has_token(client_exts, b"EGL_MESA_platform_surfaceless");
        report.client_ext_wayland = has_token(client_exts, b"EGL_EXT_platform_wayland")
            || has_token(client_exts, b"EGL_KHR_platform_wayland");
        report.client_ext_xcb = has_token(client_exts, b"EGL_EXT_platform_xcb");
        report.client_ext_device = has_token(client_exts, b"EGL_EXT_platform_device");

        report.stage = "eglGetPlatformDisplay";
        let display = if let Some(platform) = platform {
            platform(EGL_PLATFORM_SURFACELESS_MESA, null_mut(), null())
        } else {
            let raw = get_proc(c"eglGetPlatformDisplayEXT".as_ptr());
            // eglGetProcAddress returns the erased Khronos function pointer.
            let extension = mem::transmute::<
                __eglMustCastToProperFunctionPointerType,
                PFNEGLGETPLATFORMDISPLAYEXTPROC,
            >(raw);
            extension.map_or(null_mut(), |platform| {
                platform(EGL_PLATFORM_SURFACELESS_MESA, null_mut(), null())
            })
        };
        let egl_failure = |report: &mut Report, message: String| -> String {
            report.egl_error_hex = format!("0x{:04x}", get_error());
            message
        };
        if display.is_null() {
            return Err(egl_failure(
                report,
                "eglGetPlatformDisplay(surfaceless) returned EGL_NO_DISPLAY".into(),
            ));
        }

        report.stage = "eglInitialize";
        if initialize(display, &mut report.egl_major, &mut report.egl_minor) == 0 {
            return Err(egl_failure(report, "eglInitialize failed".into()));
        }
        report.egl_initialized = true;
        report.egl_vendor = copied_string(query_string(display, EGL_VENDOR as EGLint), 256);
        report.egl_version = copied_string(query_string(display, EGL_VERSION as EGLint), 256);
        let extensions = query_string(display, EGL_EXTENSIONS as EGLint);
        report.dpy_ext_no_config_context = has_token(extensions, b"EGL_KHR_no_config_context");
        report.dpy_ext_surfaceless_context = has_token(extensions, b"EGL_KHR_surfaceless_context");

        report.stage = "eglBindAPI";
        if bind_api(EGL_OPENGL_ES_API) == 0 {
            return Err(egl_failure(report, "eglBindAPI failed".into()));
        }

        let pbuffer =
            report.surface_mode == Surface::Pbuffer || !report.dpy_ext_surfaceless_context;
        let mut config = null_mut();
        let mut surface = null_mut();
        if pbuffer || !report.dpy_ext_no_config_context {
            report.stage = "eglChooseConfig";
            let choose_config = choose_config.ok_or("missing eglChooseConfig")?;
            let attributes = [
                EGL_SURFACE_TYPE,
                EGL_PBUFFER_BIT,
                EGL_RENDERABLE_TYPE,
                EGL_OPENGL_ES2_BIT,
                EGL_RED_SIZE,
                8,
                EGL_GREEN_SIZE,
                8,
                EGL_BLUE_SIZE,
                8,
                EGL_ALPHA_SIZE,
                8,
                EGL_NONE,
            ]
            .map(|value| value as EGLint);
            let mut count = 0;
            if choose_config(display, attributes.as_ptr(), &mut config, 1, &mut count) == 0
                || count < 1
            {
                return Err(egl_failure(
                    report,
                    format!("eglChooseConfig failed (ncfg={count})"),
                ));
            }
            if pbuffer {
                report.stage = "eglCreatePbufferSurface";
                let create_pbuffer = create_pbuffer.ok_or("missing eglCreatePbufferSurface")?;
                let attributes = [EGL_WIDTH, WIDTH as u32, EGL_HEIGHT, HEIGHT as u32, EGL_NONE]
                    .map(|value| value as EGLint);
                surface = create_pbuffer(display, config, attributes.as_ptr());
                if surface.is_null() {
                    return Err(egl_failure(report, "eglCreatePbufferSurface failed".into()));
                }
                report.surface_mode = Surface::Pbuffer;
            }
        }

        report.stage = "eglCreateContext";
        let attributes = [EGL_CONTEXT_MAJOR_VERSION, 2, EGL_NONE].map(|value| value as EGLint);
        let context = create_context(display, config, null_mut(), attributes.as_ptr());
        if context.is_null() {
            return Err(egl_failure(report, "eglCreateContext failed".into()));
        }
        report.stage = "eglMakeCurrent";
        if make_current(display, surface, surface, context) == 0 {
            return Err(egl_failure(report, "eglMakeCurrent failed".into()));
        }

        // Preserve the original teardown boundary: failures before readback
        // are reported untouched, and the short-lived process owns the handles.
        gles::render(gles, surface.is_null(), report)?;
        let _ = make_current(display, null_mut(), null_mut(), null_mut());
        if let Some(terminate) = terminate {
            let _ = terminate(display);
        }
    }
    Ok(())
}

unsafe fn has_token(list: *const c_char, token: &[u8]) -> bool {
    if list.is_null() {
        return false;
    }
    unsafe { CStr::from_ptr(list) }
        .to_bytes()
        .split(|&byte| byte == b' ')
        .any(|word| word == token)
}
