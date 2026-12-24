// SPDX-License-Identifier: MIT

use crate::{
    abi::*,
    optional,
    pixels::{self, CLEAR, HEIGHT, LEFT, LOWER_RIGHT, PIXEL_BYTES, WIDTH},
    report::{Report, copied_string},
};
use libloading::os::unix::Library;
use std::{
    ffi::{CStr, c_char},
    mem::size_of_val,
    ptr::null,
};

const VERTEX: &CStr =
    c"attribute vec2 a_pos;\nvoid main() { gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
const FRAGMENT: &CStr =
    c"precision mediump float;\nuniform vec4 u_color;\nvoid main() { gl_FragColor = u_color; }\n";
const VERTICES: [GLfloat; 16] = [
    -1.0, -1.0, 0.0, -1.0, -1.0, 1.0, 0.0, 1.0, 0.0, -1.0, 1.0, -1.0, 0.0, 0.0, 1.0, 0.0,
];

pub(crate) fn render(gl: &Library, use_fbo: bool, report: &mut Report) -> Result<(), String> {
    report.stage = "gles_symbols";
    // Call only generated Khronos signatures against the current EGL context.
    // Upload and readback pointers refer to buffers of the declared sizes.
    unsafe {
        macro_rules! req {
            ($name:literal, $ty:ty) => {{
                let pointer: $ty = optional(gl, $name);
                pointer.ok_or_else(|| format!("missing GL symbol {}", $name.to_string_lossy()))?
            }};
        }
        let get_string = req!(c"glGetString", PFNGLGETSTRINGPROC);
        let get_error = req!(c"glGetError", PFNGLGETERRORPROC);
        let gen_textures = req!(c"glGenTextures", PFNGLGENTEXTURESPROC);
        let bind_texture = req!(c"glBindTexture", PFNGLBINDTEXTUREPROC);
        let tex_parameter = req!(c"glTexParameteri", PFNGLTEXPARAMETERIPROC);
        let tex_image = req!(c"glTexImage2D", PFNGLTEXIMAGE2DPROC);
        let gen_framebuffers = req!(c"glGenFramebuffers", PFNGLGENFRAMEBUFFERSPROC);
        let bind_framebuffer = req!(c"glBindFramebuffer", PFNGLBINDFRAMEBUFFERPROC);
        let attach_texture = req!(c"glFramebufferTexture2D", PFNGLFRAMEBUFFERTEXTURE2DPROC);
        let framebuffer_status = req!(c"glCheckFramebufferStatus", PFNGLCHECKFRAMEBUFFERSTATUSPROC);
        let viewport = req!(c"glViewport", PFNGLVIEWPORTPROC);
        let clear_color = req!(c"glClearColor", PFNGLCLEARCOLORPROC);
        let clear = req!(c"glClear", PFNGLCLEARPROC);
        let create_shader = req!(c"glCreateShader", PFNGLCREATESHADERPROC);
        let shader_source = req!(c"glShaderSource", PFNGLSHADERSOURCEPROC);
        let compile_shader = req!(c"glCompileShader", PFNGLCOMPILESHADERPROC);
        let get_shader = req!(c"glGetShaderiv", PFNGLGETSHADERIVPROC);
        let shader_log = req!(c"glGetShaderInfoLog", PFNGLGETSHADERINFOLOGPROC);
        let create_program = req!(c"glCreateProgram", PFNGLCREATEPROGRAMPROC);
        let attach_shader = req!(c"glAttachShader", PFNGLATTACHSHADERPROC);
        let bind_attribute = req!(c"glBindAttribLocation", PFNGLBINDATTRIBLOCATIONPROC);
        let link_program = req!(c"glLinkProgram", PFNGLLINKPROGRAMPROC);
        let get_program = req!(c"glGetProgramiv", PFNGLGETPROGRAMIVPROC);
        let program_log = req!(c"glGetProgramInfoLog", PFNGLGETPROGRAMINFOLOGPROC);
        let use_program = req!(c"glUseProgram", PFNGLUSEPROGRAMPROC);
        let get_uniform_location = req!(c"glGetUniformLocation", PFNGLGETUNIFORMLOCATIONPROC);
        let uniform = req!(c"glUniform4f", PFNGLUNIFORM4FPROC);
        let gen_buffers = req!(c"glGenBuffers", PFNGLGENBUFFERSPROC);
        let bind_buffer = req!(c"glBindBuffer", PFNGLBINDBUFFERPROC);
        let buffer_data = req!(c"glBufferData", PFNGLBUFFERDATAPROC);
        let enable_attribute = req!(
            c"glEnableVertexAttribArray",
            PFNGLENABLEVERTEXATTRIBARRAYPROC
        );
        let attrib_pointer = req!(c"glVertexAttribPointer", PFNGLVERTEXATTRIBPOINTERPROC);
        let draw_arrays = req!(c"glDrawArrays", PFNGLDRAWARRAYSPROC);
        let finish = req!(c"glFinish", PFNGLFINISHPROC);
        let pixel_store = req!(c"glPixelStorei", PFNGLPIXELSTOREIPROC);
        let read_pixels = req!(c"glReadPixels", PFNGLREADPIXELSPROC);

        report.gl_vendor = copied_string(get_string(GL_VENDOR).cast(), 256);
        report.gl_renderer = copied_string(get_string(GL_RENDERER).cast(), 512);
        report.gl_version = copied_string(get_string(GL_VERSION).cast(), 256);
        report.gl_glsl_version = copied_string(get_string(GL_SHADING_LANGUAGE_VERSION).cast(), 256);
        let (width, height) = (WIDTH as GLsizei, HEIGHT as GLsizei);

        if use_fbo {
            report.stage = "fbo_setup";
            let (mut texture, mut framebuffer) = (0, 0);
            gen_textures(1, &mut texture);
            bind_texture(GL_TEXTURE_2D, texture);
            tex_parameter(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST as GLint);
            tex_parameter(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST as GLint);
            tex_image(
                GL_TEXTURE_2D,
                0,
                GL_RGBA as GLint,
                width,
                height,
                0,
                GL_RGBA,
                GL_UNSIGNED_BYTE,
                null(),
            );
            gen_framebuffers(1, &mut framebuffer);
            bind_framebuffer(GL_FRAMEBUFFER, framebuffer);
            attach_texture(
                GL_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_TEXTURE_2D,
                texture,
                0,
            );
            let status = framebuffer_status(GL_FRAMEBUFFER);
            if status != GL_FRAMEBUFFER_COMPLETE {
                return Err(format!("FBO incomplete: 0x{status:x}"));
            }
        }

        report.stage = "shader_compile";
        let compile = |kind, source: &CStr| {
            let shader = create_shader(kind);
            if shader == 0 {
                return Err("glCreateShader returned 0".into());
            }
            shader_source(shader, 1, &source.as_ptr(), null());
            compile_shader(shader);
            let mut success = 0;
            get_shader(shader, GL_COMPILE_STATUS, &mut success);
            if success != 0 {
                Ok(shader)
            } else {
                Err(log_message("shader compile failed", |size, buffer| {
                    shader_log(shader, size, std::ptr::null_mut(), buffer);
                }))
            }
        };
        let vertex = compile(GL_VERTEX_SHADER, VERTEX)?;
        let fragment = compile(GL_FRAGMENT_SHADER, FRAGMENT)?;

        report.stage = "program_link";
        let program = create_program();
        attach_shader(program, vertex);
        attach_shader(program, fragment);
        bind_attribute(program, 0, c"a_pos".as_ptr());
        link_program(program);
        let mut linked = 0;
        get_program(program, GL_LINK_STATUS, &mut linked);
        if linked == 0 {
            return Err(log_message("program link failed", |size, buffer| {
                program_log(program, size, std::ptr::null_mut(), buffer);
            }));
        }

        report.stage = "render_readback";
        let mut buffer = 0;
        gen_buffers(1, &mut buffer);
        bind_buffer(GL_ARRAY_BUFFER, buffer);
        buffer_data(
            GL_ARRAY_BUFFER,
            size_of_val(&VERTICES) as GLsizeiptr,
            VERTICES.as_ptr().cast(),
            GL_STATIC_DRAW,
        );
        viewport(0, 0, width, height);
        let [r, g, b, a] = color(CLEAR);
        clear_color(r, g, b, a);
        clear(GL_COLOR_BUFFER_BIT);

        use_program(program);
        let location = get_uniform_location(program, c"u_color".as_ptr());
        enable_attribute(0);
        attrib_pointer(0, 2, GL_FLOAT, GL_FALSE as GLboolean, 0, null());
        for (first, rgba) in [(0, LEFT), (4, LOWER_RIGHT)] {
            let [r, g, b, a] = color(rgba);
            uniform(location, r, g, b, a);
            draw_arrays(GL_TRIANGLE_STRIP, first, 4);
        }
        finish();
        let mut readback = [0; PIXEL_BYTES];
        pixel_store(GL_PACK_ALIGNMENT, 1);
        read_pixels(
            0,
            0,
            width,
            height,
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            readback.as_mut_ptr().cast(),
        );
        let error = get_error();
        if error != GL_NO_ERROR {
            return Err(format!("GL error 0x{error:x} during render/readback"));
        }

        report.stage = "pixel_verify";
        report.pixels = pixels::inspect(&readback);
        if report.pixels.render_ok {
            report.stage = "complete";
        } else {
            report.error = format!(
                "pixel mismatch: bad={} max_delta={}",
                report.pixels.pixels_bad, report.pixels.max_channel_delta
            );
        }
    }
    Ok(())
}

fn log_message(default: &str, read: impl FnOnce(GLsizei, *mut c_char)) -> String {
    let mut buffer = [0u8; 512];
    read(buffer.len() as GLsizei, buffer.as_mut_ptr().cast());
    buffer[511] = 0;
    match CStr::from_bytes_until_nul(&buffer) {
        Ok(message) if !message.is_empty() => message.to_string_lossy().into_owned(),
        _ => default.into(),
    }
}

fn color(rgba: [u8; 4]) -> [f32; 4] {
    rgba.map(|channel| f32::from(channel) / 255.0)
}
