// SPDX-License-Identifier: MIT

use std::{env, error::Error, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=ZINK_PROBE_HEADERS");
    let headers = env::var("ZINK_PROBE_HEADERS").unwrap_or_else(|_| "/usr/include".into());
    let bindings = bindgen::Builder::default()
        .header_contents(
            "zink_abi.h",
            "#define EGL_NO_X11 1\n\
             #define EGL_NO_PLATFORM_SPECIFIC_TYPES 1\n\
             #include <EGL/egl.h>\n\
             #include <EGL/eglext.h>\n\
             #include <GLES2/gl2.h>\n",
        )
        .clang_args(["-ffreestanding", "-I", &headers])
        .clang_arg(format!("--target={}", env::var("TARGET")?))
        .allowlist_var("(EGL|GL)_.*")
        .allowlist_type(concat!(
            "PFNEGL(GETPLATFORMDISPLAY(EXT)?|INITIALIZE|TERMINATE|BINDAPI|CHOOSECONFIG|",
            "CREATE(PBUFFERSURFACE|CONTEXT)|MAKECURRENT|GETERROR|QUERYSTRING|GETPROCADDRESS)PROC",
        ))
        .allowlist_type(concat!(
            "PFNGL(GET(STRING|ERROR|SHADERIV|SHADERINFOLOG|PROGRAMIV|PROGRAMINFOLOG|UNIFORMLOCATION)|",
            "GEN(TEXTURES|FRAMEBUFFERS|BUFFERS)|BIND(TEXTURE|FRAMEBUFFER|ATTRIBLOCATION|BUFFER)|",
            "TEX(PARAMETERI|IMAGE2D)|FRAMEBUFFERTEXTURE2D|CHECKFRAMEBUFFERSTATUS|VIEWPORT|CLEAR(COLOR)?|",
            "CREATE(SHADER|PROGRAM)|SHADERSOURCE|COMPILESHADER|ATTACHSHADER|LINKPROGRAM|USEPROGRAM|",
            "UNIFORM4F|BUFFERDATA|ENABLEVERTEXATTRIBARRAY|VERTEXATTRIBPOINTER|DRAWARRAYS|FINISH|",
            "PIXELSTOREI|READPIXELS)PROC",
        ))
        .use_core()
        .layout_tests(false)
        .generate_comments(false)
        .formatter(bindgen::Formatter::None)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()?;
    bindings.write_to_file(PathBuf::from(env::var("OUT_DIR")?).join("abi.rs"))?;
    Ok(())
}
