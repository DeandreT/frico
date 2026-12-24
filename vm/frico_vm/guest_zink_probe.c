/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Deandre Thomas and Frico contributors
 *
 * Minimal isolated ARM64 EGL/OpenGL ES offscreen Zink validation probe.
 * Uses only disk GLVND (libEGL.so.1, libGLESv2.so.2) and Mesa Gallium Zink;
 * emits one single-line JSON object to stdout for semantic host evaluation.
 */

#define _POSIX_C_SOURCE 200809L
#define EGL_NO_X11 1
#define EGL_NO_PLATFORM_SPECIFIC_TYPES 1

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES2/gl2.h>

#ifndef EGL_PLATFORM_SURFACELESS_MESA
#define EGL_PLATFORM_SURFACELESS_MESA 0x31DD
#endif

#ifndef EGL_NO_CONFIG_KHR
#define EGL_NO_CONFIG_KHR ((EGLConfig)0)
#endif

enum {
    PROBE_W = 64,
    PROBE_H = 64,
    PROBE_PIXELS = PROBE_W * PROBE_H
};

static void copy_str(char *dst, size_t dst_sz, const char *src) {
    if (!src) {
        dst[0] = '\0';
        return;
    }
    (void)snprintf(dst, dst_sz, "%s", src);
}

static void json_escape(const char *s) {
    putchar('"');
    if (s) {
        for (; *s; ++s) {
            unsigned char c = (unsigned char)*s;
            if (c == '"' || c == '\\') {
                putchar('\\');
                putchar((int)c);
            } else if (c == '\n') {
                fputs("\\n", stdout);
            } else if (c == '\r') {
                fputs("\\r", stdout);
            } else if (c == '\t') {
                fputs("\\t", stdout);
            } else if (c < 0x20U) {
                printf("\\u%04x", (unsigned)c);
            } else {
                putchar((int)c);
            }
        }
    }
    putchar('"');
}

static int has_token(const char *list, const char *tok) {
    if (!list || !tok) {
        return 0;
    }
    size_t len = strlen(tok);
    const char *p = list;
    while ((p = strstr(p, tok)) != NULL) {
        int start_ok = (p == list || p[-1] == ' ');
        int end_ok = (p[len] == '\0' || p[len] == ' ');
        if (start_ok && end_ok) {
            return 1;
        }
        p += len;
    }
    return 0;
}

static uint64_t fnv1a_64(const uint8_t *data, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int abs_i(int v) {
    return v < 0 ? -v : v;
}

static int load_sym(void *dl, const char *name, void *out_fn, size_t fn_sz) {
    void *sym = dlsym(dl, name);
    if (!sym || fn_sz != sizeof(void *)) {
        return 0;
    }
    memcpy(out_fn, &sym, sizeof(void *));
    return 1;
}

static const char *safe_dlerror(void) {
    const char *err = dlerror();
    return err ? err : "unknown dlerror";
}

typedef EGLDisplay (*pfn_eglGetPlatformDisplay)(EGLenum, void *, const EGLAttrib *);
typedef EGLDisplay (*pfn_eglGetPlatformDisplayEXT)(EGLenum, void *, const EGLint *);
typedef EGLBoolean (*pfn_eglInitialize)(EGLDisplay, EGLint *, EGLint *);
typedef EGLBoolean (*pfn_eglTerminate)(EGLDisplay);
typedef EGLBoolean (*pfn_eglBindAPI)(EGLenum);
typedef EGLBoolean (*pfn_eglChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
typedef EGLSurface (*pfn_eglCreatePbufferSurface)(EGLDisplay, EGLConfig, const EGLint *);
typedef EGLContext (*pfn_eglCreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
typedef EGLBoolean (*pfn_eglMakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
typedef EGLint (*pfn_eglGetError)(void);
typedef const char *(*pfn_eglQueryString)(EGLDisplay, EGLint);
typedef __eglMustCastToProperFunctionPointerType (*pfn_eglGetProcAddress)(const char *);

typedef const GLubyte *(*pfn_glGetString)(GLenum);
typedef GLenum (*pfn_glGetError)(void);
typedef void (*pfn_glGenTextures)(GLsizei, GLuint *);
typedef void (*pfn_glBindTexture)(GLenum, GLuint);
typedef void (*pfn_glTexParameteri)(GLenum, GLenum, GLint);
typedef void (*pfn_glTexImage2D)(GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void *);
typedef void (*pfn_glGenFramebuffers)(GLsizei, GLuint *);
typedef void (*pfn_glBindFramebuffer)(GLenum, GLuint);
typedef void (*pfn_glFramebufferTexture2D)(GLenum, GLenum, GLenum, GLuint, GLint);
typedef GLenum (*pfn_glCheckFramebufferStatus)(GLenum);
typedef void (*pfn_glViewport)(GLint, GLint, GLsizei, GLsizei);
typedef void (*pfn_glClearColor)(GLfloat, GLfloat, GLfloat, GLfloat);
typedef void (*pfn_glClear)(GLbitfield);
typedef GLuint (*pfn_glCreateShader)(GLenum);
typedef void (*pfn_glShaderSource)(GLuint, GLsizei, const GLchar *const *, const GLint *);
typedef void (*pfn_glCompileShader)(GLuint);
typedef void (*pfn_glGetShaderiv)(GLuint, GLenum, GLint *);
typedef void (*pfn_glGetShaderInfoLog)(GLuint, GLsizei, GLsizei *, GLchar *);
typedef GLuint (*pfn_glCreateProgram)(void);
typedef void (*pfn_glAttachShader)(GLuint, GLuint);
typedef void (*pfn_glBindAttribLocation)(GLuint, GLuint, const GLchar *);
typedef void (*pfn_glLinkProgram)(GLuint);
typedef void (*pfn_glGetProgramiv)(GLuint, GLenum, GLint *);
typedef void (*pfn_glGetProgramInfoLog)(GLuint, GLsizei, GLsizei *, GLchar *);
typedef void (*pfn_glUseProgram)(GLuint);
typedef GLint (*pfn_glGetUniformLocation)(GLuint, const GLchar *);
typedef void (*pfn_glUniform4f)(GLint, GLfloat, GLfloat, GLfloat, GLfloat);
typedef void (*pfn_glGenBuffers)(GLsizei, GLuint *);
typedef void (*pfn_glBindBuffer)(GLenum, GLuint);
typedef void (*pfn_glBufferData)(GLenum, GLsizeiptr, const void *, GLenum);
typedef void (*pfn_glEnableVertexAttribArray)(GLuint);
typedef void (*pfn_glVertexAttribPointer)(GLuint, GLint, GLenum, GLboolean, GLsizei, const void *);
typedef void (*pfn_glDrawArrays)(GLenum, GLint, GLsizei);
typedef void (*pfn_glFinish)(void);
typedef void (*pfn_glPixelStorei)(GLenum, GLint);
typedef void (*pfn_glReadPixels)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void *);

static GLuint compile_shader(
    pfn_glCreateShader fnCreate,
    pfn_glShaderSource fnSource,
    pfn_glCompileShader fnCompile,
    pfn_glGetShaderiv fnGetIv,
    pfn_glGetShaderInfoLog fnGetLog,
    GLenum type,
    const char *src,
    char *errbuf,
    size_t errlen
) {
    GLuint sh = fnCreate(type);
    if (!sh) {
        (void)snprintf(errbuf, errlen, "glCreateShader returned 0");
        return 0;
    }
    fnSource(sh, 1, &src, NULL);
    fnCompile(sh);
    GLint ok = 0;
    fnGetIv(sh, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        fnGetLog(sh, (GLsizei)errlen, NULL, errbuf);
        if (errbuf[0] == '\0') {
            (void)snprintf(errbuf, errlen, "shader compile failed");
        }
        return 0;
    }
    return sh;
}

int main(int argc, char **argv) {
    int use_pbuffer = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--pbuffer") == 0) {
            use_pbuffer = 1;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    int egl_loaded = 0, gles_loaded = 0;
    int ext_surfaceless = 0, ext_wayland = 0, ext_xcb = 0, ext_device = 0;
    int ext_no_config = 0, ext_surfaceless_ctx = 0;
    int egl_init = 0, egl_major = 0, egl_minor = 0;
    EGLint egl_err = EGL_SUCCESS;
    char egl_vendor[256] = "";
    char egl_version[256] = "";
    char gl_vendor[256] = "";
    char gl_renderer[512] = "";
    char gl_version[256] = "";
    char gl_glsl_version[256] = "";
    const char *surface_mode = use_pbuffer ? "pbuffer" : "surfaceless_fbo";
    const char *stage = "dlopen_egl";
    char err_msg[512] = "";
    int render_ok = 0;
    int total_px = 0, matched_px = 0, bad_px = 0, max_delta = 0;
    int left_ok = 0, br_ok = 0, tr_ok = 0;
    uint64_t digest = 0;
    uint8_t s_left[4] = {0}, s_lseam[4] = {0}, s_rseam[4] = {0}, s_br[4] = {0}, s_tr[4] = {0};

    void *egl_dl = dlopen("libEGL.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!egl_dl) {
        (void)snprintf(err_msg, sizeof(err_msg), "dlopen libEGL.so.1 failed: %s", safe_dlerror());
        goto emit;
    }
    egl_loaded = 1;

    stage = "dlopen_gles";
    void *gles_dl = dlopen("libGLESv2.so.2", RTLD_NOW | RTLD_LOCAL);
    if (!gles_dl) {
        (void)snprintf(err_msg, sizeof(err_msg), "dlopen libGLESv2.so.2 failed: %s", safe_dlerror());
        goto emit;
    }
    gles_loaded = 1;

    stage = "egl_symbols";
    pfn_eglGetPlatformDisplay fnGetPlat = NULL;
    pfn_eglInitialize fnInit = NULL;
    pfn_eglTerminate fnTerm = NULL;
    pfn_eglBindAPI fnBindAPI = NULL;
    pfn_eglChooseConfig fnChooseCfg = NULL;
    pfn_eglCreatePbufferSurface fnCreatePbuf = NULL;
    pfn_eglCreateContext fnCreateCtx = NULL;
    pfn_eglMakeCurrent fnMakeCur = NULL;
    pfn_eglGetError fnGetErr = NULL;
    pfn_eglQueryString fnQueryStr = NULL;
    pfn_eglGetProcAddress fnGetProc = NULL;

    (void)load_sym(egl_dl, "eglGetPlatformDisplay", &fnGetPlat, sizeof(fnGetPlat));
    (void)load_sym(egl_dl, "eglTerminate", &fnTerm, sizeof(fnTerm));
    (void)load_sym(egl_dl, "eglChooseConfig", &fnChooseCfg, sizeof(fnChooseCfg));
    (void)load_sym(egl_dl, "eglCreatePbufferSurface", &fnCreatePbuf, sizeof(fnCreatePbuf));
    if (!load_sym(egl_dl, "eglInitialize", &fnInit, sizeof(fnInit)) ||
        !load_sym(egl_dl, "eglBindAPI", &fnBindAPI, sizeof(fnBindAPI)) ||
        !load_sym(egl_dl, "eglCreateContext", &fnCreateCtx, sizeof(fnCreateCtx)) ||
        !load_sym(egl_dl, "eglMakeCurrent", &fnMakeCur, sizeof(fnMakeCur)) ||
        !load_sym(egl_dl, "eglGetError", &fnGetErr, sizeof(fnGetErr)) ||
        !load_sym(egl_dl, "eglQueryString", &fnQueryStr, sizeof(fnQueryStr)) ||
        !load_sym(egl_dl, "eglGetProcAddress", &fnGetProc, sizeof(fnGetProc))) {
        (void)snprintf(err_msg, sizeof(err_msg), "missing core EGL symbols");
        goto emit;
    }

    const char *client_exts = fnQueryStr(EGL_NO_DISPLAY, EGL_EXTENSIONS);
    ext_surfaceless = has_token(client_exts, "EGL_MESA_platform_surfaceless");
    ext_wayland = has_token(client_exts, "EGL_EXT_platform_wayland") ||
                  has_token(client_exts, "EGL_KHR_platform_wayland");
    ext_xcb = has_token(client_exts, "EGL_EXT_platform_xcb");
    ext_device = has_token(client_exts, "EGL_EXT_platform_device");

    stage = "eglGetPlatformDisplay";
    EGLDisplay dpy = EGL_NO_DISPLAY;
    if (fnGetPlat) {
        dpy = fnGetPlat(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, NULL);
    } else {
        __eglMustCastToProperFunctionPointerType raw = fnGetProc("eglGetPlatformDisplayEXT");
        if (raw) {
            pfn_eglGetPlatformDisplayEXT fnGetPlatEXT = NULL;
            memcpy(&fnGetPlatEXT, &raw, sizeof(fnGetPlatEXT));
            dpy = fnGetPlatEXT(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, NULL);
        }
    }
    if (dpy == EGL_NO_DISPLAY) {
        egl_err = fnGetErr();
        (void)snprintf(err_msg, sizeof(err_msg), "eglGetPlatformDisplay(surfaceless) returned EGL_NO_DISPLAY");
        goto emit;
    }

    stage = "eglInitialize";
    if (!fnInit(dpy, &egl_major, &egl_minor)) {
        egl_err = fnGetErr();
        (void)snprintf(err_msg, sizeof(err_msg), "eglInitialize failed");
        goto emit;
    }
    egl_init = 1;
    copy_str(egl_vendor, sizeof(egl_vendor), fnQueryStr(dpy, EGL_VENDOR));
    copy_str(egl_version, sizeof(egl_version), fnQueryStr(dpy, EGL_VERSION));
    const char *dpy_exts = fnQueryStr(dpy, EGL_EXTENSIONS);
    ext_no_config = has_token(dpy_exts, "EGL_KHR_no_config_context");
    ext_surfaceless_ctx = has_token(dpy_exts, "EGL_KHR_surfaceless_context");

    stage = "eglBindAPI";
    if (!fnBindAPI(EGL_OPENGL_ES_API)) {
        egl_err = fnGetErr();
        (void)snprintf(err_msg, sizeof(err_msg), "eglBindAPI failed");
        goto emit;
    }

    EGLConfig cfg = EGL_NO_CONFIG_KHR;
    EGLSurface surf = EGL_NO_SURFACE;
    if (use_pbuffer || !ext_no_config || !ext_surfaceless_ctx) {
        stage = "eglChooseConfig";
        if (!fnChooseCfg) {
            (void)snprintf(err_msg, sizeof(err_msg), "missing eglChooseConfig");
            goto emit;
        }
        const EGLint cfg_attrs[] = {
            EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
            EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
            EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
            EGL_NONE
        };
        EGLint ncfg = 0;
        if (!fnChooseCfg(dpy, cfg_attrs, &cfg, 1, &ncfg) || ncfg < 1) {
            egl_err = fnGetErr();
            (void)snprintf(err_msg, sizeof(err_msg), "eglChooseConfig failed (ncfg=%d)", (int)ncfg);
            goto emit;
        }
        if (use_pbuffer || !ext_surfaceless_ctx) {
            stage = "eglCreatePbufferSurface";
            if (!fnCreatePbuf) {
                (void)snprintf(err_msg, sizeof(err_msg), "missing eglCreatePbufferSurface");
                goto emit;
            }
            const EGLint pb_attrs[] = { EGL_WIDTH, PROBE_W, EGL_HEIGHT, PROBE_H, EGL_NONE };
            surf = fnCreatePbuf(dpy, cfg, pb_attrs);
            if (surf == EGL_NO_SURFACE) {
                egl_err = fnGetErr();
                (void)snprintf(err_msg, sizeof(err_msg), "eglCreatePbufferSurface failed");
                goto emit;
            }
            surface_mode = "pbuffer";
        }
    }

    stage = "eglCreateContext";
    const EGLint ctx_attrs[] = { EGL_CONTEXT_MAJOR_VERSION, 2, EGL_NONE };
    EGLContext ctx = fnCreateCtx(dpy, cfg, EGL_NO_CONTEXT, ctx_attrs);
    if (ctx == EGL_NO_CONTEXT) {
        egl_err = fnGetErr();
        (void)snprintf(err_msg, sizeof(err_msg), "eglCreateContext failed");
        goto emit;
    }

    stage = "eglMakeCurrent";
    if (!fnMakeCur(dpy, surf, surf, ctx)) {
        egl_err = fnGetErr();
        (void)snprintf(err_msg, sizeof(err_msg), "eglMakeCurrent failed");
        goto emit;
    }

    stage = "gles_symbols";
#define LOAD_GL(name) \
    pfn_##name fn_##name = NULL; \
    if (!load_sym(gles_dl, #name, &fn_##name, sizeof(fn_##name))) { \
        (void)snprintf(err_msg, sizeof(err_msg), "missing GL symbol %s", #name); \
        goto emit; \
    }

    LOAD_GL(glGetString)
    LOAD_GL(glGetError)
    LOAD_GL(glGenTextures)
    LOAD_GL(glBindTexture)
    LOAD_GL(glTexParameteri)
    LOAD_GL(glTexImage2D)
    LOAD_GL(glGenFramebuffers)
    LOAD_GL(glBindFramebuffer)
    LOAD_GL(glFramebufferTexture2D)
    LOAD_GL(glCheckFramebufferStatus)
    LOAD_GL(glViewport)
    LOAD_GL(glClearColor)
    LOAD_GL(glClear)
    LOAD_GL(glCreateShader)
    LOAD_GL(glShaderSource)
    LOAD_GL(glCompileShader)
    LOAD_GL(glGetShaderiv)
    LOAD_GL(glGetShaderInfoLog)
    LOAD_GL(glCreateProgram)
    LOAD_GL(glAttachShader)
    LOAD_GL(glBindAttribLocation)
    LOAD_GL(glLinkProgram)
    LOAD_GL(glGetProgramiv)
    LOAD_GL(glGetProgramInfoLog)
    LOAD_GL(glUseProgram)
    LOAD_GL(glGetUniformLocation)
    LOAD_GL(glUniform4f)
    LOAD_GL(glGenBuffers)
    LOAD_GL(glBindBuffer)
    LOAD_GL(glBufferData)
    LOAD_GL(glEnableVertexAttribArray)
    LOAD_GL(glVertexAttribPointer)
    LOAD_GL(glDrawArrays)
    LOAD_GL(glFinish)
    LOAD_GL(glPixelStorei)
    LOAD_GL(glReadPixels)

    /* Copy context-owned GL strings prior to eglTerminate. */
    copy_str(gl_vendor, sizeof(gl_vendor), (const char *)fn_glGetString(GL_VENDOR));
    copy_str(gl_renderer, sizeof(gl_renderer), (const char *)fn_glGetString(GL_RENDERER));
    copy_str(gl_version, sizeof(gl_version), (const char *)fn_glGetString(GL_VERSION));
    copy_str(gl_glsl_version, sizeof(gl_glsl_version), (const char *)fn_glGetString(GL_SHADING_LANGUAGE_VERSION));

    if (surf == EGL_NO_SURFACE) {
        stage = "fbo_setup";
        GLuint tex = 0, fbo = 0;
        fn_glGenTextures(1, &tex);
        fn_glBindTexture(GL_TEXTURE_2D, tex);
        fn_glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        fn_glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        fn_glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, PROBE_W, PROBE_H, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
        fn_glGenFramebuffers(1, &fbo);
        fn_glBindFramebuffer(GL_FRAMEBUFFER, fbo);
        fn_glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
        GLenum st = fn_glCheckFramebufferStatus(GL_FRAMEBUFFER);
        if (st != GL_FRAMEBUFFER_COMPLETE) {
            (void)snprintf(err_msg, sizeof(err_msg), "FBO incomplete: 0x%x", (unsigned)st);
            goto emit;
        }
    }

    stage = "shader_compile";
    const char *vsrc =
        "attribute vec2 a_pos;\n"
        "void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    const char *fsrc =
        "precision mediump float;\n"
        "uniform vec4 u_color;\n"
        "void main() { gl_FragColor = u_color; }\n";
    GLuint vs = compile_shader(
        fn_glCreateShader, fn_glShaderSource, fn_glCompileShader,
        fn_glGetShaderiv, fn_glGetShaderInfoLog,
        GL_VERTEX_SHADER, vsrc, err_msg, sizeof(err_msg)
    );
    if (!vs) {
        goto emit;
    }
    GLuint fs = compile_shader(
        fn_glCreateShader, fn_glShaderSource, fn_glCompileShader,
        fn_glGetShaderiv, fn_glGetShaderInfoLog,
        GL_FRAGMENT_SHADER, fsrc, err_msg, sizeof(err_msg)
    );
    if (!fs) {
        goto emit;
    }

    stage = "program_link";
    GLuint prog = fn_glCreateProgram();
    fn_glAttachShader(prog, vs);
    fn_glAttachShader(prog, fs);
    fn_glBindAttribLocation(prog, 0, "a_pos");
    fn_glLinkProgram(prog);
    GLint link_ok = 0;
    fn_glGetProgramiv(prog, GL_LINK_STATUS, &link_ok);
    if (!link_ok) {
        fn_glGetProgramInfoLog(prog, (GLsizei)sizeof(err_msg), NULL, err_msg);
        if (err_msg[0] == '\0') {
            (void)snprintf(err_msg, sizeof(err_msg), "program link failed");
        }
        goto emit;
    }

    stage = "render_readback";
    static const GLfloat verts[8 * 2] = {
        -1.0f, -1.0f,  0.0f, -1.0f,  -1.0f, 1.0f,  0.0f, 1.0f,
         0.0f, -1.0f,  1.0f, -1.0f,   0.0f, 0.0f,  1.0f, 0.0f
    };
    GLuint vbo = 0;
    fn_glGenBuffers(1, &vbo);
    fn_glBindBuffer(GL_ARRAY_BUFFER, vbo);
    fn_glBufferData(GL_ARRAY_BUFFER, (GLsizeiptr)sizeof(verts), verts, GL_STATIC_DRAW);

    fn_glViewport(0, 0, PROBE_W, PROBE_H);
    fn_glClearColor(20.0f / 255.0f, 40.0f / 255.0f, 180.0f / 255.0f, 1.0f);
    fn_glClear(GL_COLOR_BUFFER_BIT);

    fn_glUseProgram(prog);
    GLint u_col = fn_glGetUniformLocation(prog, "u_color");
    fn_glEnableVertexAttribArray(0);
    fn_glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 0, (const void *)0);

    fn_glUniform4f(u_col, 224.0f / 255.0f, 64.0f / 255.0f, 32.0f / 255.0f, 1.0f);
    fn_glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);

    fn_glUniform4f(u_col, 32.0f / 255.0f, 208.0f / 255.0f, 96.0f / 255.0f, 1.0f);
    fn_glDrawArrays(GL_TRIANGLE_STRIP, 4, 4);

    fn_glFinish();
    uint8_t pixels[PROBE_PIXELS * 4];
    memset(pixels, 0, sizeof(pixels));
    fn_glPixelStorei(GL_PACK_ALIGNMENT, 1);
    fn_glReadPixels(0, 0, PROBE_W, PROBE_H, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
    GLenum glerr = fn_glGetError();
    if (glerr != GL_NO_ERROR) {
        (void)snprintf(err_msg, sizeof(err_msg), "GL error 0x%x during render/readback", (unsigned)glerr);
        goto emit;
    }

    stage = "pixel_verify";
    total_px = PROBE_PIXELS;
    for (int y = 0; y < PROBE_H; ++y) {
        for (int x = 0; x < PROBE_W; ++x) {
            const uint8_t *p = &pixels[(y * PROBE_W + x) * 4];
            uint8_t exp[4];
            if (x < 32) {
                exp[0] = 224; exp[1] = 64; exp[2] = 32; exp[3] = 255;
            } else if (y < 32) {
                exp[0] = 32; exp[1] = 208; exp[2] = 96; exp[3] = 255;
            } else {
                exp[0] = 20; exp[1] = 40; exp[2] = 180; exp[3] = 255;
            }
            int d = 0;
            for (int c = 0; c < 4; ++c) {
                int cd = abs_i((int)p[c] - (int)exp[c]);
                if (cd > d) {
                    d = cd;
                }
            }
            if (d > max_delta) {
                max_delta = d;
            }
            if (d == 0) {
                matched_px++;
                if (x < 32) {
                    left_ok++;
                } else if (y < 32) {
                    br_ok++;
                } else {
                    tr_ok++;
                }
            } else {
                bad_px++;
            }
        }
    }
    memcpy(s_left,  &pixels[(16 * PROBE_W + 8)  * 4], 4);
    memcpy(s_lseam, &pixels[(16 * PROBE_W + 31) * 4], 4);
    memcpy(s_rseam, &pixels[(16 * PROBE_W + 32) * 4], 4);
    memcpy(s_br,    &pixels[(16 * PROBE_W + 48) * 4], 4);
    memcpy(s_tr,    &pixels[(48 * PROBE_W + 48) * 4], 4);
    digest = fnv1a_64(pixels, sizeof(pixels));
    render_ok = (bad_px == 0 && matched_px == total_px);
    if (render_ok) {
        stage = "complete";
    } else {
        (void)snprintf(err_msg, sizeof(err_msg), "pixel mismatch: bad=%d max_delta=%d", bad_px, max_delta);
    }

    (void)fnMakeCur(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    if (fnTerm) {
        (void)fnTerm(dpy);
    }

emit:
    /* Deliberately omit dlclose() on Mesa/LLVM handles to avoid teardown crashes. */
    printf("{"
        "\"schema_version\":1,"
        "\"stage\":");
    json_escape(stage);
    printf(","
        "\"egl_loaded\":%s,"
        "\"gles_loaded\":%s,"
        "\"client_ext_surfaceless\":%s,"
        "\"client_ext_wayland\":%s,"
        "\"client_ext_xcb\":%s,"
        "\"client_ext_device\":%s,"
        "\"dpy_ext_no_config_context\":%s,"
        "\"dpy_ext_surfaceless_context\":%s,"
        "\"egl_initialized\":%s,"
        "\"egl_major\":%d,\"egl_minor\":%d,"
        "\"egl_error_hex\":\"0x%04x\","
        "\"surface_mode\":",
        egl_loaded ? "true" : "false",
        gles_loaded ? "true" : "false",
        ext_surfaceless ? "true" : "false",
        ext_wayland ? "true" : "false",
        ext_xcb ? "true" : "false",
        ext_device ? "true" : "false",
        ext_no_config ? "true" : "false",
        ext_surfaceless_ctx ? "true" : "false",
        egl_init ? "true" : "false",
        (int)egl_major, (int)egl_minor, (unsigned)egl_err);
    json_escape(surface_mode);
    printf(",\"egl_vendor\":"); json_escape(egl_vendor);
    printf(",\"egl_version\":"); json_escape(egl_version);
    printf(",\"gl_vendor\":"); json_escape(gl_vendor);
    printf(",\"gl_renderer\":"); json_escape(gl_renderer);
    printf(",\"gl_version\":"); json_escape(gl_version);
    printf(",\"gl_glsl_version\":"); json_escape(gl_glsl_version);
    printf(",\"render_ok\":%s,"
        "\"pixels_total\":%d,\"pixels_matched\":%d,\"pixels_bad\":%d,\"max_channel_delta\":%d,"
        "\"region_left_ok\":%d,\"region_bottom_right_ok\":%d,\"region_top_right_ok\":%d,"
        "\"fnv1a_64\":\"%016llx\","
        "\"samples\":{"
            "\"left_8_16\":[%u,%u,%u,%u],"
            "\"seam_left_31_16\":[%u,%u,%u,%u],"
            "\"seam_right_32_16\":[%u,%u,%u,%u],"
            "\"bottom_right_48_16\":[%u,%u,%u,%u],"
            "\"top_right_48_48\":[%u,%u,%u,%u]"
        "},\"error\":",
        render_ok ? "true" : "false",
        total_px, matched_px, bad_px, max_delta,
        left_ok, br_ok, tr_ok,
        (unsigned long long)digest,
        (unsigned)s_left[0], (unsigned)s_left[1], (unsigned)s_left[2], (unsigned)s_left[3],
        (unsigned)s_lseam[0], (unsigned)s_lseam[1], (unsigned)s_lseam[2], (unsigned)s_lseam[3],
        (unsigned)s_rseam[0], (unsigned)s_rseam[1], (unsigned)s_rseam[2], (unsigned)s_rseam[3],
        (unsigned)s_br[0], (unsigned)s_br[1], (unsigned)s_br[2], (unsigned)s_br[3],
        (unsigned)s_tr[0], (unsigned)s_tr[1], (unsigned)s_tr[2], (unsigned)s_tr[3]);
    json_escape(err_msg);
    printf("}\n");
    fflush(stdout);
    return render_ok ? 0 : 1;
}
