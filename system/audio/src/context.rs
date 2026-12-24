// SPDX-License-Identifier: MIT
//! Local PipeWire context resolution. No daemon connection or main loop run.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr::{self, NonNull};

use crate::abi::{self, Dict, Handle, Library, symbol};
use crate::refusal;

struct ContextApi {
    init: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char),
    deinit: unsafe extern "C" fn(),
    loop_new: unsafe extern "C" fn(*const Dict) -> *mut c_void,
    loop_get: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    loop_destroy: unsafe extern "C" fn(*mut c_void),
    props_new: unsafe extern "C" fn(*const c_char, ...) -> *mut c_void,
    ctx_new: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void,
    ctx_destroy: unsafe extern "C" fn(*mut c_void),
    find: unsafe extern "C" fn(*mut c_void, *const c_char) -> *const c_char,
    load: unsafe extern "C" fn(*mut c_void, *const c_char, *const Dict) -> *mut Handle,
    unload: unsafe extern "C" fn(*mut Handle) -> c_int,
}

impl ContextApi {
    fn load(lib: &Library) -> Option<Self> {
        Some(Self {
            init: symbol!(
                lib,
                c"pw_init",
                unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char)
            )?,
            deinit: symbol!(lib, c"pw_deinit", unsafe extern "C" fn())?,
            loop_new: symbol!(
                lib,
                c"pw_main_loop_new",
                unsafe extern "C" fn(*const Dict) -> *mut c_void
            )?,
            loop_get: symbol!(
                lib,
                c"pw_main_loop_get_loop",
                unsafe extern "C" fn(*mut c_void) -> *mut c_void
            )?,
            loop_destroy: symbol!(
                lib,
                c"pw_main_loop_destroy",
                unsafe extern "C" fn(*mut c_void)
            )?,
            props_new: symbol!(
                lib,
                c"pw_properties_new",
                unsafe extern "C" fn(*const c_char, ...) -> *mut c_void
            )?,
            ctx_new: symbol!(
                lib,
                c"pw_context_new",
                unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void
            )?,
            ctx_destroy: symbol!(
                lib,
                c"pw_context_destroy",
                unsafe extern "C" fn(*mut c_void)
            )?,
            find: symbol!(
                lib,
                c"pw_context_find_spa_lib",
                unsafe extern "C" fn(*mut c_void, *const c_char) -> *const c_char
            )?,
            load: symbol!(
                lib,
                c"pw_context_load_spa_handle",
                unsafe extern "C" fn(*mut c_void, *const c_char, *const Dict) -> *mut Handle
            )?,
            unload: symbol!(
                lib,
                c"pw_unload_spa_handle",
                unsafe extern "C" fn(*mut Handle) -> c_int
            )?,
        })
    }
}

struct FactoryProbe {
    key: &'static str,
    name: &'static CStr,
    iface: &'static CStr,
    code: u8,
}

const NODE: &CStr = c"Spa:Pointer:Interface:Node";
const FACTORIES: [FactoryProbe; 4] = [
    FactoryProbe {
        key: "api_alsa_pcm_sink",
        name: c"api.alsa.pcm.sink",
        iface: NODE,
        code: 43,
    },
    FactoryProbe {
        key: "api_alsa_pcm_source",
        name: c"api.alsa.pcm.source",
        iface: NODE,
        code: 44,
    },
    FactoryProbe {
        key: "support_cpu",
        name: c"support.cpu",
        iface: c"Spa:Pointer:Interface:CPU",
        code: 45,
    },
    FactoryProbe {
        key: "audio_convert",
        name: c"audio.convert",
        iface: NODE,
        code: 46,
    },
];

fn probe_factory(
    api: &ContextApi,
    context: NonNull<c_void>,
    probe: &FactoryProbe,
    info: Option<&Dict>,
) -> Result<(), u8> {
    // SAFETY: context is live and the static factory name is NUL-terminated.
    let lib = unsafe { (api.find)(context.as_ptr(), probe.name.as_ptr()) };
    let info = info.map_or(ptr::null(), ptr::from_ref);
    // SAFETY: context and the optional null-endpoint dictionary remain live.
    let handle = unsafe { (api.load)(context.as_ptr(), probe.name.as_ptr(), info) };
    let handle = NonNull::new(handle).ok_or_else(|| {
        refusal(
            probe.code,
            format_args!(
                "pw_context_load_spa_handle({}) failed",
                probe.name.to_string_lossy()
            ),
        )
    })?;
    // SAFETY: the returned v1 SPA handle is valid until unload below.
    let (rc, iface, method) = unsafe { abi::interface(handle, probe.iface) };
    let path = method.and_then(abi::provider_path);
    let result = match path {
        Some(path) if rc == 0 && !iface.is_null() => {
            // SAFETY: the loaded context owns the optional mapping string.
            let lib = unsafe { abi::string(lib) }.unwrap_or(c"");
            println!("ctx_find_{}={}", probe.key, lib.to_string_lossy());
            println!("ctx_load_{}={}", probe.key, path.display());
            Ok(())
        }
        _ => Err(refusal(
            probe.code,
            format_args!(
                "get_interface/dladdr failed for {} (gi={rc})",
                probe.name.to_string_lossy()
            ),
        )),
    };
    // SAFETY: this handle was loaded exactly once by the live context above.
    unsafe { (api.unload)(handle.as_ptr()) };
    result
}

pub(crate) fn resolve(lib: &Library, configuration: &CStr) -> Result<(), u8> {
    let api = ContextApi::load(lib).ok_or_else(|| {
        refusal(
            40,
            format_args!("missing required libpipewire context symbols"),
        )
    })?;
    let mut argc = 0;
    let mut argv = ptr::null_mut();
    // SAFETY: function signatures are from the pinned PipeWire ABI. This
    // initializes a private context without running a loop or connecting.
    unsafe { (api.init)(&mut argc, &mut argv) };
    let result = resolve_initialized(&api, configuration);
    // SAFETY: all contexts and loops have been destroyed before deinit.
    unsafe { (api.deinit)() };
    result
}

fn resolve_initialized(api: &ContextApi, configuration: &CStr) -> Result<(), u8> {
    // SAFETY: PipeWire is initialized; NULL requests default loop properties.
    let loop_ptr = NonNull::new(unsafe { (api.loop_new)(ptr::null()) })
        .ok_or_else(|| refusal(41, format_args!("pw_main_loop_new failed")))?;
    // SAFETY: PwProperties takes NUL-terminated key/value pairs and a null
    // sentinel, then transfers ownership to pw_context_new.
    let ctx = unsafe {
        let props = (api.props_new)(
            c"config.name".as_ptr(),
            configuration.as_ptr(),
            ptr::null::<c_char>(),
        );
        if props.is_null() {
            None
        } else {
            NonNull::new((api.ctx_new)((api.loop_get)(loop_ptr.as_ptr()), props, 0))
        }
    };
    let result = if let Some(ctx) = ctx {
        let items = abi::null_properties();
        let info = Dict::new(&items);
        let result = FACTORIES.iter().enumerate().try_for_each(|(index, probe)| {
            probe_factory(api, ctx, probe, (index < 2).then_some(&info))
        });
        // SAFETY: all successfully loaded handles have already been unloaded.
        unsafe { (api.ctx_destroy)(ctx.as_ptr()) };
        result
    } else {
        Err(refusal(42, format_args!("pw_context_new failed")))
    };
    // SAFETY: the loop was created above and no context still refers to it.
    unsafe { (api.loop_destroy)(loop_ptr.as_ptr()) };
    result
}
