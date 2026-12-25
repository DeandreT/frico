// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Unprivileged PipeWire 1.6.8 native IPC producer and consumer clients.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::abi::Library;
use crate::ipc_abi::{
    PW_DIRECTION_INPUT, PW_DIRECTION_OUTPUT, PW_ID_ANY, PW_STREAM_FLAG_AUTOCONNECT,
    PW_STREAM_FLAG_MAP_BUFFERS, PW_STREAM_STATE_ERROR, PW_STREAM_STATE_PAUSED,
    PW_STREAM_STATE_STREAMING, PwLoop, PwStreamEvents, SPA_CHUNK_FLAG_CORRUPTED, SPA_PARAM_FORMAT,
    SpaHookStorage, SpaLoopControlMethods, StereoF32Pod, StreamApi, parse_audio_format_pod,
};
use crate::pattern::{
    CHANNELS, DEFAULT_MAX_PRIMING_FRAMES, DEFAULT_MAX_START_FRAME, FRAME_RATE,
    StereoWindowVerifier, VerifierOutcome, left_sample, right_sample, validate_target_frames,
};
use crate::refusal;

pub(crate) const CLIENT_ERROR_EXIT: i32 = 31;
const SIGINT: c_int = 2;
const SIGUSR1: c_int = 10;
const SIGTERM: c_int = 15;
pub(crate) const REQUESTED_LATENCY_FRAMES: u32 = 256;
const REQUESTED_LATENCY_PROP: &CStr = c"256/48000";
// Autoconnect under ARM64 TCG needs room for WirePlumber link setup while staying
// well below half of SEQUENCE_PERIOD (1_048_576) to preserve bijective frame identity.
const AUTOCONNECT_MAX_PRIMING_FRAMES: usize = 480_000;
const AUTOCONNECT_MAX_START_FRAME: u32 = 480_000;
// Bounded combined XR+audio hold extensions (applied at most once after
// verification / signal / connect; never relaxes general --timeout-ms <= 60s).
pub(crate) const COMBINED_HOLD_EXTENSION_MS: u64 = 85_000;
pub(crate) const COMBINED_NEGATIVE_HOLD_MS: u64 = 105_000;
pub(crate) const COMBINED_PRODUCER_POST_SIGNAL_MS: u64 = 135_000;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static START_EMITTING: AtomicBool = AtomicBool::new(true);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProducerOptions {
    pub(crate) timeout_ms: u64,
    pub(crate) node_name: String,
    pub(crate) wait_signal: bool,
    pub(crate) autoconnect: bool,
    pub(crate) connected_file: Option<PathBuf>,
    pub(crate) ready_file: Option<PathBuf>,
    pub(crate) combined_hold: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConsumerOptions {
    pub(crate) target_frames: usize,
    pub(crate) timeout_ms: u64,
    pub(crate) node_name: String,
    pub(crate) autoconnect: bool,
    pub(crate) connected_file: Option<PathBuf>,
    pub(crate) ready_file: Option<PathBuf>,
    pub(crate) verified_file: Option<PathBuf>,
    pub(crate) hold_signal: bool,
    pub(crate) combined_hold: bool,
}

const fn stream_connect_flags(autoconnect: bool) -> u32 {
    if autoconnect {
        PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS
    } else {
        PW_STREAM_FLAG_MAP_BUFFERS
    }
}

fn write_marker_exclusive(path: &Path, content: &[u8]) -> Result<(), &'static str> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("invalid_marker_path")?;
    if path.file_name().is_none() {
        return Err("invalid_marker_path");
    }
    let parent_meta = fs::symlink_metadata(parent).map_err(|_| "marker_write_failed")?;
    if !parent_meta.file_type().is_dir() {
        return Err("invalid_marker_path");
    }
    // O_CREAT | O_EXCL never follows a symlink at the final component and refuses overwrites.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "marker_write_failed")?;
    file.write_all(content).map_err(|_| "marker_write_failed")
}

fn write_ready_marker(
    api: &StreamApi,
    stream: NonNull<c_void>,
    autoconnect: bool,
    path: &Path,
) -> Result<(), &'static str> {
    if !autoconnect {
        return write_marker_exclusive(path, b"streaming\n");
    }
    // SAFETY: The stream belongs to the caller on this PipeWire main loop.
    let node_id = unsafe { (api.stream_get_node_id)(stream.as_ptr()) };
    if node_id == 0 || node_id == PW_ID_ANY {
        return Err("stream_node_id");
    }
    write_marker_exclusive(path, format!("streaming:{node_id}\n").as_bytes())
}

const fn consumer_window_bounds(autoconnect: bool) -> (usize, u32) {
    if autoconnect {
        (AUTOCONNECT_MAX_PRIMING_FRAMES, AUTOCONNECT_MAX_START_FRAME)
    } else {
        (DEFAULT_MAX_PRIMING_FRAMES, DEFAULT_MAX_START_FRAME)
    }
}

fn check_hold_release(hold_signal: bool, stop_requested: bool) -> Result<(), &'static str> {
    if hold_signal && !stop_requested {
        Err("hold_timeout")
    } else {
        Ok(())
    }
}

unsafe extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn signal(sig: c_int, handler: usize) -> usize;
}

extern "C" fn on_stop_signal(_sig: c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

extern "C" fn on_start_signal(_sig: c_int) {
    START_EMITTING.store(true, Ordering::SeqCst);
}

fn install_signal_handlers(wait_for_start: bool) {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    START_EMITTING.store(!wait_for_start, Ordering::SeqCst);
    let stop_handler = on_stop_signal as *const () as usize;
    let start_handler = on_start_signal as *const () as usize;
    // SAFETY: handlers only write to AtomicBools and return.
    unsafe {
        let _ = signal(SIGTERM, stop_handler);
        let _ = signal(SIGINT, stop_handler);
        let _ = signal(SIGUSR1, start_handler);
    }
}

fn verify_unprivileged_runtime_dir() -> Result<(), &'static str> {
    // SAFETY: getuid/geteuid take no pointers.
    let (uid, euid) = unsafe { (getuid(), geteuid()) };
    if uid == 0 || euid == 0 || uid != euid {
        return Err("privileged_process");
    }
    let dir = std::env::var("PIPEWIRE_RUNTIME_DIR")
        .or_else(|_| std::env::var("XDG_RUNTIME_DIR"))
        .map_err(|_| "missing_runtime_dir")?;
    if dir.is_empty() {
        return Err("missing_runtime_dir");
    }
    let meta = fs::symlink_metadata(Path::new(&dir)).map_err(|_| "missing_runtime_dir")?;
    if !meta.file_type().is_dir()
        || meta.uid() != euid
        || (meta.permissions().mode() & 0o7777) != 0o700
    {
        return Err("invalid_runtime_dir");
    }
    Ok(())
}

fn extend_deadline_once(
    deadline: &mut Instant,
    extended: &mut bool,
    now: Instant,
    extension_ms: u64,
) {
    if !*extended {
        *extended = true;
        let target = now + Duration::from_millis(extension_ms);
        if target > *deadline {
            *deadline = target;
        }
    }
}

/// Iterate PipeWire's mainloop control with bounded 50ms slices until `should_stop` returns true.
unsafe fn run_loop_until(
    pw_loop: *mut PwLoop,
    deadline: &mut Instant,
    mut should_stop: impl FnMut(&mut Instant) -> bool,
) -> Result<(), &'static str> {
    let loop_ref = unsafe { pw_loop.as_ref() }.ok_or("null_loop")?;
    let ctrl_iface = unsafe { loop_ref.control.as_ref() }.ok_or("null_loop_control")?;
    let methods = unsafe { ctrl_iface.cb.funcs.cast::<SpaLoopControlMethods>().as_ref() }
        .ok_or("null_loop_methods")?;
    let data = ctrl_iface.cb.data;
    let (Some(enter), Some(leave), Some(iterate)) = (methods.enter, methods.leave, methods.iterate)
    else {
        return Err("missing_loop_methods");
    };
    // SAFETY: enter/iterate/leave belong to the live pw_loop owned by this thread.
    unsafe { enter(data) };
    while Instant::now() < *deadline
        && !STOP_REQUESTED.load(Ordering::SeqCst)
        && !should_stop(deadline)
    {
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, 50) as c_int;
        let rc = unsafe { iterate(data, rem_ms) };
        if rc < 0 && rc != -4 {
            // -4 == -EINTR
            unsafe { leave(data) };
            return Err("loop_iterate_failed");
        }
    }
    unsafe { leave(data) };
    Ok(())
}

struct ProducerState {
    api: *const StreamApi,
    stream: *mut c_void,
    next_frame: u32,
    frames_sent: usize,
    callbacks: usize,
    min_quantum: u32,
    max_quantum: u32,
    negotiated_ok: bool,
    paused_seen: bool,
    streaming_seen: bool,
    error_code: Option<&'static str>,
}

unsafe extern "C" fn producer_state_changed(
    data: *mut c_void,
    _old: c_int,
    state: c_int,
    _error: *const c_char,
) {
    let Some(st) = (unsafe { data.cast::<ProducerState>().as_mut() }) else {
        return;
    };
    if state == PW_STREAM_STATE_PAUSED {
        st.paused_seen = true;
    } else if state == PW_STREAM_STATE_STREAMING {
        st.paused_seen = true;
        st.streaming_seen = true;
    } else if state == PW_STREAM_STATE_ERROR && st.error_code.is_none() {
        st.error_code = Some("stream_error");
    }
}

unsafe extern "C" fn producer_param_changed(data: *mut c_void, id: u32, param: *const c_void) {
    if id != SPA_PARAM_FORMAT || param.is_null() {
        return;
    }
    let Some(st) = (unsafe { data.cast::<ProducerState>().as_mut() }) else {
        return;
    };
    match unsafe { parse_audio_format_pod(param) } {
        Some(fmt) if fmt.is_expected_stereo_f32_48k() => st.negotiated_ok = true,
        _ => st.error_code = Some("format_mismatch"),
    }
}

unsafe extern "C" fn producer_process(data: *mut c_void) {
    let Some(st) = (unsafe { data.cast::<ProducerState>().as_mut() }) else {
        return;
    };
    if st.error_code.is_some() {
        return;
    }
    let api = unsafe { &*st.api };
    let buf = unsafe { (api.stream_dequeue_buffer)(st.stream) };
    if buf.is_null() {
        return;
    }
    let pw_buf = unsafe { &mut *buf };
    if let Some(spa_buf) = unsafe { pw_buf.buffer.as_mut() }
        && spa_buf.n_datas >= 1
        && let Some(spa_data) = unsafe { spa_buf.datas.as_mut() }
        && !spa_data.data.is_null()
        && let Some(chunk) = unsafe { spa_data.chunk.as_mut() }
    {
        let stride = (CHANNELS as usize) * 4; // 8 bytes per stereo F32LE frame
        let max_frames = (spa_data.maxsize as usize) / stride;
        let requested = pw_buf.requested as usize;
        let frames = if requested > 0 {
            requested.min(max_frames)
        } else {
            (REQUESTED_LATENCY_FRAMES as usize).min(max_frames)
        };
        if frames > 0 {
            let dst = unsafe {
                std::slice::from_raw_parts_mut(spa_data.data.cast::<u8>(), frames * stride)
            };
            if START_EMITTING.load(Ordering::SeqCst) {
                for i in 0..frames {
                    let idx = st.next_frame.wrapping_add(i as u32);
                    let base = i * stride;
                    dst[base..base + 4].copy_from_slice(&left_sample(idx).to_le_bytes());
                    dst[base + 4..base + 8].copy_from_slice(&right_sample(idx).to_le_bytes());
                }
                st.next_frame = st.next_frame.wrapping_add(frames as u32);
                st.frames_sent += frames;
                st.callbacks += 1;
                let q = frames as u32;
                if st.min_quantum == 0 || q < st.min_quantum {
                    st.min_quantum = q;
                }
                if q > st.max_quantum {
                    st.max_quantum = q;
                }
            } else {
                dst.fill(0);
            }
            chunk.offset = 0;
            chunk.stride = stride as i32;
            chunk.size = (frames * stride) as u32;
            pw_buf.size = frames as u64;
        }
    }
    unsafe {
        let _ = (api.stream_queue_buffer)(st.stream, buf);
    }
}

struct ConsumerState {
    api: *const StreamApi,
    stream: *mut c_void,
    verifier: StereoWindowVerifier,
    callbacks: usize,
    frames_seen: usize,
    min_quantum: u32,
    max_quantum: u32,
    negotiated_ok: bool,
    paused_seen: bool,
    streaming_seen: bool,
    error_code: Option<&'static str>,
}

unsafe extern "C" fn consumer_state_changed(
    data: *mut c_void,
    _old: c_int,
    state: c_int,
    _error: *const c_char,
) {
    let Some(st) = (unsafe { data.cast::<ConsumerState>().as_mut() }) else {
        return;
    };
    if state == PW_STREAM_STATE_PAUSED {
        st.paused_seen = true;
    } else if state == PW_STREAM_STATE_STREAMING {
        st.paused_seen = true;
        st.streaming_seen = true;
    } else if state == PW_STREAM_STATE_ERROR && st.error_code.is_none() {
        st.error_code = Some("stream_error");
    }
}

unsafe extern "C" fn consumer_param_changed(data: *mut c_void, id: u32, param: *const c_void) {
    if id != SPA_PARAM_FORMAT || param.is_null() {
        return;
    }
    let Some(st) = (unsafe { data.cast::<ConsumerState>().as_mut() }) else {
        return;
    };
    match unsafe { parse_audio_format_pod(param) } {
        Some(fmt) if fmt.is_expected_stereo_f32_48k() => st.negotiated_ok = true,
        _ => st.error_code = Some("format_mismatch"),
    }
}

unsafe extern "C" fn consumer_process(data: *mut c_void) {
    let Some(st) = (unsafe { data.cast::<ConsumerState>().as_mut() }) else {
        return;
    };
    let api = unsafe { &*st.api };
    let buf = unsafe { (api.stream_dequeue_buffer)(st.stream) };
    if buf.is_null() {
        return;
    }
    let pw_buf = unsafe { &mut *buf };
    if st.error_code.is_none()
        && matches!(st.verifier.outcome(), VerifierOutcome::Pending)
        && let Some(spa_buf) = unsafe { pw_buf.buffer.as_ref() }
        && spa_buf.n_datas >= 1
        && let Some(spa_data) = unsafe { spa_buf.datas.as_ref() }
        && !spa_data.data.is_null()
        && let Some(chunk) = unsafe { spa_data.chunk.as_ref() }
    {
        if (chunk.flags & SPA_CHUNK_FLAG_CORRUPTED) != 0 {
            st.error_code = Some("corrupted_chunk");
        } else {
            let offset = chunk.offset as usize;
            let size = chunk.size as usize;
            let maxsize = spa_data.maxsize as usize;
            if offset.checked_add(size).is_none_or(|end| end > maxsize) || size % 8 != 0 {
                st.error_code = Some("invalid_chunk_bounds");
            } else {
                let frames = size / 8;
                if frames > 0 {
                    st.callbacks += 1;
                    st.frames_seen += frames;
                    let q = frames as u32;
                    if st.min_quantum == 0 || q < st.min_quantum {
                        st.min_quantum = q;
                    }
                    if q > st.max_quantum {
                        st.max_quantum = q;
                    }
                    let raw = unsafe {
                        std::slice::from_raw_parts(spa_data.data.cast::<u8>().add(offset), size)
                    };
                    let mut samples = Vec::with_capacity(frames * 2);
                    for word in raw.chunks_exact(4) {
                        samples.push(f32::from_le_bytes([word[0], word[1], word[2], word[3]]));
                    }
                    let _ = st.verifier.push_interleaved(&samples);
                }
            }
        }
    }
    unsafe {
        let _ = (api.stream_queue_buffer)(st.stream, buf);
    }
}

fn emit_client_error(role: &str, code: &str) -> u8 {
    println!("ipc_role={role}");
    println!("ipc_status=error");
    println!("ipc_error={code}");
    println!("verified_frames=0");
    CLIENT_ERROR_EXIT as u8
}

pub(crate) fn run_producer(lib: &Library, options: &ProducerOptions) -> Result<(), u8> {
    install_signal_handlers(options.wait_signal);
    if let Err(code) = verify_unprivileged_runtime_dir() {
        return Err(emit_client_error("producer", code));
    }
    let api = StreamApi::load(lib)
        .ok_or_else(|| refusal(40, format_args!("missing libpipewire stream symbols")))?;
    let c_name = CString::new(options.node_name.as_str())
        .map_err(|_| emit_client_error("producer", "bad_name"))?;

    let mut argc = 0;
    let mut argv = ptr::null_mut();
    // SAFETY: pinned PipeWire 1.6.8 C ABI initialization.
    unsafe { (api.init)(&mut argc, &mut argv) };
    let res = run_producer_initialized(&api, &c_name, options);
    // SAFETY: all PipeWire handles are destroyed before pw_deinit.
    unsafe { (api.deinit)() };
    res
}

fn run_producer_initialized(
    api: &StreamApi,
    node_name: &CStr,
    options: &ProducerOptions,
) -> Result<(), u8> {
    let ml = NonNull::new(unsafe { (api.main_loop_new)(ptr::null()) })
        .ok_or_else(|| emit_client_error("producer", "main_loop_failed"))?;
    let pw_loop = unsafe { (api.main_loop_get_loop)(ml.as_ptr()) };
    let ctx = NonNull::new(unsafe { (api.ctx_new)(pw_loop, ptr::null_mut(), 0) });
    let Some(ctx) = ctx else {
        unsafe { (api.main_loop_destroy)(ml.as_ptr()) };
        return Err(emit_client_error("producer", "context_failed"));
    };
    let core = NonNull::new(unsafe { (api.ctx_connect)(ctx.as_ptr(), ptr::null_mut(), 0) });
    let Some(core) = core else {
        unsafe {
            (api.ctx_destroy)(ctx.as_ptr());
            (api.main_loop_destroy)(ml.as_ptr());
        }
        return Err(emit_client_error("producer", "missing_server"));
    };

    let props = if options.autoconnect {
        // Autoconnect playback leaves driving to the WirePlumber-linked sink (no always-process).
        unsafe {
            (api.props_new)(
                c"media.type".as_ptr(),
                c"Audio".as_ptr(),
                c"media.category".as_ptr(),
                c"Playback".as_ptr(),
                c"media.role".as_ptr(),
                c"Test".as_ptr(),
                c"node.name".as_ptr(),
                node_name.as_ptr(),
                c"node.autoconnect".as_ptr(),
                c"true".as_ptr(),
                c"node.latency".as_ptr(),
                REQUESTED_LATENCY_PROP.as_ptr(),
                c"adapter.auto-port-config".as_ptr(),
                c"{ mode = dsp, monitor = false, control = false, position = preserve }".as_ptr(),
                ptr::null::<c_char>(),
            )
        }
    } else {
        unsafe {
            (api.props_new)(
                c"media.type".as_ptr(),
                c"Audio".as_ptr(),
                c"media.category".as_ptr(),
                c"Playback".as_ptr(),
                c"media.role".as_ptr(),
                c"Test".as_ptr(),
                c"node.name".as_ptr(),
                node_name.as_ptr(),
                c"node.autoconnect".as_ptr(),
                c"false".as_ptr(),
                c"node.always-process".as_ptr(),
                c"true".as_ptr(),
                c"node.latency".as_ptr(),
                REQUESTED_LATENCY_PROP.as_ptr(),
                c"adapter.auto-port-config".as_ptr(),
                c"{ mode = dsp, monitor = false, control = false, position = preserve }".as_ptr(),
                ptr::null::<c_char>(),
            )
        }
    };
    let stream =
        NonNull::new(unsafe { (api.stream_new)(core.as_ptr(), node_name.as_ptr(), props) });
    let Some(stream) = stream else {
        unsafe {
            let _ = (api.core_disconnect)(core.as_ptr());
            (api.ctx_destroy)(ctx.as_ptr());
            (api.main_loop_destroy)(ml.as_ptr());
        }
        return Err(emit_client_error("producer", "stream_new_failed"));
    };

    let mut state = Box::new(ProducerState {
        api: ptr::from_ref(api),
        stream: stream.as_ptr(),
        next_frame: 0,
        frames_sent: 0,
        callbacks: 0,
        min_quantum: 0,
        max_quantum: 0,
        negotiated_ok: false,
        paused_seen: false,
        streaming_seen: false,
        error_code: None,
    });
    let mut events = PwStreamEvents::empty();
    events.state_changed = Some(producer_state_changed);
    events.param_changed = Some(producer_param_changed);
    events.process = Some(producer_process);
    let mut hook = SpaHookStorage::zeroed();
    unsafe {
        (api.stream_add_listener)(
            stream.as_ptr(),
            hook.as_mut_ptr(),
            &raw const events,
            (&raw mut *state).cast(),
        );
    }

    let pod = StereoF32Pod::new();
    let params = [pod.as_ptr()];
    let connect_rc = unsafe {
        (api.stream_connect)(
            stream.as_ptr(),
            PW_DIRECTION_OUTPUT,
            PW_ID_ANY,
            stream_connect_flags(options.autoconnect),
            params.as_ptr(),
            1,
        )
    };
    let mut connected_written = false;
    let mut ready_written = false;
    let mut hold_extended = false;
    let loop_res = if connect_rc < 0 {
        Err("stream_connect_failed")
    } else {
        let mut deadline = Instant::now() + Duration::from_millis(options.timeout_ms);
        unsafe {
            run_loop_until(pw_loop, &mut deadline, |deadline| {
                if state.paused_seen && !connected_written {
                    connected_written = true;
                    if let Some(path) = options.connected_file.as_deref()
                        && let Err(code) = write_marker_exclusive(path, b"connected\n")
                    {
                        state.error_code = Some(code);
                    }
                }
                if state.streaming_seen && !ready_written {
                    ready_written = true;
                    if let Some(path) = options.ready_file.as_deref()
                        && let Err(code) =
                            write_ready_marker(api, stream, options.autoconnect, path)
                    {
                        state.error_code = Some(code);
                    }
                }
                if options.combined_hold && !hold_extended {
                    if options.wait_signal {
                        if START_EMITTING.load(Ordering::SeqCst) {
                            extend_deadline_once(
                                deadline,
                                &mut hold_extended,
                                Instant::now(),
                                COMBINED_PRODUCER_POST_SIGNAL_MS,
                            );
                        }
                    } else if connected_written {
                        extend_deadline_once(
                            deadline,
                            &mut hold_extended,
                            Instant::now(),
                            COMBINED_NEGATIVE_HOLD_MS,
                        );
                    }
                }
                state.error_code.is_some()
            })
        }
    };

    unsafe {
        let _ = (api.stream_disconnect)(stream.as_ptr());
        (api.stream_destroy)(stream.as_ptr());
        let _ = (api.core_disconnect)(core.as_ptr());
        (api.ctx_destroy)(ctx.as_ptr());
        (api.main_loop_destroy)(ml.as_ptr());
    }

    if let Err(code) = loop_res {
        return Err(emit_client_error("producer", code));
    }
    if let Some(code) = state.error_code {
        return Err(emit_client_error("producer", code));
    }
    println!("ipc_role=producer");
    println!("ipc_status=ok");
    if options.autoconnect {
        println!("autoconnect=true");
    }
    println!("negotiated_format_ok={}", state.negotiated_ok);
    println!("streaming_seen={}", state.streaming_seen);
    println!("frames_sent={}", state.frames_sent);
    println!("callbacks={}", state.callbacks);
    println!("requested_latency_frames={REQUESTED_LATENCY_FRAMES}");
    println!("min_quantum={}", state.min_quantum);
    println!("max_quantum={}", state.max_quantum);
    Ok(())
}

pub(crate) fn run_consumer(lib: &Library, options: &ConsumerOptions) -> Result<(), u8> {
    install_signal_handlers(false);
    if let Err(code) = verify_unprivileged_runtime_dir() {
        return Err(emit_client_error("consumer", code));
    }
    let target = validate_target_frames(options.target_frames)
        .map_err(|code| emit_client_error("consumer", code))?;
    let api = StreamApi::load(lib)
        .ok_or_else(|| refusal(40, format_args!("missing libpipewire stream symbols")))?;
    let c_name = CString::new(options.node_name.as_str())
        .map_err(|_| emit_client_error("consumer", "bad_name"))?;

    let mut argc = 0;
    let mut argv = ptr::null_mut();
    // SAFETY: pinned PipeWire 1.6.8 C ABI initialization.
    unsafe { (api.init)(&mut argc, &mut argv) };
    let res = run_consumer_initialized(&api, &c_name, target, options);
    // SAFETY: all PipeWire handles are destroyed before pw_deinit.
    unsafe { (api.deinit)() };
    res
}

fn run_consumer_initialized(
    api: &StreamApi,
    node_name: &CStr,
    target_frames: usize,
    options: &ConsumerOptions,
) -> Result<(), u8> {
    let ml = NonNull::new(unsafe { (api.main_loop_new)(ptr::null()) })
        .ok_or_else(|| emit_client_error("consumer", "main_loop_failed"))?;
    let pw_loop = unsafe { (api.main_loop_get_loop)(ml.as_ptr()) };
    let ctx = NonNull::new(unsafe { (api.ctx_new)(pw_loop, ptr::null_mut(), 0) });
    let Some(ctx) = ctx else {
        unsafe { (api.main_loop_destroy)(ml.as_ptr()) };
        return Err(emit_client_error("consumer", "context_failed"));
    };
    let core = NonNull::new(unsafe { (api.ctx_connect)(ctx.as_ptr(), ptr::null_mut(), 0) });
    let Some(core) = core else {
        unsafe {
            (api.ctx_destroy)(ctx.as_ptr());
            (api.main_loop_destroy)(ml.as_ptr());
        }
        return Err(emit_client_error("consumer", "missing_server"));
    };

    let props = if options.autoconnect {
        // stream.capture.sink=true asks stock WirePlumber to link this capture stream
        // to the default audio sink's monitor ports (auto_null:monitor_FL/FR).
        unsafe {
            (api.props_new)(
                c"media.type".as_ptr(),
                c"Audio".as_ptr(),
                c"media.category".as_ptr(),
                c"Capture".as_ptr(),
                c"media.role".as_ptr(),
                c"Test".as_ptr(),
                c"node.name".as_ptr(),
                node_name.as_ptr(),
                c"node.autoconnect".as_ptr(),
                c"true".as_ptr(),
                c"stream.capture.sink".as_ptr(),
                c"true".as_ptr(),
                c"node.latency".as_ptr(),
                REQUESTED_LATENCY_PROP.as_ptr(),
                c"adapter.auto-port-config".as_ptr(),
                c"{ mode = dsp, monitor = false, control = false, position = preserve }".as_ptr(),
                ptr::null::<c_char>(),
            )
        }
    } else {
        unsafe {
            (api.props_new)(
                c"media.type".as_ptr(),
                c"Audio".as_ptr(),
                c"media.category".as_ptr(),
                c"Capture".as_ptr(),
                c"media.role".as_ptr(),
                c"Test".as_ptr(),
                c"node.name".as_ptr(),
                node_name.as_ptr(),
                c"node.autoconnect".as_ptr(),
                c"false".as_ptr(),
                c"node.latency".as_ptr(),
                REQUESTED_LATENCY_PROP.as_ptr(),
                c"adapter.auto-port-config".as_ptr(),
                c"{ mode = dsp, monitor = false, control = false, position = preserve }".as_ptr(),
                ptr::null::<c_char>(),
            )
        }
    };
    let stream =
        NonNull::new(unsafe { (api.stream_new)(core.as_ptr(), node_name.as_ptr(), props) });
    let Some(stream) = stream else {
        unsafe {
            let _ = (api.core_disconnect)(core.as_ptr());
            (api.ctx_destroy)(ctx.as_ptr());
            (api.main_loop_destroy)(ml.as_ptr());
        }
        return Err(emit_client_error("consumer", "stream_new_failed"));
    };

    let (max_priming, max_start) = consumer_window_bounds(options.autoconnect);
    let verifier = match StereoWindowVerifier::try_new(target_frames, max_priming, max_start) {
        Ok(verifier) => verifier,
        Err(code) => {
            unsafe {
                let _ = (api.stream_disconnect)(stream.as_ptr());
                (api.stream_destroy)(stream.as_ptr());
                let _ = (api.core_disconnect)(core.as_ptr());
                (api.ctx_destroy)(ctx.as_ptr());
                (api.main_loop_destroy)(ml.as_ptr());
            }
            return Err(emit_client_error("consumer", code));
        }
    };
    let mut state = Box::new(ConsumerState {
        api: ptr::from_ref(api),
        stream: stream.as_ptr(),
        verifier,
        callbacks: 0,
        frames_seen: 0,
        min_quantum: 0,
        max_quantum: 0,
        negotiated_ok: false,
        paused_seen: false,
        streaming_seen: false,
        error_code: None,
    });
    let mut events = PwStreamEvents::empty();
    events.state_changed = Some(consumer_state_changed);
    events.param_changed = Some(consumer_param_changed);
    events.process = Some(consumer_process);
    let mut hook = SpaHookStorage::zeroed();
    unsafe {
        (api.stream_add_listener)(
            stream.as_ptr(),
            hook.as_mut_ptr(),
            &raw const events,
            (&raw mut *state).cast(),
        );
    }

    let pod = StereoF32Pod::new();
    let params = [pod.as_ptr()];
    let connect_rc = unsafe {
        (api.stream_connect)(
            stream.as_ptr(),
            PW_DIRECTION_INPUT,
            PW_ID_ANY,
            stream_connect_flags(options.autoconnect),
            params.as_ptr(),
            1,
        )
    };
    let mut connected_written = false;
    let mut ready_written = false;
    let mut verified_written = false;
    let mut hold_extended = false;
    let loop_res = if connect_rc < 0 {
        Err("stream_connect_failed")
    } else {
        let mut deadline = Instant::now() + Duration::from_millis(options.timeout_ms);
        unsafe {
            run_loop_until(pw_loop, &mut deadline, |deadline| {
                if state.paused_seen && !connected_written {
                    connected_written = true;
                    if let Some(path) = options.connected_file.as_deref()
                        && let Err(code) = write_marker_exclusive(path, b"connected\n")
                    {
                        state.error_code = Some(code);
                    }
                }
                if state.streaming_seen && !ready_written {
                    ready_written = true;
                    if let Some(path) = options.ready_file.as_deref()
                        && let Err(code) =
                            write_ready_marker(api, stream, options.autoconnect, path)
                    {
                        state.error_code = Some(code);
                    }
                }
                if state.error_code.is_some() {
                    return true;
                }
                if options.combined_hold && !options.hold_signal && connected_written {
                    extend_deadline_once(
                        deadline,
                        &mut hold_extended,
                        Instant::now(),
                        COMBINED_NEGATIVE_HOLD_MS,
                    );
                }
                match state.verifier.outcome() {
                    VerifierOutcome::Pending => false,
                    VerifierOutcome::Rejected(_) => true,
                    VerifierOutcome::Verified(_) => {
                        if !verified_written {
                            verified_written = true;
                            if let Some(path) = options.verified_file.as_deref()
                                && let Err(code) = write_marker_exclusive(path, b"verified\n")
                            {
                                state.error_code = Some(code);
                                return true;
                            }
                            if options.combined_hold && options.hold_signal {
                                extend_deadline_once(
                                    deadline,
                                    &mut hold_extended,
                                    Instant::now(),
                                    COMBINED_HOLD_EXTENSION_MS,
                                );
                            }
                        }
                        !options.hold_signal
                    }
                }
            })
        }
    };

    unsafe {
        let _ = (api.stream_disconnect)(stream.as_ptr());
        (api.stream_destroy)(stream.as_ptr());
        let _ = (api.core_disconnect)(core.as_ptr());
        (api.ctx_destroy)(ctx.as_ptr());
        (api.main_loop_destroy)(ml.as_ptr());
    }

    if let Err(code) = loop_res {
        return Err(emit_client_error("consumer", code));
    }
    if let Some(code) = state.error_code {
        return Err(emit_client_error("consumer", code));
    }
    if !state.negotiated_ok {
        return Err(emit_client_error("consumer", "format_not_negotiated"));
    }

    match state.verifier.outcome() {
        VerifierOutcome::Verified(receipt) => {
            if let Err(code) =
                check_hold_release(options.hold_signal, STOP_REQUESTED.load(Ordering::SeqCst))
            {
                return Err(emit_client_error("consumer", code));
            }
            println!("ipc_role=consumer");
            println!("ipc_status=ok");
            if options.autoconnect {
                println!("autoconnect=true");
            }
            println!("format=F32LE");
            println!("rate={FRAME_RATE}");
            println!("channels={CHANNELS}");
            println!("positions=FL,FR");
            println!("negotiated_format_ok=true");
            println!("streaming_seen={}", state.streaming_seen);
            println!("requested_latency_frames={REQUESTED_LATENCY_FRAMES}");
            println!("observed_min_quantum={}", state.min_quantum);
            println!("observed_max_quantum={}", state.max_quantum);
            println!("callbacks={}", state.callbacks);
            println!("frames_seen={}", state.frames_seen);
            println!("start_frame={}", receipt.start_frame);
            println!("priming_frames={}", receipt.priming_frames);
            println!("verified_frames={}", receipt.verified_frames);
            println!("left_samples={}", receipt.left_samples);
            println!("right_samples={}", receipt.right_samples);
            println!("left_sha256={}", receipt.left_sha256);
            println!("right_sha256={}", receipt.right_sha256);
            Ok(())
        }
        VerifierOutcome::Rejected(err) => Err(emit_client_error("consumer", err.code())),
        VerifierOutcome::Pending => {
            let err = state.verifier.finalize_timeout();
            Err(emit_client_error("consumer", err.code()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn requested_latency_is_strictly_below_pico4_min_quantum() {
        assert_eq!(REQUESTED_LATENCY_FRAMES, 256);
        assert!(REQUESTED_LATENCY_FRAMES < 1024);
    }

    #[test]
    fn stream_connect_flags_opt_in_autoconnect_only() {
        assert_eq!(stream_connect_flags(false), PW_STREAM_FLAG_MAP_BUFFERS);
        assert_eq!(
            stream_connect_flags(true),
            PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS
        );
        assert_eq!(
            consumer_window_bounds(false),
            (DEFAULT_MAX_PRIMING_FRAMES, DEFAULT_MAX_START_FRAME)
        );
        let (priming, start) = consumer_window_bounds(true);
        assert!(priming > DEFAULT_MAX_PRIMING_FRAMES);
        assert!(start < (1 << 19));
    }

    #[test]
    fn hold_release_requires_stop_signal_when_holding() {
        assert_eq!(check_hold_release(false, false), Ok(()));
        assert_eq!(check_hold_release(false, true), Ok(()));
        assert_eq!(check_hold_release(true, true), Ok(()));
        assert_eq!(check_hold_release(true, false), Err("hold_timeout"));
    }

    #[test]
    fn combined_hold_deadline_extension_is_bounded_and_single_use() {
        let base = Instant::now();
        let mut deadline = base + Duration::from_secs(50);
        let mut extended = false;
        let t1 = base + Duration::from_secs(12);
        extend_deadline_once(&mut deadline, &mut extended, t1, COMBINED_HOLD_EXTENSION_MS);
        assert!(extended);
        assert_eq!(
            deadline,
            t1 + Duration::from_millis(COMBINED_HOLD_EXTENSION_MS)
        );

        // Second call must never extend again.
        let t2 = base + Duration::from_secs(60);
        extend_deadline_once(
            &mut deadline,
            &mut extended,
            t2,
            COMBINED_PRODUCER_POST_SIGNAL_MS,
        );
        assert_eq!(
            deadline,
            t1 + Duration::from_millis(COMBINED_HOLD_EXTENSION_MS)
        );

        // Never shortens an existing longer deadline.
        let mut long_deadline = base + Duration::from_secs(120);
        let mut ext2 = false;
        extend_deadline_once(
            &mut long_deadline,
            &mut ext2,
            base,
            COMBINED_HOLD_EXTENSION_MS,
        );
        assert!(ext2);
        assert_eq!(long_deadline, base + Duration::from_secs(120));

        assert_eq!(COMBINED_HOLD_EXTENSION_MS, 85_000);
        assert_eq!(COMBINED_NEGATIVE_HOLD_MS, 105_000);
        assert_eq!(COMBINED_PRODUCER_POST_SIGNAL_MS, 135_000);
    }

    #[test]
    fn marker_writer_is_exclusive_mode_0600_and_refuses_symlinks() {
        let base = std::env::temp_dir().join(format!("frico-audio-marker-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir(&base).unwrap();

        let marker = base.join("ready");
        assert_eq!(write_marker_exclusive(&marker, b"streaming\n"), Ok(()));
        let meta = fs::symlink_metadata(&marker).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        assert_eq!(fs::read(&marker).unwrap(), b"streaming\n");
        // Refuses overwrite on existing file.
        assert_eq!(
            write_marker_exclusive(&marker, b"again\n"),
            Err("marker_write_failed")
        );

        // Refuses symlink at final component (dangling or pointing to file).
        let link_file = base.join("link-marker");
        symlink(base.join("target-absent"), &link_file).unwrap();
        assert_eq!(
            write_marker_exclusive(&link_file, b"nope\n"),
            Err("marker_write_failed")
        );

        // Refuses symlink parent directory.
        let real_sub = base.join("real-sub");
        fs::create_dir(&real_sub).unwrap();
        let link_dir = base.join("link-dir");
        symlink(&real_sub, &link_dir).unwrap();
        assert_eq!(
            write_marker_exclusive(&link_dir.join("child"), b"nope\n"),
            Err("invalid_marker_path")
        );

        let _ = fs::remove_dir_all(&base);
    }
}
