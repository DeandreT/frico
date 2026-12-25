// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Unprivileged PipeWire 1.6.8 native IPC producer and consumer clients.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::abi::Library;
use crate::ipc_abi::{
    PW_DIRECTION_INPUT, PW_DIRECTION_OUTPUT, PW_ID_ANY, PW_STREAM_FLAG_MAP_BUFFERS,
    PW_STREAM_STATE_ERROR, PW_STREAM_STATE_STREAMING, PwLoop, PwStreamEvents,
    SPA_CHUNK_FLAG_CORRUPTED, SPA_PARAM_FORMAT, SpaHookStorage, SpaLoopControlMethods,
    StereoF32Pod, StreamApi, parse_audio_format_pod,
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

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static START_EMITTING: AtomicBool = AtomicBool::new(true);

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
    if !meta.file_type().is_dir() || meta.uid() != euid || (meta.permissions().mode() & 0o7777) != 0o700
    {
        return Err("invalid_runtime_dir");
    }
    Ok(())
}

/// Iterate PipeWire's mainloop control with bounded 50ms slices until `should_stop` returns true.
unsafe fn run_loop_until(
    pw_loop: *mut PwLoop,
    deadline: Instant,
    mut should_stop: impl FnMut() -> bool,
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
    while Instant::now() < deadline && !STOP_REQUESTED.load(Ordering::SeqCst) && !should_stop() {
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
    if state == PW_STREAM_STATE_STREAMING {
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
    if state == PW_STREAM_STATE_STREAMING {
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

pub(crate) fn run_producer(
    lib: &Library,
    timeout_ms: u64,
    node_name: &str,
    wait_signal: bool,
) -> Result<(), u8> {
    install_signal_handlers(wait_signal);
    if let Err(code) = verify_unprivileged_runtime_dir() {
        return Err(emit_client_error("producer", code));
    }
    let api = StreamApi::load(lib)
        .ok_or_else(|| refusal(40, format_args!("missing libpipewire stream symbols")))?;
    let c_name = CString::new(node_name).map_err(|_| emit_client_error("producer", "bad_name"))?;

    let mut argc = 0;
    let mut argv = ptr::null_mut();
    // SAFETY: pinned PipeWire 1.6.8 C ABI initialization.
    unsafe { (api.init)(&mut argc, &mut argv) };
    let res = run_producer_initialized(&api, &c_name, Duration::from_millis(timeout_ms));
    // SAFETY: all PipeWire handles are destroyed before pw_deinit.
    unsafe { (api.deinit)() };
    res
}

fn run_producer_initialized(api: &StreamApi, node_name: &CStr, timeout: Duration) -> Result<(), u8> {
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

    let props = unsafe {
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
    };
    let stream = NonNull::new(unsafe { (api.stream_new)(core.as_ptr(), node_name.as_ptr(), props) });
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
            PW_STREAM_FLAG_MAP_BUFFERS,
            params.as_ptr(),
            1,
        )
    };
    let loop_res = if connect_rc < 0 {
        Err("stream_connect_failed")
    } else {
        let deadline = Instant::now() + timeout;
        unsafe { run_loop_until(pw_loop, deadline, || state.error_code.is_some()) }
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
    println!("negotiated_format_ok={}", state.negotiated_ok);
    println!("streaming_seen={}", state.streaming_seen);
    println!("frames_sent={}", state.frames_sent);
    println!("callbacks={}", state.callbacks);
    println!("requested_latency_frames={REQUESTED_LATENCY_FRAMES}");
    println!("min_quantum={}", state.min_quantum);
    println!("max_quantum={}", state.max_quantum);
    Ok(())
}

pub(crate) fn run_consumer(
    lib: &Library,
    target_frames: usize,
    timeout_ms: u64,
    node_name: &str,
) -> Result<(), u8> {
    install_signal_handlers(false);
    if let Err(code) = verify_unprivileged_runtime_dir() {
        return Err(emit_client_error("consumer", code));
    }
    let target = validate_target_frames(target_frames)
        .map_err(|code| emit_client_error("consumer", code))?;
    let api = StreamApi::load(lib)
        .ok_or_else(|| refusal(40, format_args!("missing libpipewire stream symbols")))?;
    let c_name = CString::new(node_name).map_err(|_| emit_client_error("consumer", "bad_name"))?;

    let mut argc = 0;
    let mut argv = ptr::null_mut();
    // SAFETY: pinned PipeWire 1.6.8 C ABI initialization.
    unsafe { (api.init)(&mut argc, &mut argv) };
    let res = run_consumer_initialized(&api, &c_name, target, Duration::from_millis(timeout_ms));
    // SAFETY: all PipeWire handles are destroyed before pw_deinit.
    unsafe { (api.deinit)() };
    res
}

fn run_consumer_initialized(
    api: &StreamApi,
    node_name: &CStr,
    target_frames: usize,
    timeout: Duration,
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

    let props = unsafe {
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
    };
    let stream = NonNull::new(unsafe { (api.stream_new)(core.as_ptr(), node_name.as_ptr(), props) });
    let Some(stream) = stream else {
        unsafe {
            let _ = (api.core_disconnect)(core.as_ptr());
            (api.ctx_destroy)(ctx.as_ptr());
            (api.main_loop_destroy)(ml.as_ptr());
        }
        return Err(emit_client_error("consumer", "stream_new_failed"));
    };

    let verifier = match StereoWindowVerifier::try_new(
        target_frames,
        DEFAULT_MAX_PRIMING_FRAMES,
        DEFAULT_MAX_START_FRAME,
    ) {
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
            PW_STREAM_FLAG_MAP_BUFFERS,
            params.as_ptr(),
            1,
        )
    };
    let loop_res = if connect_rc < 0 {
        Err("stream_connect_failed")
    } else {
        let deadline = Instant::now() + timeout;
        unsafe {
            run_loop_until(pw_loop, deadline, || {
                state.error_code.is_some()
                    || !matches!(state.verifier.outcome(), VerifierOutcome::Pending)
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
            println!("ipc_role=consumer");
            println!("ipc_status=ok");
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

    #[test]
    fn requested_latency_is_strictly_below_pico4_min_quantum() {
        assert_eq!(REQUESTED_LATENCY_FRAMES, 256);
        assert!(REQUESTED_LATENCY_FRAMES < 1024);
    }
}
