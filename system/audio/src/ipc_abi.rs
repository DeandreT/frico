// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Minimal PipeWire 0.3 stream, mainloop control, and SPA audio format POD ABI.

use std::ffi::{c_char, c_int, c_void};

use crate::abi::{Dict, Library, symbol};
use crate::pattern::{CHANNELS, FRAME_RATE};

pub(crate) const PW_DIRECTION_INPUT: c_int = 0;
pub(crate) const PW_DIRECTION_OUTPUT: c_int = 1;
pub(crate) const PW_ID_ANY: u32 = u32::MAX;
pub(crate) const PW_VERSION_STREAM_EVENTS: u32 = 2;
pub(crate) const PW_STREAM_FLAG_AUTOCONNECT: u32 = 0x1;
pub(crate) const PW_STREAM_FLAG_MAP_BUFFERS: u32 = 0x4;

pub(crate) const PW_STREAM_STATE_ERROR: c_int = -1;
pub(crate) const PW_STREAM_STATE_PAUSED: c_int = 2;
pub(crate) const PW_STREAM_STATE_STREAMING: c_int = 3;

pub(crate) const SPA_PARAM_ENUM_FORMAT: u32 = 3;
pub(crate) const SPA_PARAM_FORMAT: u32 = 4;

pub(crate) const SPA_TYPE_ID: u32 = 3;
pub(crate) const SPA_TYPE_INT: u32 = 4;
pub(crate) const SPA_TYPE_ARRAY: u32 = 13;
pub(crate) const SPA_TYPE_OBJECT: u32 = 15;
pub(crate) const SPA_TYPE_CHOICE: u32 = 19;
pub(crate) const SPA_CHOICE_NONE: u32 = 0;
pub(crate) const SPA_TYPE_OBJECT_FORMAT: u32 = 262_147;

pub(crate) const SPA_FORMAT_MEDIA_TYPE: u32 = 1;
pub(crate) const SPA_FORMAT_MEDIA_SUBTYPE: u32 = 2;
pub(crate) const SPA_FORMAT_AUDIO_FORMAT: u32 = 65_537;
pub(crate) const SPA_FORMAT_AUDIO_RATE: u32 = 65_539;
pub(crate) const SPA_FORMAT_AUDIO_CHANNELS: u32 = 65_540;
pub(crate) const SPA_FORMAT_AUDIO_POSITION: u32 = 65_541;

pub(crate) const SPA_MEDIA_TYPE_AUDIO: u32 = 1;
pub(crate) const SPA_MEDIA_SUBTYPE_RAW: u32 = 1;
pub(crate) const SPA_AUDIO_FORMAT_F32_LE: u32 = 283;
pub(crate) const SPA_AUDIO_CHANNEL_FL: u32 = 3;
pub(crate) const SPA_AUDIO_CHANNEL_FR: u32 = 4;

pub(crate) const SPA_CHUNK_FLAG_CORRUPTED: i32 = 1;

#[repr(C)]
pub(crate) struct PwStreamEvents {
    pub(crate) version: u32,
    pub(crate) destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    pub(crate) state_changed: Option<unsafe extern "C" fn(*mut c_void, c_int, c_int, *const c_char)>,
    pub(crate) control_info: Option<unsafe extern "C" fn(*mut c_void, u32, *const c_void)>,
    pub(crate) io_changed: Option<unsafe extern "C" fn(*mut c_void, u32, *mut c_void, u32)>,
    pub(crate) param_changed: Option<unsafe extern "C" fn(*mut c_void, u32, *const c_void)>,
    pub(crate) add_buffer: Option<unsafe extern "C" fn(*mut c_void, *mut PwBuffer)>,
    pub(crate) remove_buffer: Option<unsafe extern "C" fn(*mut c_void, *mut PwBuffer)>,
    pub(crate) process: Option<unsafe extern "C" fn(*mut c_void)>,
    pub(crate) drained: Option<unsafe extern "C" fn(*mut c_void)>,
    pub(crate) command: Option<unsafe extern "C" fn(*mut c_void, *const c_void)>,
    pub(crate) trigger_done: Option<unsafe extern "C" fn(*mut c_void)>,
}

impl PwStreamEvents {
    pub(crate) const fn empty() -> Self {
        Self {
            version: PW_VERSION_STREAM_EVENTS,
            destroy: None,
            state_changed: None,
            control_info: None,
            io_changed: None,
            param_changed: None,
            add_buffer: None,
            remove_buffer: None,
            process: None,
            drained: None,
            command: None,
            trigger_done: None,
        }
    }
}

#[repr(C)]
pub(crate) struct SpaChunk {
    pub(crate) offset: u32,
    pub(crate) size: u32,
    pub(crate) stride: i32,
    pub(crate) flags: i32,
}

#[repr(C)]
pub(crate) struct SpaData {
    pub(crate) type_: u32,
    pub(crate) flags: u32,
    pub(crate) fd: i64,
    pub(crate) mapoffset: u32,
    pub(crate) maxsize: u32,
    pub(crate) data: *mut c_void,
    pub(crate) chunk: *mut SpaChunk,
}

#[repr(C)]
pub(crate) struct SpaBuffer {
    pub(crate) n_metas: u32,
    pub(crate) n_datas: u32,
    pub(crate) metas: *mut c_void,
    pub(crate) datas: *mut SpaData,
}

#[repr(C)]
pub(crate) struct PwBuffer {
    pub(crate) buffer: *mut SpaBuffer,
    pub(crate) user_data: *mut c_void,
    pub(crate) size: u64,
    pub(crate) requested: u64,
    pub(crate) time: u64,
}

#[repr(C)]
pub(crate) struct SpaCallbacks {
    pub(crate) funcs: *const c_void,
    pub(crate) data: *mut c_void,
}

#[repr(C)]
pub(crate) struct SpaInterface {
    pub(crate) type_: *const c_char,
    pub(crate) version: u32,
    pub(crate) cb: SpaCallbacks,
}

#[repr(C)]
pub(crate) struct SpaLoopControlMethods {
    pub(crate) version: u32,
    pub(crate) get_fd: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub(crate) add_hook:
        Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void, *mut c_void)>,
    pub(crate) enter: Option<unsafe extern "C" fn(*mut c_void)>,
    pub(crate) leave: Option<unsafe extern "C" fn(*mut c_void)>,
    pub(crate) iterate: Option<unsafe extern "C" fn(*mut c_void, c_int) -> c_int>,
}

#[repr(C)]
pub(crate) struct PwLoop {
    pub(crate) system: *mut c_void,
    pub(crate) loop_: *mut c_void,
    pub(crate) control: *mut SpaInterface,
    pub(crate) utils: *mut c_void,
    pub(crate) name: *const c_char,
}

/// 8-byte aligned SPA_PARAM_EnumFormat POD for 48 kHz F32_LE stereo [FL, FR].
#[repr(C, align(8))]
pub(crate) struct StereoF32Pod {
    pub(crate) words: [u32; 42],
}

impl StereoF32Pod {
    pub(crate) const fn new() -> Self {
        Self {
            words: [
                // struct spa_pod_object { pod: { size=160, type=SPA_TYPE_Object },
                //   body: { type=SPA_TYPE_OBJECT_Format, id=SPA_PARAM_EnumFormat } }
                160,
                SPA_TYPE_OBJECT,
                SPA_TYPE_OBJECT_FORMAT,
                SPA_PARAM_ENUM_FORMAT,
                // prop: mediaType = Id(SPA_MEDIA_TYPE_audio)
                SPA_FORMAT_MEDIA_TYPE,
                0,
                4,
                SPA_TYPE_ID,
                SPA_MEDIA_TYPE_AUDIO,
                0,
                // prop: mediaSubtype = Id(SPA_MEDIA_SUBTYPE_raw)
                SPA_FORMAT_MEDIA_SUBTYPE,
                0,
                4,
                SPA_TYPE_ID,
                SPA_MEDIA_SUBTYPE_RAW,
                0,
                // prop: format = Id(SPA_AUDIO_FORMAT_F32_LE)
                SPA_FORMAT_AUDIO_FORMAT,
                0,
                4,
                SPA_TYPE_ID,
                SPA_AUDIO_FORMAT_F32_LE,
                0,
                // prop: rate = Int(48000)
                SPA_FORMAT_AUDIO_RATE,
                0,
                4,
                SPA_TYPE_INT,
                FRAME_RATE,
                0,
                // prop: channels = Int(2)
                SPA_FORMAT_AUDIO_CHANNELS,
                0,
                4,
                SPA_TYPE_INT,
                CHANNELS,
                0,
                // prop: position = Array(child_size=4, child_type=Id, [FL, FR])
                SPA_FORMAT_AUDIO_POSITION,
                0,
                16,
                SPA_TYPE_ARRAY,
                4,
                SPA_TYPE_ID,
                SPA_AUDIO_CHANNEL_FL,
                SPA_AUDIO_CHANNEL_FR,
            ],
        }
    }

    pub(crate) fn as_ptr(&self) -> *const c_void {
        (&raw const self.words).cast()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct NegotiatedAudioFormat {
    pub(crate) media_type: Option<u32>,
    pub(crate) media_subtype: Option<u32>,
    pub(crate) audio_format: Option<u32>,
    pub(crate) rate: Option<u32>,
    pub(crate) channels: Option<u32>,
    pub(crate) positions: Vec<u32>,
}

impl NegotiatedAudioFormat {
    pub(crate) fn is_expected_stereo_f32_48k(&self) -> bool {
        self.media_type == Some(SPA_MEDIA_TYPE_AUDIO)
            && self.media_subtype == Some(SPA_MEDIA_SUBTYPE_RAW)
            && self.audio_format == Some(SPA_AUDIO_FORMAT_F32_LE)
            && self.rate == Some(FRAME_RATE)
            && self.channels == Some(CHANNELS)
            && self.positions == [SPA_AUDIO_CHANNEL_FL, SPA_AUDIO_CHANNEL_FR]
    }
}

fn read_u32_ne(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parse a `SPA_TYPE_OBJECT_Format` POD from raw bytes.
pub(crate) fn parse_audio_format_pod_bytes(bytes: &[u8]) -> Option<NegotiatedAudioFormat> {
    let pod_size = read_u32_ne(bytes, 0)? as usize;
    let pod_type = read_u32_ne(bytes, 4)?;
    if pod_type != SPA_TYPE_OBJECT || pod_size < 8 || 8 + pod_size > bytes.len() {
        return None;
    }
    let obj_type = read_u32_ne(bytes, 8)?;
    if obj_type != SPA_TYPE_OBJECT_FORMAT {
        return None;
    }
    let end = 8 + pod_size;
    let mut off = 16usize;
    let mut out = NegotiatedAudioFormat::default();
    while off + 16 <= end {
        let key = read_u32_ne(bytes, off)?;
        let _flags = read_u32_ne(bytes, off + 4)?;
        let val_size = read_u32_ne(bytes, off + 8)? as usize;
        let val_type = read_u32_ne(bytes, off + 12)?;
        let val_start = off + 16;
        let val_end = val_start.checked_add(val_size)?;
        if val_end > end {
            return None;
        }
        let (eff_type, eff_start, eff_size) = if val_type == SPA_TYPE_CHOICE {
            if val_size < 16 {
                return None;
            }
            let choice_type = read_u32_ne(bytes, val_start)?;
            if choice_type != SPA_CHOICE_NONE {
                return None;
            }
            let child_size = read_u32_ne(bytes, val_start + 8)? as usize;
            let child_type = read_u32_ne(bytes, val_start + 12)?;
            let inner_start = val_start + 16;
            let inner_size = val_size - 16;
            if child_size == 0 || inner_size < child_size {
                return None;
            }
            (child_type, inner_start, child_size)
        } else {
            (val_type, val_start, val_size)
        };
        let eff_end = eff_start.checked_add(eff_size)?;
        if eff_end > val_end {
            return None;
        }
        match (key, eff_type) {
            (SPA_FORMAT_MEDIA_TYPE, SPA_TYPE_ID) if eff_size >= 4 => {
                out.media_type = read_u32_ne(bytes, eff_start);
            }
            (SPA_FORMAT_MEDIA_SUBTYPE, SPA_TYPE_ID) if eff_size >= 4 => {
                out.media_subtype = read_u32_ne(bytes, eff_start);
            }
            (SPA_FORMAT_AUDIO_FORMAT, SPA_TYPE_ID) if eff_size >= 4 => {
                out.audio_format = read_u32_ne(bytes, eff_start);
            }
            (SPA_FORMAT_AUDIO_RATE, SPA_TYPE_INT) if eff_size >= 4 => {
                out.rate = read_u32_ne(bytes, eff_start);
            }
            (SPA_FORMAT_AUDIO_CHANNELS, SPA_TYPE_INT) if eff_size >= 4 => {
                out.channels = read_u32_ne(bytes, eff_start);
            }
            (SPA_FORMAT_AUDIO_POSITION, SPA_TYPE_ARRAY) if eff_size >= 8 => {
                let child_size = read_u32_ne(bytes, eff_start)? as usize;
                let child_type = read_u32_ne(bytes, eff_start + 4)?;
                if child_size == 4 && child_type == SPA_TYPE_ID {
                    out.positions.clear();
                    let mut pos = eff_start + 8;
                    while pos + 4 <= eff_end && out.positions.len() < 16 {
                        out.positions.push(read_u32_ne(bytes, pos)?);
                        pos += 4;
                    }
                }
            }
            _ => {}
        }
        let padded = (val_size.checked_add(7)?) & !7;
        off = val_start.checked_add(padded)?;
    }
    Some(out)
}

/// SAFETY: `pod` must point to a valid SPA POD owned by PipeWire for this callback.
pub(crate) unsafe fn parse_audio_format_pod(pod: *const c_void) -> Option<NegotiatedAudioFormat> {
    if pod.is_null() {
        return None;
    }
    // SAFETY: SPA POD header is 8 bytes (size, type).
    let header = unsafe { std::slice::from_raw_parts(pod.cast::<u8>(), 8) };
    let pod_size = read_u32_ne(header, 0)? as usize;
    if pod_size > 4096 {
        return None;
    }
    // SAFETY: PipeWire guarantees `8 + pod_size` readable bytes for the POD.
    let all = unsafe { std::slice::from_raw_parts(pod.cast::<u8>(), 8 + pod_size) };
    parse_audio_format_pod_bytes(all)
}

pub(crate) struct StreamApi {
    pub(crate) init: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char),
    pub(crate) deinit: unsafe extern "C" fn(),
    pub(crate) main_loop_new: unsafe extern "C" fn(*const Dict) -> *mut c_void,
    pub(crate) main_loop_get_loop: unsafe extern "C" fn(*mut c_void) -> *mut PwLoop,
    pub(crate) main_loop_destroy: unsafe extern "C" fn(*mut c_void),
    pub(crate) props_new: unsafe extern "C" fn(*const c_char, ...) -> *mut c_void,
    pub(crate) ctx_new: unsafe extern "C" fn(*mut PwLoop, *mut c_void, usize) -> *mut c_void,
    pub(crate) ctx_destroy: unsafe extern "C" fn(*mut c_void),
    pub(crate) ctx_connect: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void,
    pub(crate) core_disconnect: unsafe extern "C" fn(*mut c_void) -> c_int,
    pub(crate) stream_new:
        unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void) -> *mut c_void,
    pub(crate) stream_add_listener:
        unsafe extern "C" fn(*mut c_void, *mut c_void, *const PwStreamEvents, *mut c_void),
    pub(crate) stream_connect: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        u32,
        u32,
        *const *const c_void,
        u32,
    ) -> c_int,
    pub(crate) stream_get_node_id: unsafe extern "C" fn(*mut c_void) -> u32,
    pub(crate) stream_disconnect: unsafe extern "C" fn(*mut c_void) -> c_int,
    pub(crate) stream_destroy: unsafe extern "C" fn(*mut c_void),
    pub(crate) stream_dequeue_buffer: unsafe extern "C" fn(*mut c_void) -> *mut PwBuffer,
    pub(crate) stream_queue_buffer: unsafe extern "C" fn(*mut c_void, *mut PwBuffer) -> c_int,
}

impl StreamApi {
    pub(crate) fn load(lib: &Library) -> Option<Self> {
        Some(Self {
            init: symbol!(lib, c"pw_init", unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char))?,
            deinit: symbol!(lib, c"pw_deinit", unsafe extern "C" fn())?,
            main_loop_new: symbol!(
                lib,
                c"pw_main_loop_new",
                unsafe extern "C" fn(*const Dict) -> *mut c_void
            )?,
            main_loop_get_loop: symbol!(
                lib,
                c"pw_main_loop_get_loop",
                unsafe extern "C" fn(*mut c_void) -> *mut PwLoop
            )?,
            main_loop_destroy: symbol!(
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
                unsafe extern "C" fn(*mut PwLoop, *mut c_void, usize) -> *mut c_void
            )?,
            ctx_destroy: symbol!(
                lib,
                c"pw_context_destroy",
                unsafe extern "C" fn(*mut c_void)
            )?,
            ctx_connect: symbol!(
                lib,
                c"pw_context_connect",
                unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void
            )?,
            core_disconnect: symbol!(
                lib,
                c"pw_core_disconnect",
                unsafe extern "C" fn(*mut c_void) -> c_int
            )?,
            stream_new: symbol!(
                lib,
                c"pw_stream_new",
                unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void) -> *mut c_void
            )?,
            stream_add_listener: symbol!(
                lib,
                c"pw_stream_add_listener",
                unsafe extern "C" fn(*mut c_void, *mut c_void, *const PwStreamEvents, *mut c_void)
            )?,
            stream_connect: symbol!(
                lib,
                c"pw_stream_connect",
                unsafe extern "C" fn(
                    *mut c_void,
                    c_int,
                    u32,
                    u32,
                    *const *const c_void,
                    u32,
                ) -> c_int
            )?,
            stream_get_node_id: symbol!(
                lib,
                c"pw_stream_get_node_id",
                unsafe extern "C" fn(*mut c_void) -> u32
            )?,
            stream_disconnect: symbol!(
                lib,
                c"pw_stream_disconnect",
                unsafe extern "C" fn(*mut c_void) -> c_int
            )?,
            stream_destroy: symbol!(
                lib,
                c"pw_stream_destroy",
                unsafe extern "C" fn(*mut c_void)
            )?,
            stream_dequeue_buffer: symbol!(
                lib,
                c"pw_stream_dequeue_buffer",
                unsafe extern "C" fn(*mut c_void) -> *mut PwBuffer
            )?,
            stream_queue_buffer: symbol!(
                lib,
                c"pw_stream_queue_buffer",
                unsafe extern "C" fn(*mut c_void, *mut PwBuffer) -> c_int
            )?,
        })
    }
}

/// Opaque storage for `struct spa_hook` (40 bytes on 64-bit Linux; allocate 64 bytes aligned).
#[repr(C, align(8))]
pub(crate) struct SpaHookStorage([u8; 64]);

impl SpaHookStorage {
    pub(crate) const fn zeroed() -> Self {
        Self([0u8; 64])
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn linux_64_bit_pipewire_stream_and_loop_abi_layout() {
        assert_eq!(size_of::<PwStreamEvents>(), 96);
        assert_eq!(offset_of!(PwStreamEvents, state_changed), 16);
        assert_eq!(offset_of!(PwStreamEvents, param_changed), 40);
        assert_eq!(offset_of!(PwStreamEvents, process), 64);
        assert_eq!(offset_of!(PwStreamEvents, drained), 72);

        assert_eq!(size_of::<PwBuffer>(), 40);
        assert_eq!(offset_of!(PwBuffer, buffer), 0);
        assert_eq!(offset_of!(PwBuffer, size), 16);
        assert_eq!(offset_of!(PwBuffer, requested), 24);

        assert_eq!(size_of::<SpaBuffer>(), 24);
        assert_eq!(offset_of!(SpaBuffer, n_metas), 0);
        assert_eq!(offset_of!(SpaBuffer, n_datas), 4);
        assert_eq!(offset_of!(SpaBuffer, metas), 8);
        assert_eq!(offset_of!(SpaBuffer, datas), 16);

        assert_eq!(size_of::<SpaData>(), 40);
        assert_eq!(offset_of!(SpaData, fd), 8);
        assert_eq!(offset_of!(SpaData, maxsize), 20);
        assert_eq!(offset_of!(SpaData, data), 24);
        assert_eq!(offset_of!(SpaData, chunk), 32);

        assert_eq!(size_of::<SpaChunk>(), 16);
        assert_eq!(offset_of!(SpaChunk, stride), 8);
        assert_eq!(offset_of!(SpaChunk, flags), 12);

        assert_eq!(size_of::<PwLoop>(), 40);
        assert_eq!(offset_of!(PwLoop, control), 16);
        assert_eq!(size_of::<SpaInterface>(), 32);
        assert_eq!(offset_of!(SpaInterface, cb), 16);
        assert_eq!(offset_of!(SpaLoopControlMethods, enter), 24);
        assert_eq!(offset_of!(SpaLoopControlMethods, leave), 32);
        assert_eq!(offset_of!(SpaLoopControlMethods, iterate), 40);
    }

    #[test]
    fn stereo_f32_pod_matches_canonical_spa_format_and_roundtrips() {
        let pod = StereoF32Pod::new();
        assert_eq!(size_of::<StereoF32Pod>(), 168);
        let expected_words: [u32; 42] = [
            0x000000a0, 0x0000000f, 0x00040003, 0x00000003, 0x00000001, 0x00000000, 0x00000004,
            0x00000003, 0x00000001, 0x00000000, 0x00000002, 0x00000000, 0x00000004, 0x00000003,
            0x00000001, 0x00000000, 0x00010001, 0x00000000, 0x00000004, 0x00000003, 0x0000011b,
            0x00000000, 0x00010003, 0x00000000, 0x00000004, 0x00000004, 0x0000bb80, 0x00000000,
            0x00010004, 0x00000000, 0x00000004, 0x00000004, 0x00000002, 0x00000000, 0x00010005,
            0x00000000, 0x00000010, 0x0000000d, 0x00000004, 0x00000003, 0x00000003, 0x00000004,
        ];
        assert_eq!(pod.words, expected_words);
        // SAFETY: pod is initialized and readable as 168 bytes.
        let parsed = unsafe { parse_audio_format_pod(pod.as_ptr()) }.expect("valid format pod");
        assert!(parsed.is_expected_stereo_f32_48k());
    }

    #[test]
    fn parses_pipewire_fixated_choice_none_format_pod_and_rejects_unfixated_choices() {
        // Matches real PipeWire 1.6.8 SPA_PARAM_Format pods where scalar fields are wrapped
        // in SPA_TYPE_Choice with SPA_CHOICE_None (0).
        let words: [u32; 66] = [
            256,
            SPA_TYPE_OBJECT,
            SPA_TYPE_OBJECT_FORMAT,
            SPA_PARAM_ENUM_FORMAT,
            SPA_FORMAT_MEDIA_TYPE,
            0,
            20,
            SPA_TYPE_CHOICE,
            SPA_CHOICE_NONE,
            0,
            4,
            SPA_TYPE_ID,
            SPA_MEDIA_TYPE_AUDIO,
            0,
            SPA_FORMAT_MEDIA_SUBTYPE,
            0,
            20,
            SPA_TYPE_CHOICE,
            SPA_CHOICE_NONE,
            0,
            4,
            SPA_TYPE_ID,
            SPA_MEDIA_SUBTYPE_RAW,
            0,
            SPA_FORMAT_AUDIO_FORMAT,
            0,
            20,
            SPA_TYPE_CHOICE,
            SPA_CHOICE_NONE,
            0,
            4,
            SPA_TYPE_ID,
            SPA_AUDIO_FORMAT_F32_LE,
            0,
            SPA_FORMAT_AUDIO_RATE,
            0,
            20,
            SPA_TYPE_CHOICE,
            SPA_CHOICE_NONE,
            0,
            4,
            SPA_TYPE_INT,
            FRAME_RATE,
            0,
            SPA_FORMAT_AUDIO_CHANNELS,
            0,
            20,
            SPA_TYPE_CHOICE,
            SPA_CHOICE_NONE,
            0,
            4,
            SPA_TYPE_INT,
            CHANNELS,
            0,
            SPA_FORMAT_AUDIO_POSITION,
            0,
            16,
            SPA_TYPE_ARRAY,
            4,
            SPA_TYPE_ID,
            SPA_AUDIO_CHANNEL_FL,
            SPA_AUDIO_CHANNEL_FR,
            0,
            0,
            0,
            0,
        ];
        // Actual byte length of the 62 populated u32 words = 248 (body = 240).
        let mut fixated = words[..62].to_vec();
        fixated[0] = 240;
        let bytes: Vec<u8> = fixated.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let parsed = parse_audio_format_pod_bytes(&bytes).expect("fixated choice_none pod");
        assert!(parsed.is_expected_stereo_f32_48k());

        // Changing a choice_type from SPA_CHOICE_None (0) to SPA_CHOICE_Enum (3) must be refused.
        let mut unfixated = fixated;
        unfixated[8] = 3;
        let bad_bytes: Vec<u8> = unfixated.iter().flat_map(|w| w.to_ne_bytes()).collect();
        assert!(parse_audio_format_pod_bytes(&bad_bytes).is_none());
    }

    #[test]
    fn stream_flags_and_states_match_pipewire_1_6_8_abi() {
        assert_eq!(PW_STREAM_FLAG_AUTOCONNECT, 1 << 0);
        assert_eq!(PW_STREAM_FLAG_MAP_BUFFERS, 1 << 2);
        assert_eq!(PW_STREAM_FLAG_AUTOCONNECT & PW_STREAM_FLAG_MAP_BUFFERS, 0);
        assert_eq!(PW_STREAM_STATE_ERROR, -1);
        assert_eq!(PW_STREAM_STATE_PAUSED, 2);
        assert_eq!(PW_STREAM_STATE_STREAMING, 3);
    }
}
