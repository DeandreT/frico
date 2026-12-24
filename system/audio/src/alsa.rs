// SPDX-License-Identifier: MIT
//! Exercise only the ALSA software null PCM and the pinned PICO 4 UCM files.

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use std::ptr;

use crate::abi::{Library, symbol};
use crate::refusal;

const FRAMES: usize = 1024;
const CHANNELS: c_uint = 2;
const RATE_HZ: c_uint = 48000;
const LATENCY_US: c_uint = 21333;
const PLAYBACK: c_int = 0;
const RW_INTERLEAVED: c_int = 3;
const S32_LE: c_int = 10;

pub(crate) fn probe() -> Result<(), u8> {
    let lib = Library::open(c"libasound.so.2")
        .ok_or_else(|| refusal(30, format_args!("dlopen libasound.so.2 failed")))?;
    probe_pcm(&lib)?;
    parse_ucm(&lib)
}

fn probe_pcm(lib: &Library) -> Result<(), u8> {
    let (Some(open), Some(set), Some(write), Some(close), Some(strerror)) = (
        symbol!(
            lib,
            c"snd_pcm_open",
            unsafe extern "C" fn(*mut *mut c_void, *const c_char, c_int, c_int) -> c_int
        ),
        symbol!(
            lib,
            c"snd_pcm_set_params",
            unsafe extern "C" fn(*mut c_void, c_int, c_int, c_uint, c_uint, c_int, c_uint) -> c_int
        ),
        symbol!(
            lib,
            c"snd_pcm_writei",
            unsafe extern "C" fn(*mut c_void, *const c_void, c_ulong) -> c_long
        ),
        symbol!(
            lib,
            c"snd_pcm_close",
            unsafe extern "C" fn(*mut c_void) -> c_int
        ),
        symbol!(
            lib,
            c"snd_strerror",
            unsafe extern "C" fn(c_int) -> *const c_char
        ),
    ) else {
        return Err(refusal(30, format_args!("missing libasound PCM symbols")));
    };
    let mut pcm = ptr::null_mut();
    // SAFETY: functions are the pinned libasound ABI. Only the built-in software
    // "null" PCM is selected; its handle is used only after a successful open.
    let rc = unsafe { open(&mut pcm, c"null".as_ptr(), PLAYBACK, 0) };
    if rc < 0 || pcm.is_null() {
        // SAFETY: snd_strerror returns a provider-owned, path-independent error
        // string for the numeric status of the null PCM operation.
        let detail = unsafe { crate::abi::string(strerror(rc)) }.unwrap_or(c"unknown");
        return Err(refusal(
            31,
            format_args!("snd_pcm_open(null) failed: {}", detail.to_string_lossy()),
        ));
    }
    // SAFETY: pcm is a live ALSA handle; the parameters are defined ALSA values.
    let rc = unsafe {
        set(
            pcm,
            S32_LE,
            RW_INTERLEAVED,
            CHANNELS,
            RATE_HZ,
            1,
            LATENCY_US,
        )
    };
    if rc < 0 {
        // SAFETY: the handle remains live after a failed parameter update.
        unsafe { close(pcm) };
        let detail = unsafe { crate::abi::string(strerror(rc)) }.unwrap_or(c"unknown");
        return Err(refusal(
            32,
            format_args!(
                "snd_pcm_set_params(S32_LE/48kHz/2ch) failed: {}",
                detail.to_string_lossy()
            ),
        ));
    }

    // This zeroed buffer is consumed only by the null PCM, with no audio output.
    let silence = [0_i32; FRAMES * CHANNELS as usize];
    // SAFETY: the buffer spans FRAMES of interleaved S32_LE for both channels.
    let written = unsafe {
        let written = write(pcm, silence.as_ptr().cast(), FRAMES as c_ulong);
        close(pcm);
        written
    };
    if written != FRAMES as c_long {
        return Err(refusal(
            33,
            format_args!("snd_pcm_writei expected {FRAMES}, got {written}"),
        ));
    }
    println!("alsa_null_silence_frames={written}");
    Ok(())
}

fn parse_ucm(lib: &Library) -> Result<(), u8> {
    let (Some(open), Some(close), Some(top), Some(load), Some(delete)) = (
        symbol!(
            lib,
            c"snd_input_stdio_open",
            unsafe extern "C" fn(*mut *mut c_void, *const c_char, *const c_char) -> c_int
        ),
        symbol!(
            lib,
            c"snd_input_close",
            unsafe extern "C" fn(*mut c_void) -> c_int
        ),
        symbol!(
            lib,
            c"snd_config_top",
            unsafe extern "C" fn(*mut *mut c_void) -> c_int
        ),
        symbol!(
            lib,
            c"snd_config_load",
            unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int
        ),
        symbol!(
            lib,
            c"snd_config_delete",
            unsafe extern "C" fn(*mut c_void) -> c_int
        ),
    ) else {
        return Err(refusal(
            34,
            format_args!("missing libasound config parser symbols"),
        ));
    };
    for (file, label) in [
        (
            c"/usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
            "PICO4.conf",
        ),
        (
            c"/usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
            "PICO4-HiFi.conf",
        ),
    ] {
        let mut input = ptr::null_mut();
        let mut config = ptr::null_mut();
        // SAFETY: the path and read-only mode are static C strings.
        let rc = unsafe { open(&mut input, file.as_ptr(), c"r".as_ptr()) };
        if rc < 0 || input.is_null() {
            return Err(refusal(35, format_args!("open {label} failed: {rc}")));
        }
        // SAFETY: config is a live out-parameter. Only successful allocations
        // are passed to the parser or freed.
        let rc = unsafe { top(&mut config) };
        if rc < 0 || config.is_null() {
            unsafe { close(input) };
            return Err(refusal(36, format_args!("snd_config_top failed: {rc}")));
        }
        // SAFETY: both handles are live and are released after parsing.
        let rc = unsafe {
            let rc = load(config, input);
            close(input);
            delete(config);
            rc
        };
        if rc < 0 {
            return Err(refusal(
                36,
                format_args!("snd_config_load({label}) failed: {rc}"),
            ));
        }
    }
    println!("alsa_ucm2_pico4_parsed=ok");
    Ok(())
}
