// SPDX-License-Identifier: MIT
//! Public android/sensor.h and android/looper.h, Android API 29.
use crate::timing::Stats;
use std::ffi::c_void;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

const ACCEL: i32 = 1;
const GYRO: i32 = 4;
const READY: i32 = 1;
const WINDOW: Duration = Duration::from_secs(2);

// ARM64 ASensorEvent, with just the three vector components exposed.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Event {
    version: i32,
    sensor: i32,
    kind: i32,
    reserved: i32,
    timestamp: i64,
    xyz: [f32; 3],
    tail: [u32; 17],
}

const _: () = assert!(size_of::<Event>() == 104);
type Handle = *mut c_void;
type Sensor = *const c_void;

#[link(name = "android")]
unsafe extern "C" {
    fn ASensorManager_getInstance() -> Handle;
    fn ASensorManager_getDefaultSensor(manager: Handle, kind: i32) -> Sensor;
    fn ALooper_prepare(opts: i32) -> Handle;
    fn ALooper_pollOnce(ms: i32, fd: *mut i32, events: *mut i32, data: *mut Handle) -> i32;
    fn ASensorManager_createEventQueue(
        manager: Handle,
        looper: Handle,
        ident: i32,
        callback: Option<unsafe extern "C" fn(i32, i32, Handle) -> i32>,
        data: Handle,
    ) -> Handle;
    fn ASensorEventQueue_registerSensor(
        queue: Handle,
        sensor: Sensor,
        period_us: i32,
        latency_us: i64,
    ) -> i32;
    fn ASensorEventQueue_getEvents(queue: Handle, events: *mut Event, count: usize) -> isize;
    fn ASensorEventQueue_disableSensor(queue: Handle, sensor: Sensor) -> i32;
    fn ASensorManager_destroyEventQueue(manager: Handle, queue: Handle) -> i32;
}

pub fn sample(stats: &mut Stats) -> Result<(), &'static str> {
    // The shell executable has no app package. Use the public caller-default
    // manager without supplying another package's identity.
    let manager = unsafe { ASensorManager_getInstance() };
    if manager.is_null() {
        return Err("manager");
    }
    let mut sensors = [std::ptr::null(); 2];
    for (index, (kind, stage)) in [(ACCEL, "accel"), (GYRO, "gyro")].into_iter().enumerate() {
        sensors[index] = unsafe { ASensorManager_getDefaultSensor(manager, kind) };
        if sensors[index].is_null() {
            return Err(stage);
        }
    }
    let looper = unsafe { ALooper_prepare(1) }; // ALOOPER_PREPARE_ALLOW_NON_CALLBACKS
    if looper.is_null() {
        return Err("looper");
    }
    let queue =
        unsafe { ASensorManager_createEventQueue(manager, looper, READY, None, null_mut()) };
    if queue.is_null() {
        return Err("queue");
    }
    // One queue on the calling thread. Release every successful subscription
    // even on partial registration, no events, or a read error.
    let mut enabled = 0;
    let result = (|| {
        for sensor in sensors {
            if unsafe { ASensorEventQueue_registerSensor(queue, sensor, 5000, 0) } < 0 {
                return Err(["register_accel", "register_gyro"][enabled]);
            }
            enabled += 1;
        }
        collect(queue, stats)
    })();
    let mut clean = true;
    for &sensor in &sensors[..enabled] {
        clean &= unsafe { ASensorEventQueue_disableSensor(queue, sensor) } >= 0;
    }
    clean &= unsafe { ASensorManager_destroyEventQueue(manager, queue) } >= 0;
    result.and(if clean { Ok(()) } else { Err("cleanup") })
}

fn collect(queue: Handle, stats: &mut Stats) -> Result<(), &'static str> {
    let start = Instant::now();
    let mut last = start;
    let mut batch = [Event::default(); 64];
    while start.elapsed() < WINDOW {
        let ready = unsafe { ALooper_pollOnce(50, null_mut(), null_mut(), null_mut()) };
        let now = Instant::now();
        stats.max_silence = stats.max_silence.max(now.duration_since(last));
        if stats.max_silence > Duration::from_secs(1) {
            return Err("silence");
        }
        match ready {
            -1 | -3 => continue, // wake or timeout
            READY => (),
            _ => return Err("poll"),
        }
        loop {
            // The NDK writes at most batch.len() events into aligned storage.
            let n = unsafe { ASensorEventQueue_getEvents(queue, batch.as_mut_ptr(), batch.len()) };
            if n == 0 || n == -11 {
                // empty / -EAGAIN
                break;
            }
            let events = batch.get(..n as usize).ok_or("read")?;
            for event in events {
                if matches!(event.kind, ACCEL | GYRO) {
                    if event.version != size_of::<Event>() as i32 {
                        return Err("event_layout");
                    }
                    last = Instant::now();
                    stats.event(event.kind == GYRO, event.timestamp, event.xyz);
                }
            }
            if start.elapsed() >= WINDOW {
                break;
            }
        }
    }
    if stats.accel.count == 0 || stats.gyro.count == 0 {
        return Err("missing_stream");
    }
    Ok(())
}
