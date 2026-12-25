// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::ffi::{c_char, c_void};
use std::sync::Mutex;

pub(crate) const DEVICES: [&str; 3] = [
    "Simulated HMD",
    "WinMR Left Controller (Simulated)",
    "WinMR Right Controller (Simulated)",
];

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Pose {
    offset: f64,
    position: [f64; 3],
    rotation: [f64; 4],
    valid: bool,
    connected: bool,
    running: bool,
}

impl Pose {
    pub(crate) fn sane(self) -> bool {
        self.valid
            && self.connected
            && self.running
            && self.offset.is_finite()
            && self.position.into_iter().all(|v| v.is_finite())
            && (self.rotation.into_iter().map(|v| v * v).sum::<f64>() - 1.0).abs() < 0.002
    }

    pub(crate) fn moved_from(self, first: Self) -> bool {
        self.position
            .into_iter()
            .zip(first.position)
            .any(|(a, b)| (a - b).abs() > 0.000_01)
    }
}

#[derive(Default)]
pub(crate) struct Events {
    pub(crate) devices: [usize; 3],
    pub(crate) active: [bool; 3],
    pub(crate) activated: [bool; 3],
    pub(crate) deactivated: [bool; 3],
    pub(crate) properties: [usize; 3],
    pub(crate) poses: [usize; 3],
    pub(crate) moved: bool,
    pub(crate) eye_transform: bool,
    pub(crate) input_requested: bool,
    pub(crate) input_updates: usize,
    pub(crate) accepting_devices: bool,
    pub(crate) in_frame: bool,
    pub(crate) polls: usize,
    pub(crate) error: Option<&'static str>,
    pub(crate) logs: Vec<String>,
    first_pose: Option<Pose>,
    input_owners: Vec<usize>,
}

impl Events {
    pub(crate) fn input_component_count(&self) -> usize {
        self.input_owners.len()
    }

    fn register(&mut self, serial: &[u8], kind: i32, pointer: usize) -> bool {
        let index = DEVICES.iter().position(|id| id.as_bytes() == serial);
        if let Some(index) = index
            && kind == if index == 0 { 1 } else { 2 }
            && self.accepting_devices
            && pointer != 0
            && self.devices[index] == 0
            && !self.devices.contains(&pointer)
        {
            self.devices[index] = pointer;
            return true;
        }
        self.reject("unexpected or duplicate device registration");
        false
    }

    fn pose(&mut self, index: usize, pose: Option<Pose>) {
        if self.active.get(index) != Some(&true) {
            self.reject("pose from an inactive or unknown device");
            return;
        }
        let Some(pose) = pose else {
            self.reject("unexpected OpenVR pose ABI size");
            return;
        };
        if index == 0 {
            if !pose.sane() {
                self.reject("invalid simulated HMD pose");
                return;
            }
            let first = *self.first_pose.get_or_insert(pose);
            self.moved |= pose.moved_from(first);
        }
        self.poses[index] = self.poses[index].saturating_add(1);
    }

    fn owner(&mut self, container: u64) -> Option<usize> {
        let owner = container
            .checked_sub(1)
            .and_then(|index| usize::try_from(index).ok());
        if owner.and_then(|index| self.active.get(index)) == Some(&true) {
            return owner;
        }
        self.reject("property or input callback has no active owner");
        None
    }

    fn create_input(&mut self, container: u64) -> u64 {
        if let Some(index) = self.owner(container)
            && self.input_owners.len() < 128
        {
            self.input_owners.push(index);
            return self.input_owners.len() as u64;
        }
        self.reject("invalid or excessive input component creation");
        0
    }

    fn update_input(&mut self, handle: u64) -> bool {
        let owner = handle
            .checked_sub(1)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| self.input_owners.get(index));
        if owner.is_some_and(|&index| self.active[index]) {
            self.input_updates = self.input_updates.saturating_add(1);
            return true;
        }
        self.reject("input update has no active component owner");
        false
    }

    fn reject(&mut self, reason: &'static str) {
        self.error.get_or_insert(reason);
    }
}

fn with_events<T>(state: *const c_void, callback: impl FnOnce(&mut Events) -> T) -> T {
    // SAFETY: the context owns a borrow of this pinned-in-place mutex until teardown.
    let mutex = unsafe { &*state.cast::<Mutex<Events>>() };
    callback(&mut mutex.lock().unwrap())
}

fn with_text<T>(text: *const c_char, limit: usize, callback: impl FnOnce(&[u8]) -> T) -> T {
    if text.is_null() {
        return callback(&[]);
    }
    // SAFETY: the OpenVR callback provides a readable C string valid during this call.
    let length = unsafe { libc::strnlen(text, limit) };
    callback(unsafe { std::slice::from_raw_parts(text.cast(), length) })
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_registered(
    state: *const c_void,
    serial: *const c_char,
    kind: i32,
    device: *mut c_void,
) -> bool {
    with_text(serial, 100, |serial| {
        with_events(state, |events| {
            events.register(serial, kind, device as usize)
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_pose(state: *const c_void, index: u32, pose: *const Pose) {
    // SAFETY: the ABI shim provides either a valid view for this call or null for a bad size.
    with_events(state, |events| {
        events.pose(index as usize, unsafe { pose.as_ref().copied() })
    });
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_eye_transform(state: *const c_void, index: u32) {
    with_events(state, |events| {
        if index == 0 && events.active[0] {
            events.eye_transform = true;
        } else {
            events.reject("eye transform from an inactive or non-HMD device");
        }
    });
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_poll(state: *const c_void, correct_size: bool) {
    with_events(state, |events| {
        if events.in_frame && correct_size {
            events.polls = events.polls.saturating_add(1);
        } else {
            events.reject("unexpected RunFrame event poll");
        }
    });
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_log(state: *const c_void, text: *const c_char) {
    with_text(text, 240, |line| {
        with_events(state, |events| {
            const PREFIXES: [&[u8]; 6] = [
                b"Failed to create",
                b"Didn't get a HMD",
                b"Selected HMD ",
                b"Starting HMD pose",
                b"Stopping HMD pose",
                b"Deactivate",
            ];
            if events.logs.len() < 12 && PREFIXES.iter().any(|prefix| line.starts_with(prefix)) {
                events
                    .logs
                    .push(String::from_utf8_lossy(line).trim().to_owned());
            }
        })
    });
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_container(state: *const c_void, index: u32) -> u64 {
    with_events(state, |events| {
        let container = u64::from(index) + 1;
        events.owner(container).map_or(0, |_| container)
    })
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_property(state: *const c_void, container: u64) -> bool {
    with_events(state, |events| {
        if let Some(index) = events.owner(container) {
            events.properties[index] = events.properties[index].saturating_add(1);
            return true;
        }
        false
    })
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_input_requested(state: *const c_void) {
    with_events(state, |events| events.input_requested = true);
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_input_create(state: *const c_void, container: u64) -> u64 {
    with_events(state, |events| events.create_input(container))
}

#[unsafe(no_mangle)]
extern "C" fn frico_lifecycle_input_update(state: *const c_void, handle: u64) -> bool {
    with_events(state, |events| events.update_input(handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pose() -> Pose {
        Pose {
            offset: 0.0,
            position: [0.0; 3],
            rotation: [1.0, 0.0, 0.0, 0.0],
            valid: true,
            connected: true,
            running: true,
        }
    }

    #[test]
    fn identities_cannot_alias_one_device() {
        let mut events = Events {
            accepting_devices: true,
            ..Events::default()
        };
        assert!(events.register(DEVICES[0].as_bytes(), 1, 1));
        assert!(!events.register(DEVICES[1].as_bytes(), 2, 1));
        assert_eq!(events.devices, [1, 0, 0]);
        assert!(events.error.is_some());
    }

    #[test]
    fn pose_needs_an_active_owner_and_correct_size() {
        let mut events = Events::default();
        events.pose(0, Some(pose()));
        assert_eq!(
            events.error,
            Some("pose from an inactive or unknown device")
        );
        events.error = None;
        events.active[0] = true;
        events.pose(0, None);
        assert_eq!(events.error, Some("unexpected OpenVR pose ABI size"));
        assert_eq!(events.poses[0], 0);
    }

    #[test]
    fn hmd_pose_requires_finite_normalized_tracking_and_actual_motion() {
        let mut events = Events {
            active: [true, false, false],
            ..Events::default()
        };
        let stationary = pose();
        events.pose(0, Some(stationary));
        events.pose(0, Some(stationary));
        assert!(!events.moved);
        events.pose(
            0,
            Some(Pose {
                position: [0.01, 0.0, 0.0],
                ..stationary
            }),
        );
        assert!(events.moved);
        for invalid in [
            Pose {
                rotation: [0.0; 4],
                ..stationary
            },
            Pose {
                position: [f64::NAN, 0.0, 0.0],
                ..stationary
            },
            Pose {
                connected: false,
                ..stationary
            },
            Pose {
                valid: false,
                ..stationary
            },
        ] {
            assert!(!invalid.sane());
        }
        assert_eq!(events.poses[0], 3);
    }

    #[test]
    fn input_components_require_active_owner_and_track_updates() {
        let mut events = Events::default();
        assert_eq!(events.create_input(2), 0);
        assert_eq!(
            events.error,
            Some("property or input callback has no active owner")
        );
        events.error = None;
        events.active[1] = true;
        let handle = events.create_input(2);
        assert_eq!(handle, 1);
        assert_eq!(events.input_component_count(), 1);
        assert!(events.update_input(handle));
        assert_eq!(events.input_updates, 1);
        assert!(!events.update_input(99));
        assert_eq!(
            events.error,
            Some("input update has no active component owner")
        );
    }

    #[test]
    fn post_deactivation_callbacks_are_rejected() {
        let mut events = Events {
            active: [true, true, false],
            ..Events::default()
        };
        let handle = events.create_input(2);
        assert_eq!(handle, 1);
        events.active[0] = false;
        events.active[1] = false;
        events.pose(0, Some(pose()));
        assert_eq!(
            events.error,
            Some("pose from an inactive or unknown device")
        );
        events.error = None;
        assert!(!events.update_input(handle));
        assert_eq!(
            events.error,
            Some("input update has no active component owner")
        );
    }
}
