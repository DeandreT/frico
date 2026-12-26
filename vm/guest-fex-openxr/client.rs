// SPDX-License-Identifier: MIT
//! Linux LP64 client linked only to the Khronos loader and GNU runtime.
#[allow(dead_code)]
#[path = "../../xr/controllers/src/abi.rs"]
mod abi;
use abi::*;
use std::{
    ffi::{c_char, c_void, CStr},
    fs,
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};

// Additional Khronos LP64 structures used by xrLocateViews.
#[repr(C)]
struct Locate {
    ty: u32,
    next: *const c_void,
    kind: u32,
    time: Time,
    space: Space,
}
#[repr(C)]
struct State {
    ty: u32,
    next: *mut c_void,
    flags: u64,
}
#[repr(C)]
struct View {
    ty: u32,
    next: *mut c_void,
    pose: Pose,
    fov: [f32; 4],
}
#[repr(C)]
struct Config {
    ty: u32,
    next: *mut c_void,
    width: u32,
    max_width: u32,
    height: u32,
    max_height: u32,
    samples: u32,
    max_samples: u32,
}
type Convert = unsafe extern "C" fn(Instance, *const Timespec, *mut Time) -> i32;
unsafe extern "C" {
    fn xrEnumerateInstanceExtensionProperties(
        layer: *const c_char,
        n: u32,
        count: *mut u32,
        out: *mut ExtensionProperties,
    ) -> i32;
    fn xrCreateInstance(info: *const InstanceCreateInfo, out: *mut Instance) -> i32;
    fn xrGetInstanceProperties(i: Instance, out: *mut InstanceProperties) -> i32;
    fn xrGetInstanceProcAddr(i: Instance, name: *const c_char, out: *mut Option<Convert>) -> i32;
    fn xrGetSystem(i: Instance, info: *const SystemGetInfo, out: *mut SystemId) -> i32;
    fn xrGetSystemProperties(i: Instance, id: SystemId, out: *mut SystemProperties) -> i32;
    fn xrEnumerateViewConfigurationViews(
        i: Instance,
        id: SystemId,
        kind: u32,
        n: u32,
        count: *mut u32,
        out: *mut Config,
    ) -> i32;
    fn xrCreateSession(i: Instance, info: *const SessionCreateInfo, out: *mut Session) -> i32;
    fn xrPollEvent(i: Instance, event: *mut EventDataBuffer) -> i32;
    fn xrBeginSession(s: Session, info: *const SessionBeginInfo) -> i32;
    fn xrCreateReferenceSpace(
        s: Session,
        info: *const ReferenceSpaceCreateInfo,
        out: *mut Space,
    ) -> i32;
    fn xrLocateViews(
        s: Session,
        info: *const Locate,
        state: *mut State,
        n: u32,
        count: *mut u32,
        out: *mut View,
    ) -> i32;
    fn xrLocateSpace(space: Space, base: Space, time: Time, out: *mut SpaceLocation) -> i32;
    fn xrRequestExitSession(s: Session) -> i32;
    fn xrEndSession(s: Session) -> i32;
    fn xrDestroySpace(space: Space) -> i32;
    fn xrDestroySession(s: Session) -> i32;
    fn xrDestroyInstance(i: Instance) -> i32;
    fn clock_gettime(clock: i32, out: *mut Timespec) -> i32;
}

fn ok(code: i32) {
    assert_eq!(code, SUCCESS);
}
fn valid(p: &Pose) {
    assert!((p.orientation.iter().map(|x| x * x).sum::<f32>() - 1.).abs() < 0.01);
    assert!(p.position.iter().all(|x| x.abs() < 100.));
}
unsafe fn wait(i: Instance, s: Session, wanted: u32) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let mut event = EventDataBuffer::default();
        match xrPollEvent(i, &mut event) {
            4 => thread::sleep(Duration::from_millis(30)), // XR_EVENT_UNAVAILABLE
            SUCCESS if event.ty == EVENT_SESSION_STATE_CHANGED => {
                let e = &*(&raw const event).cast::<EventDataSessionStateChanged>();
                assert_eq!(e.session, s);
                if e.state == wanted {
                    return;
                }
            }
            result => ok(result),
        }
    }
    panic!("session state {wanted}");
}

unsafe fn run() -> i32 {
    eprintln!("extensions");
    let mut extensions: [ExtensionProperties; 256] = std::array::from_fn(|_| Default::default());
    let mut count = 0;
    ok(xrEnumerateInstanceExtensionProperties(
        null(),
        256,
        &mut count,
        extensions.as_mut_ptr(),
    ));
    let names = [c"XR_MND_headless", c"XR_KHR_convert_timespec_time"];
    for name in names {
        assert!(extensions[..count as usize]
            .iter()
            .any(|e| CStr::from_bytes_until_nul(&e.name) == Ok(name)));
    }
    let enabled = names.map(CStr::as_ptr);
    let mut info = InstanceCreateInfo::default();
    info.application_info.application_name = c_name(b"frico-fex-headless");
    info.application_info.api_version = API_VERSION_1_0;
    info.enabled_extension_count = 2;
    info.enabled_extension_names = enabled.as_ptr();
    let mut i = null_mut();
    let result = xrCreateInstance(&info, &mut i);
    eprintln!("xrCreateInstance {result}");
    // Reserved only for XR_ERROR_RUNTIME_FAILURE following real enumeration.
    if result == -2 && i.is_null() {
        fs::write("/run/gfx/absent", b"enumerated XR_ERROR_RUNTIME_FAILURE").unwrap();
        return 42;
    }
    ok(result);
    assert!(!i.is_null());
    let mut props = InstanceProperties::default();
    ok(xrGetInstanceProperties(i, &mut props));
    let runtime = CStr::from_bytes_until_nul(&props.runtime_name)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(runtime.starts_with("Monado") && runtime.contains("v25.1.0"));
    assert_eq!(props.runtime_version, (25u64 << 48) | (1u64 << 32));
    eprintln!("Monado v25.1.0; system discovery");
    let mut id = 0;
    ok(xrGetSystem(
        i,
        &SystemGetInfo {
            form_factor: HEAD_MOUNTED_DISPLAY,
            ..Default::default()
        },
        &mut id,
    ));
    assert_ne!(id, 0);
    let mut system = SystemProperties::default();
    ok(xrGetSystemProperties(i, id, &mut system));
    assert_eq!(system.system_id, id);
    assert_eq!(
        CStr::from_bytes_until_nul(&system.system_name).unwrap(),
        c"Monado: Simulated HMD"
    );
    assert_eq!(system.tracking_properties.orientation_tracking, 1);
    assert_eq!(system.tracking_properties.position_tracking, 1);
    let mut configs = [const {
        Config {
            ty: 41,
            next: null_mut(),
            width: 0,
            height: 0,
            max_width: 0,
            max_height: 0,
            samples: 0,
            max_samples: 0,
        }
    }; 2];
    ok(xrEnumerateViewConfigurationViews(
        i,
        id,
        PRIMARY_STEREO,
        2,
        &mut count,
        configs.as_mut_ptr(),
    ));
    assert_eq!(count, 2);
    assert!(configs.iter().all(|c| c.width > 0 && c.height > 0));
    eprintln!("simulated HMD stereo; create headless session");
    let mut s = null_mut();
    ok(xrCreateSession(
        i,
        &SessionCreateInfo {
            system_id: id,
            ..Default::default()
        },
        &mut s,
    ));
    eprintln!("waiting for READY");
    wait(i, s, 2);
    ok(xrBeginSession(
        s,
        &SessionBeginInfo {
            view_configuration: PRIMARY_STEREO,
            ..Default::default()
        },
    ));
    eprintln!("session begun; locate spaces and views");
    let mut spaces = [null_mut(); 2];
    for (out, kind) in spaces.iter_mut().zip([LOCAL, 1]) {
        ok(xrCreateReferenceSpace(
            s,
            &ReferenceSpaceCreateInfo {
                reference_space_type: kind,
                pose: Pose::IDENTITY,
                ..Default::default()
            },
            out,
        ));
    }
    let [local, head] = spaces;
    let mut convert = None;
    ok(xrGetInstanceProcAddr(
        i,
        c"xrConvertTimespecTimeToTimeKHR".as_ptr(),
        &mut convert,
    ));
    let mut now = Timespec::default();
    ok(clock_gettime(1, &mut now));
    let mut time = 0;
    ok(convert.unwrap()(i, &now, &mut time));
    assert!(time > 0);
    let mut location = SpaceLocation::default();
    ok(xrLocateSpace(head, local, time, &mut location));
    assert_eq!(location.flags & 3, 3);
    valid(&location.pose);
    let mut views = [const {
        View {
            ty: 7,
            next: null_mut(),
            pose: Pose::IDENTITY,
            fov: [0.; 4],
        }
    }; 2];
    let mut state = State {
        ty: 11,
        next: null_mut(),
        flags: 0,
    };
    ok(xrLocateViews(
        s,
        &Locate {
            ty: 6,
            next: null(),
            kind: PRIMARY_STEREO,
            time,
            space: local,
        },
        &mut state,
        2,
        &mut count,
        views.as_mut_ptr(),
    ));
    assert_eq!(count, 2);
    assert_eq!(state.flags & 3, 3);
    for view in &views {
        valid(&view.pose);
        let [left, right, up, down] = view.fov;
        assert!(view.fov.iter().all(|v| v.is_finite()) && left < right && down < up);
    }
    let separation = views[0]
        .pose
        .position
        .iter()
        .zip(views[1].pose.position)
        .map(|(a, b)| (a - b).powi(2))
        .sum::<f32>()
        .sqrt();
    assert!(separation > 0. && separation < 0.25);
    // Keep the runtime, local IPC connection and shared mapping live for inspection.
    let receipt = format!(
        "{} {} {} {}",
        std::process::id(),
        count,
        time,
        (separation * 1_000_000.).round() as u32
    );
    fs::write("/run/gfx/pending", receipt).unwrap();
    fs::rename("/run/gfx/pending", "/run/gfx/located").unwrap();
    let end = Instant::now() + Duration::from_secs(15);
    while !std::path::Path::new("/run/gfx/ack").exists() {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(50));
    }
    eprintln!("request exit");
    ok(xrRequestExitSession(s));
    wait(i, s, 6);
    ok(xrEndSession(s));
    for space in spaces {
        ok(xrDestroySpace(space));
    }
    ok(xrDestroySession(s));
    ok(xrDestroyInstance(i));
    0
}

#[no_mangle]
pub extern "C" fn main() -> i32 {
    // SAFETY: the fixed Khronos LP64 ABI is used on one thread. All input
    // slices, extension strings and output records live through their calls.
    unsafe { run() }
}
