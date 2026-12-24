// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Linux loader and OpenXR ABI calls. Handles come from a single loader,
//! stay on the calling thread, and are destroyed before it is unloaded.

use crate::abi::*;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr;

pub const HEADLESS: &CStr = c"XR_MND_headless";
pub const TIMESPEC_TIME: &CStr = c"XR_KHR_convert_timespec_time";
pub const BD_CONTROLLER: &CStr = c"XR_BD_controller_interaction";

type VoidFn = unsafe extern "C" fn();
type GetInstanceProcAddr =
    unsafe extern "C" fn(Instance, *const c_char, *mut Option<VoidFn>) -> ResultCode;
type DestroyInstance = unsafe extern "C" fn(Instance) -> ResultCode;
type DestroySession = unsafe extern "C" fn(Session) -> ResultCode;
type DestroySpace = unsafe extern "C" fn(Space) -> ResultCode;
type DestroyActionSet = unsafe extern "C" fn(ActionSet) -> ResultCode;
type EndSession = unsafe extern "C" fn(Session) -> ResultCode;
type RequestExitSession = unsafe extern "C" fn(Session) -> ResultCode;
type PollEvent = unsafe extern "C" fn(Instance, *mut EventDataBuffer) -> ResultCode;
type ConvertTime = unsafe extern "C" fn(Instance, *const Timespec, *mut Time) -> ResultCode;
type EnumerateExtensions =
    unsafe extern "C" fn(*const c_char, u32, *mut u32, *mut ExtensionProperties) -> ResultCode;
type CreateInstance = unsafe extern "C" fn(*const InstanceCreateInfo, *mut Instance) -> ResultCode;
type GetInstanceProperties = unsafe extern "C" fn(Instance, *mut InstanceProperties) -> ResultCode;

#[link(name = "dl")]
unsafe extern "C" {
    fn dlopen(file: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn clock_gettime(clock: c_int, time: *mut Timespec) -> c_int;
}

struct Library(*mut c_void);

impl Library {
    fn open(path: &CStr) -> Option<Self> {
        const RTLD_NOW_LOCAL: c_int = 2; // RTLD_NOW | RTLD_LOCAL on Linux
        // SAFETY: path is NUL-terminated and lives through dlopen.
        let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW_LOCAL) };
        (!handle.is_null()).then(|| Self(handle))
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: Owns the non-null dlopen handle.
        unsafe { dlclose(self.0) };
    }
}

pub struct Loader {
    gipa: GetInstanceProcAddr,
    _library: Library,
}

// Each invocation pairs a Khronos procedure name with its exact C signature.
// Do not use an untyped pointer or extrapolate a signature from the result.
macro_rules! resolve {
    ($loader:expr, $instance:expr, $name:literal, $ty:ty) => {
        $loader.resolve($instance, $name).map(|address| {
            // SAFETY: A successful GIPA query for this name returns the
            // corresponding typed function, retained by the owning loader.
            unsafe { std::mem::transmute::<VoidFn, $ty>(address) }
        })
    };
}

impl Loader {
    pub fn open(path: Option<&CStr>) -> Result<Self, &'static str> {
        let library = match path.filter(|path| !path.is_empty()) {
            Some(path) => Library::open(path),
            None => Library::open(c"libopenxr_loader.so.1")
                .or_else(|| Library::open(c"libopenxr_loader.so")),
        }
        .ok_or("dlopen_openxr_loader_failed")?;
        // SAFETY: The handle is live and the name is NUL-terminated.
        let symbol = unsafe { dlsym(library.0, c"xrGetInstanceProcAddr".as_ptr()) };
        if symbol.is_null() {
            return Err("dlsym_xrGetInstanceProcAddr_failed");
        }
        // SAFETY: This is the loader's standard export with precisely this signature.
        let gipa = unsafe { std::mem::transmute::<*mut c_void, GetInstanceProcAddr>(symbol) };
        Ok(Self {
            gipa,
            _library: library,
        })
    }

    fn resolve(&self, instance: Instance, name: &CStr) -> Option<VoidFn> {
        let mut address = None;
        // SAFETY: GIPA accepts NULL for global commands; `name` and `address`
        // are valid for the duration of the call.
        let result = unsafe { (self.gipa)(instance, name.as_ptr(), &mut address) };
        if result >= SUCCESS { address } else { None }
    }

    pub fn extension_enumerator(&self) -> Option<ExtensionEnumerator<'_>> {
        resolve!(
            self,
            ptr::null_mut(),
            c"xrEnumerateInstanceExtensionProperties",
            EnumerateExtensions
        )
        .map(|call| ExtensionEnumerator {
            call,
            _loader: self,
        })
    }

    pub fn instance_factory(&self) -> Option<InstanceFactory<'_>> {
        resolve!(self, ptr::null_mut(), c"xrCreateInstance", CreateInstance)
            .map(|call| InstanceFactory { call, loader: self })
    }
}

pub struct ExtensionEnumerator<'a> {
    call: EnumerateExtensions,
    _loader: &'a Loader,
}

impl ExtensionEnumerator<'_> {
    pub fn count(&self) -> (ResultCode, u32) {
        let mut count = 0;
        // SAFETY: Capacity zero requests just the count, with no layer or output array.
        let result = unsafe { (self.call)(ptr::null(), 0, &mut count, ptr::null_mut()) };
        (result, count)
    }

    pub fn read(&self, output: &mut [ExtensionProperties]) -> (ResultCode, u32) {
        let mut written = 0;
        // SAFETY: The output records are initialized and capacity matches the slice.
        let result = unsafe {
            (self.call)(
                ptr::null(),
                output.len() as u32,
                &mut written,
                output.as_mut_ptr(),
            )
        };
        (result, written)
    }
}

pub struct InstanceFactory<'a> {
    call: CreateInstance,
    loader: &'a Loader,
}

impl<'a> InstanceFactory<'a> {
    pub fn create(&self, extensions: &[&CStr]) -> (ResultCode, Option<Runtime<'a>>) {
        let extensions: Vec<_> = extensions.iter().map(|name| name.as_ptr()).collect();
        let info = InstanceCreateInfo {
            application_info: ApplicationInfo {
                application_name: c_name(b"frico-xr-controller-actions"),
                application_version: 0,
                engine_name: c_name(b"frico"),
                engine_version: 0,
                api_version: API_VERSION_1_0,
            },
            enabled_extension_count: extensions.len() as u32,
            enabled_extension_names: extensions.as_ptr(),
            ..InstanceCreateInfo::default()
        };
        let mut instance = ptr::null_mut();
        // SAFETY: The initialized create info, C strings, and output outlive the call.
        let result = unsafe { (self.call)(&info, &mut instance) };
        let runtime = (result >= SUCCESS).then(|| Runtime::new(self.loader, instance));
        (result, runtime)
    }
}

pub struct Runtime<'a> {
    loader: &'a Loader,
    instance: Instance,
    destroy_instance: Option<DestroyInstance>,
    destroy_session: Option<DestroySession>,
    destroy_space: Option<DestroySpace>,
    destroy_action_set: Option<DestroyActionSet>,
    request_exit: Option<RequestExitSession>,
    end_session: Option<EndSession>,
}

impl<'a> Runtime<'a> {
    fn new(loader: &'a Loader, instance: Instance) -> Self {
        Self {
            loader,
            instance,
            destroy_instance: resolve!(loader, instance, c"xrDestroyInstance", DestroyInstance),
            destroy_session: resolve!(loader, instance, c"xrDestroySession", DestroySession),
            destroy_space: resolve!(loader, instance, c"xrDestroySpace", DestroySpace),
            destroy_action_set: resolve!(loader, instance, c"xrDestroyActionSet", DestroyActionSet),
            request_exit: resolve!(
                loader,
                instance,
                c"xrRequestExitSession",
                RequestExitSession
            ),
            end_session: resolve!(loader, instance, c"xrEndSession", EndSession),
        }
    }

    pub fn properties(&self) -> Option<InstanceProperties> {
        let call = resolve!(
            self.loader,
            self.instance,
            c"xrGetInstanceProperties",
            GetInstanceProperties
        )?;
        let mut output = InstanceProperties::default();
        // SAFETY: The output is initialized and the instance belongs to this runtime.
        (unsafe { call(self.instance, &mut output) } >= SUCCESS).then_some(output)
    }

    pub fn actions(&self, timespec_advertised: bool) -> Option<ActionApi<'_>> {
        ActionApi::new(self, timespec_advertised)
    }

    pub fn destroy_session(&self, session: Session) {
        if let Some(call) = self.destroy_session.filter(|_| !session.is_null()) {
            // SAFETY: The caller passes its live session once during cleanup.
            unsafe { call(session) };
        }
    }

    pub fn destroy_space(&self, space: Space) {
        if let Some(call) = self.destroy_space.filter(|_| !space.is_null()) {
            // SAFETY: The caller passes its live space once before its session is destroyed.
            unsafe { call(space) };
        }
    }

    pub fn destroy_action_set(&self, set: ActionSet) {
        if let Some(call) = self.destroy_action_set.filter(|_| !set.is_null()) {
            // SAFETY: The caller passes its live action set once at cleanup.
            unsafe { call(set) };
        }
    }
}

impl Drop for Runtime<'_> {
    fn drop(&mut self) {
        if let Some(call) = self.destroy_instance.filter(|_| !self.instance.is_null()) {
            // SAFETY: Runtime owns this instance and the loader is still live.
            unsafe { call(self.instance) };
        }
    }
}

pub enum Event {
    SessionState(u32),
    InteractionProfileChanged,
    Other,
}

macro_rules! action_api {
    ($($field:ident: $name:literal ($($arg:ty),*)),+ $(,)?) => {
        pub struct ActionApi<'a> {
            runtime: &'a Runtime<'a>,
            $($field: unsafe extern "C" fn($($arg),*) -> ResultCode,)+
            poll_event: PollEvent,
            convert_time: Option<ConvertTime>,
        }

        impl<'a> ActionApi<'a> {
            fn new(runtime: &'a Runtime<'a>, timespec_advertised: bool) -> Option<Self> {
                $(let $field = resolve!(runtime.loader, runtime.instance, $name,
                    unsafe extern "C" fn($($arg),*) -> ResultCode);)+
                let poll_event = resolve!(runtime.loader, runtime.instance, c"xrPollEvent", PollEvent);
                let convert_time = timespec_advertised.then(|| resolve!(
                    runtime.loader, runtime.instance, c"xrConvertTimespecTimeToTimeKHR", ConvertTime
                )).flatten();
                Some(Self {
                    runtime,
                    $($field: $field?,)+
                    poll_event: poll_event?,
                    convert_time,
                })
            }
        }
    };
}

action_api!(
    get_system: c"xrGetSystem"(Instance, *const SystemGetInfo, *mut SystemId),
    get_system_properties: c"xrGetSystemProperties"(Instance, SystemId, *mut SystemProperties),
    string_to_path: c"xrStringToPath"(Instance, *const c_char, *mut Path),
    path_to_string: c"xrPathToString"(Instance, Path, u32, *mut u32, *mut u8),
    create_action_set: c"xrCreateActionSet"(Instance, *const ActionSetCreateInfo, *mut ActionSet),
    create_action: c"xrCreateAction"(ActionSet, *const ActionCreateInfo, *mut Action),
    suggest: c"xrSuggestInteractionProfileBindings"(Instance, *const InteractionProfileSuggestedBinding),
    create_session: c"xrCreateSession"(Instance, *const SessionCreateInfo, *mut Session),
    attach: c"xrAttachSessionActionSets"(Session, *const SessionActionSetsAttachInfo),
    begin: c"xrBeginSession"(Session, *const SessionBeginInfo),
    sync: c"xrSyncActions"(Session, *const ActionsSyncInfo),
    profile: c"xrGetCurrentInteractionProfile"(Session, Path, *mut InteractionProfileState),
    query_bool: c"xrGetActionStateBoolean"(Session, *const ActionStateGetInfo, *mut ActionStateBoolean),
    query_float: c"xrGetActionStateFloat"(Session, *const ActionStateGetInfo, *mut ActionStateFloat),
    query_pose: c"xrGetActionStatePose"(Session, *const ActionStateGetInfo, *mut ActionStatePose),
    create_action_space: c"xrCreateActionSpace"(Session, *const ActionSpaceCreateInfo, *mut Space),
    create_reference_space: c"xrCreateReferenceSpace"(Session, *const ReferenceSpaceCreateInfo, *mut Space),
    locate: c"xrLocateSpace"(Space, Space, Time, *mut SpaceLocation),
);

impl ActionApi<'_> {
    pub fn system(&self) -> (ResultCode, SystemId) {
        let info = SystemGetInfo {
            form_factor: HEAD_MOUNTED_DISPLAY,
            ..Default::default()
        };
        let mut id = 0;
        // SAFETY: All ABI arguments are initialized and live through the call.
        let result = unsafe { (self.get_system)(self.runtime.instance, &info, &mut id) };
        (result, id)
    }

    pub fn system_properties(&self, id: SystemId) -> (ResultCode, SystemProperties) {
        let mut output = SystemProperties::default();
        // SAFETY: The output is initialized; `id` was obtained from this instance.
        let result =
            unsafe { (self.get_system_properties)(self.runtime.instance, id, &mut output) };
        (result, output)
    }

    pub fn path(&self, name: &CStr) -> (ResultCode, Path) {
        let mut path = 0;
        // SAFETY: The output and NUL-terminated input are valid.
        let result =
            unsafe { (self.string_to_path)(self.runtime.instance, name.as_ptr(), &mut path) };
        (result, path)
    }

    pub fn path_string(&self, path: Path) -> (ResultCode, [u8; 256]) {
        let mut bytes = [0; 256];
        let mut len = 0;
        // SAFETY: The writable buffer has exactly the given capacity.
        let result = unsafe {
            (self.path_to_string)(
                self.runtime.instance,
                path,
                bytes.len() as u32,
                &mut len,
                bytes.as_mut_ptr(),
            )
        };
        bytes[255] = 0;
        (result, bytes)
    }

    pub fn create_action_set(
        &self,
        name: &[u8],
        label: &[u8],
        output: &mut ActionSet,
    ) -> ResultCode {
        let info = ActionSetCreateInfo {
            name: c_name(name),
            localized_name: c_name(label),
            ..Default::default()
        };
        // SAFETY: All ABI arguments are initialized and live through the call.
        unsafe { (self.create_action_set)(self.runtime.instance, &info, output) }
    }

    pub fn create_action(
        &self,
        set: ActionSet,
        kind: u32,
        name: &[u8],
        label: &[u8],
        hands: &[Path],
    ) -> (ResultCode, Action) {
        let info = ActionCreateInfo {
            name: c_name(name),
            localized_name: c_name(label),
            action_type: kind,
            subaction_count: hands.len() as u32,
            subaction_paths: optional_slice_ptr(hands),
            ..Default::default()
        };
        let mut output = ptr::null_mut();
        // SAFETY: The handle belongs to this runtime and the slice outlives the call.
        let result = unsafe { (self.create_action)(set, &info, &mut output) };
        (result, output)
    }

    pub fn suggest(&self, profile: Path, bindings: &[ActionSuggestedBinding]) -> ResultCode {
        let info = InteractionProfileSuggestedBinding {
            profile,
            binding_count: bindings.len() as u32,
            bindings: bindings.as_ptr(),
            ..Default::default()
        };
        // SAFETY: Bindings refer to this instance and the slice outlives the call.
        unsafe { (self.suggest)(self.runtime.instance, &info) }
    }

    pub fn create_session(&self, system_id: SystemId, output: &mut Session) -> ResultCode {
        let info = SessionCreateInfo {
            system_id,
            ..Default::default()
        };
        // SAFETY: System was obtained from this instance and the output is valid.
        unsafe { (self.create_session)(self.runtime.instance, &info, output) }
    }

    pub fn attach(&self, session: Session, set: ActionSet) -> ResultCode {
        let info = SessionActionSetsAttachInfo {
            action_set_count: 1,
            action_sets: &set,
            ..Default::default()
        };
        // SAFETY: Both handles belong to this runtime and outlive the call.
        unsafe { (self.attach)(session, &info) }
    }

    pub fn begin(&self, session: Session) -> ResultCode {
        let info = SessionBeginInfo {
            view_configuration: PRIMARY_STEREO,
            ..Default::default()
        };
        // SAFETY: Session is live and info is initialized.
        unsafe { (self.begin)(session, &info) }
    }

    pub fn poll_event(&self) -> Option<Event> {
        let mut event = EventDataBuffer::default();
        // SAFETY: `event` is a valid OpenXR event buffer for this instance.
        if unsafe { (self.poll_event)(self.runtime.instance, &mut event) } != SUCCESS {
            return None;
        }
        Some(match event.ty {
            EVENT_SESSION_STATE_CHANGED => {
                // SAFETY: OpenXR wrote this event type into the aligned buffer,
                // which fits the event payload and its plain C scalar fields.
                let state =
                    unsafe { (*(&raw const event).cast::<EventDataSessionStateChanged>()).state };
                Event::SessionState(state)
            }
            EVENT_INTERACTION_PROFILE_CHANGED => Event::InteractionProfileChanged,
            _ => Event::Other,
        })
    }

    pub fn request_exit(&self, session: Session) -> bool {
        if let Some(call) = self.runtime.request_exit {
            // SAFETY: This session was begun and is still live.
            unsafe { call(session) };
            true
        } else {
            false
        }
    }

    pub fn can_end_session(&self) -> bool {
        self.runtime.end_session.is_some()
    }

    pub fn end(&self, session: Session) -> Option<ResultCode> {
        // SAFETY: This session was begun and is still live.
        self.runtime
            .end_session
            .map(|call| unsafe { call(session) })
    }

    pub fn sync(&self, session: Session, action_set: ActionSet) -> ResultCode {
        let active = ActiveActionSet {
            action_set,
            subaction_path: 0,
        };
        let info = ActionsSyncInfo {
            active_action_set_count: 1,
            active_action_sets: &active,
            ..Default::default()
        };
        // SAFETY: The session and action set belong to the same instance.
        unsafe { (self.sync)(session, &info) }
    }

    pub fn profile(&self, session: Session, hand: Path) -> (ResultCode, Path) {
        let mut output = InteractionProfileState::default();
        // SAFETY: The output is initialized and the session and path are from this instance.
        let result = unsafe { (self.profile)(session, hand, &mut output) };
        (result, output.profile)
    }

    pub fn query_bool(
        &self,
        session: Session,
        action: Action,
        subaction_path: Path,
    ) -> (ResultCode, ActionStateBoolean) {
        let info = ActionStateGetInfo {
            action,
            subaction_path,
            ..Default::default()
        };
        let mut output = ActionStateBoolean::default();
        // SAFETY: Arguments belong to this instance; the runtime validates type and call order.
        let result = unsafe { (self.query_bool)(session, &info, &mut output) };
        (result, output)
    }

    pub fn query_float(
        &self,
        session: Session,
        action: Action,
        subaction_path: Path,
    ) -> (ResultCode, ActionStateFloat) {
        let info = ActionStateGetInfo {
            action,
            subaction_path,
            ..Default::default()
        };
        let mut output = ActionStateFloat::default();
        // SAFETY: The handles belong to this instance and the output is initialized.
        let result = unsafe { (self.query_float)(session, &info, &mut output) };
        (result, output)
    }

    pub fn query_pose(
        &self,
        session: Session,
        action: Action,
        subaction_path: Path,
    ) -> (ResultCode, ActionStatePose) {
        let info = ActionStateGetInfo {
            action,
            subaction_path,
            ..Default::default()
        };
        let mut output = ActionStatePose::default();
        // SAFETY: The handles belong to this instance and the output is initialized.
        let result = unsafe { (self.query_pose)(session, &info, &mut output) };
        (result, output)
    }

    pub fn create_action_space(
        &self,
        session: Session,
        action: Action,
        subaction_path: Path,
    ) -> (ResultCode, Space) {
        let info = ActionSpaceCreateInfo {
            action,
            subaction_path,
            pose: Pose::IDENTITY,
            ..Default::default()
        };
        let mut output = ptr::null_mut();
        // SAFETY: The handles belong to this instance and the output is valid.
        let result = unsafe { (self.create_action_space)(session, &info, &mut output) };
        (result, output)
    }

    pub fn reference_space(&self, session: Session) -> Space {
        let info = ReferenceSpaceCreateInfo {
            reference_space_type: LOCAL,
            pose: Pose::IDENTITY,
            ..Default::default()
        };
        let mut output = ptr::null_mut();
        // SAFETY: This session is live and the output is valid.
        unsafe { (self.create_reference_space)(session, &info, &mut output) };
        output
    }

    pub fn locate(&self, space: Space, base: Space, time: Time) -> (ResultCode, SpaceLocation) {
        let mut output = SpaceLocation::default();
        // SAFETY: Both spaces were created for the same session and the output is initialized.
        let result = unsafe { (self.locate)(space, base, time, &mut output) };
        (result, output)
    }

    pub fn locate_time(&self) -> Time {
        const CLOCK_MONOTONIC: c_int = 1;
        let mut time = 0;
        if let Some(call) = self.convert_time {
            let mut now = Timespec::default();
            // SAFETY: The clock is Linux's monotonic clock and `now` is writable.
            if unsafe { clock_gettime(CLOCK_MONOTONIC, &mut now) } == 0 {
                // SAFETY: The conversion procedure was resolved on this instance.
                unsafe { call(self.runtime.instance, &now, &mut time) };
            }
        }
        time
    }
}
