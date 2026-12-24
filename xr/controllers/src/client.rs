// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use crate::abi::*;
use crate::openxr::{ActionApi, BD_CONTROLLER, Event, HEADLESS, Loader, Runtime, TIMESPEC_TIME};
use crate::report::{
    BoolAction, Extensions, FloatAction, HandReport, Identity, Mode, PICO4, PoseAction, Report,
    SessionReport, SessionState, WMR, XrResult, classify_runtime, classify_system, resolve_profile,
    validate_pose_math,
};
use std::ffi::CStr;
use std::ptr;
use std::time::Duration;

type Check<T = bool> = Result<T, &'static str>;

const POLL_DELAY: Duration = Duration::from_millis(20);
const EXIT_POLL_DELAY: Duration = Duration::from_millis(10);
const POSITIVE_POLLS: usize = 60;
const NEGATIVE_POLLS: usize = 50;
const EXIT_POLLS: usize = 30;

pub fn run(mode: Mode, allow_fallback: bool, loader_path: Option<&CStr>) -> Report {
    let mut report = Report::new(mode, allow_fallback);
    match check_loader(loader_path, &mut report) {
        Ok(ok) => report.overall_ok = ok,
        Err(detail) => report.error_detail = Some(detail),
    }
    report.classify();
    report
}

fn check_loader(loader_path: Option<&CStr>, report: &mut Report) -> Check {
    let loader = Loader::open(loader_path)?;
    report.loader_ok = true;
    let extensions = loader
        .extension_enumerator()
        .ok_or("resolve_xrEnumerateInstanceExtensionProperties_failed")?;
    let (count_result, count) = extensions.count();
    report.enumerate_extensions_result = Some(XrResult(count_result));
    report.extension_count = count;
    if count_result < SUCCESS {
        return Err("enumerate_instance_extensions_failed");
    }
    if (1..=2048).contains(&count) {
        let mut list = Vec::new();
        list.try_reserve_exact(count as usize)
            .map_err(|_| "alloc_extensions_failed")?;
        list.resize_with(count as usize, ExtensionProperties::default);
        let (read_result, written) = extensions.read(&mut list);
        report.enumerate_extensions_result = Some(XrResult(read_result));
        if read_result < SUCCESS {
            return Err("enumerate_instance_extensions_read_failed");
        }
        let advertised = &list[..written.min(count) as usize];
        let has = |expected: &CStr| {
            advertised
                .iter()
                .any(|entry| CStr::from_bytes_until_nul(&entry.name) == Ok(expected))
        };
        report.extensions_advertised = Extensions {
            headless: has(HEADLESS),
            timespec_time: has(TIMESPEC_TIME),
            bd_controller: has(BD_CONTROLLER),
        };
    }

    let factory = loader
        .instance_factory()
        .ok_or("resolve_xrCreateInstance_failed")?;
    let advertised = &report.extensions_advertised;
    let need_bd = report.mode != Mode::NegativeNoBdExt;
    if !advertised.headless || (need_bd && !advertised.bd_controller) {
        return Err("required_openxr_extensions_missing");
    }
    let mut enabled = vec![HEADLESS];
    if advertised.timespec_time {
        enabled.push(TIMESPEC_TIME);
    }
    if need_bd {
        enabled.push(BD_CONTROLLER);
    }
    let (result, runtime) = factory.create(&enabled);
    report.create_instance_result = Some(XrResult(result));
    let runtime = runtime.ok_or("create_instance_failed")?;
    report.negotiated_api_version = Some("1.0");
    if let Some(properties) = runtime.properties() {
        let version = properties.runtime_version;
        report.emulation_boundaries.runtime_classification =
            classify_runtime(&properties.runtime_name);
        report.emulation_boundaries.runtime_version = Some(format!(
            "{}.{}.{}",
            version >> 48,
            (version >> 32) & 0xffff,
            version & 0xffff_ffff
        ));
    }
    let mut pipeline = Pipeline::new(&runtime, advertised.timespec_time)?;
    let outcome = pipeline.run(report);
    pipeline.cleanup(&mut report.session);
    outcome
}

const HAND_PATHS: [&CStr; 2] = [c"/user/hand/left", c"/user/hand/right"];

#[derive(Clone, Copy)]
enum Input {
    LeftX,
    LeftY,
    RightA,
    RightB,
    Unbound,
    Menu,
    TriggerClick,
    TriggerValue,
    Grip,
    Aim,
}

struct ActionDefinition {
    name: &'static [u8],
    label: &'static [u8],
    kind: u32,
    by_hand: bool,
}

impl Input {
    const ALL: [Self; 10] = [
        Self::LeftX,
        Self::LeftY,
        Self::RightA,
        Self::RightB,
        Self::Unbound,
        Self::Menu,
        Self::TriggerClick,
        Self::TriggerValue,
        Self::Grip,
        Self::Aim,
    ];

    fn definition(self) -> ActionDefinition {
        let (name, label, kind, by_hand): (&[u8], &[u8], _, _) = match self {
            Self::LeftX => (b"left_x_click", b"Left X", ACTION_BOOLEAN, false),
            Self::LeftY => (b"left_y_click", b"Left Y", ACTION_BOOLEAN, false),
            Self::RightA => (b"right_a_click", b"Right A", ACTION_BOOLEAN, false),
            Self::RightB => (b"right_b_click", b"Right B", ACTION_BOOLEAN, false),
            Self::Unbound => (
                b"unbound_control_btn",
                b"Unbound Control",
                ACTION_BOOLEAN,
                false,
            ),
            Self::Menu => (b"menu_click", b"Menu", ACTION_BOOLEAN, true),
            Self::TriggerClick => (b"trigger_click", b"Trigger Click", ACTION_BOOLEAN, true),
            Self::TriggerValue => (b"trigger_value", b"Trigger Value", ACTION_FLOAT, true),
            Self::Grip => (b"grip_pose", b"Grip Pose", ACTION_POSE, true),
            Self::Aim => (b"aim_pose", b"Aim Pose", ACTION_POSE, true),
        };
        ActionDefinition {
            name,
            label,
            kind,
            by_hand,
        }
    }
}

// This ordering is also the runtime suggestion order. Unbound is omitted
// deliberately. The fallback uses the same menu, trigger value and pose paths.
const COMPONENTS: [(Input, &CStr); 14] = [
    (Input::LeftX, c"/user/hand/left/input/x/click"),
    (Input::LeftY, c"/user/hand/left/input/y/click"),
    (Input::RightA, c"/user/hand/right/input/a/click"),
    (Input::RightB, c"/user/hand/right/input/b/click"),
    (Input::Menu, c"/user/hand/left/input/menu/click"),
    (Input::Menu, c"/user/hand/right/input/menu/click"),
    (Input::TriggerClick, c"/user/hand/left/input/trigger/click"),
    (Input::TriggerClick, c"/user/hand/right/input/trigger/click"),
    (Input::TriggerValue, c"/user/hand/left/input/trigger/value"),
    (Input::TriggerValue, c"/user/hand/right/input/trigger/value"),
    (Input::Grip, c"/user/hand/left/input/grip/pose"),
    (Input::Grip, c"/user/hand/right/input/grip/pose"),
    (Input::Aim, c"/user/hand/left/input/aim/pose"),
    (Input::Aim, c"/user/hand/right/input/aim/pose"),
];

struct Actions {
    handles: [Action; Input::ALL.len()],
    hands: [Path; 2],
}

impl Actions {
    fn create(api: &ActionApi<'_>, set: ActionSet, hands: [Path; 2]) -> Check<Self> {
        let mut handles = [ptr::null_mut(); Input::ALL.len()];
        for input in Input::ALL {
            let def = input.definition();
            let paths = if def.by_hand { hands.as_slice() } else { &[] };
            let (result, action) = api.create_action(set, def.kind, def.name, def.label, paths);
            if result < SUCCESS {
                return Err("create_action_failed");
            }
            handles[input as usize] = action;
        }
        Ok(Self { handles, hands })
    }

    fn get(&self, input: Input) -> Action {
        self.handles[input as usize]
    }

    fn bindings(&self, api: &ActionApi<'_>) -> Check<Vec<ActionSuggestedBinding>> {
        COMPONENTS
            .iter()
            .map(|&(input, name)| {
                let (result, binding) = api.path(name);
                if result < SUCCESS {
                    return Err("string_to_path_failed");
                }
                Ok(ActionSuggestedBinding {
                    action: self.get(input),
                    binding,
                })
            })
            .collect()
    }
}

struct Pipeline<'a> {
    runtime: &'a Runtime<'a>,
    api: ActionApi<'a>,
    set: ActionSet,
    unattached_set: ActionSet,
    session: Session,
    session_begun: bool,
    local_space: Space,
}

impl<'a> Pipeline<'a> {
    fn new(runtime: &'a Runtime<'a>, advertise_time: bool) -> Check<Self> {
        let api = runtime
            .actions(advertise_time)
            .ok_or("resolve_openxr_action_procs_failed")?;
        Ok(Self {
            runtime,
            api,
            set: ptr::null_mut(),
            unattached_set: ptr::null_mut(),
            session: ptr::null_mut(),
            session_begun: false,
            local_space: ptr::null_mut(),
        })
    }

    fn run(&mut self, report: &mut Report) -> Check {
        let (result, system_id) = self.api.system();
        report.get_system_result = Some(XrResult(result));
        if result < SUCCESS || system_id == 0 {
            return Err("get_system_failed");
        }
        let (result, properties) = self.api.system_properties(system_id);
        report.get_system_properties_result = Some(XrResult(result));
        if result >= SUCCESS {
            let identity = classify_system(&properties.system_name);
            report.emulation_boundaries.system_classification = identity;
            report.emulation_boundaries.simulated_hmd_system =
                identity == Identity::SimulatedMonadoHmd;
        }
        let mut hands = [0; 2];
        for (index, name) in HAND_PATHS.into_iter().enumerate() {
            let (result, path) = self.api.path(name);
            if result < SUCCESS {
                return Err("hand_subaction_paths_failed");
            }
            hands[index] = path;
        }
        if self.api.create_action_set(
            b"pico4_ctrl_verify",
            b"PICO 4 Controller Verify",
            &mut self.set,
        ) < SUCCESS
        {
            return Err("create_action_set_failed");
        }
        let actions = Actions::create(&self.api, self.set, hands)?;
        let (result, pico4) = self.api.path(PICO4);
        if result < SUCCESS {
            return Err("string_to_path_failed");
        }
        let bindings = actions.bindings(&self.api)?;

        match report.mode {
            Mode::NegativeNoBdExt => {
                let result = self.api.suggest(pico4, &bindings[..1]);
                report
                    .negative_profile_checks
                    .pico4_without_bd_extension_result = Some(XrResult(result));
                return Ok(result == ERROR_PATH_UNSUPPORTED);
            }
            Mode::NegativeProfiles => {
                return Ok(self.negative_profiles(report, pico4, bindings[0]));
            }
            _ => {}
        }

        let result = self.api.suggest(pico4, &bindings);
        report.bindings.pico4_profile_suggest_result = Some(XrResult(result));
        if result < SUCCESS {
            return Err("suggest_pico4_bindings_failed");
        }
        if report.mode == Mode::Pico4SimulatedFallback {
            let (result, wmr) = self.api.path(WMR);
            if result < SUCCESS {
                return Err("wmr_profile_path_failed");
            }
            let fallbacks: Vec<_> = COMPONENTS
                .iter()
                .zip(&bindings)
                .filter_map(|(&(input, _), binding)| {
                    matches!(
                        input,
                        Input::Menu | Input::TriggerValue | Input::Grip | Input::Aim
                    )
                    .then_some(*binding)
                })
                .collect();
            let result = self.api.suggest(wmr, &fallbacks);
            report.bindings.simulated_fallback_suggest_result = Some(XrResult(result));
            if result < SUCCESS {
                return Err("suggest_simulated_fallback_bindings_failed");
            }
        }

        let result = self.api.create_session(system_id, &mut self.session);
        report.session.create_session_result = Some(XrResult(result));
        if result < SUCCESS || self.session.is_null() {
            return Err("create_session_failed");
        }
        if report.mode == Mode::NegativeSequences {
            self.negative_sequences(report, &actions, pico4, &bindings)
        } else {
            self.positive(report, &actions)
        }
    }

    fn negative_profiles(
        &self,
        report: &mut Report,
        pico4: Path,
        left_x: ActionSuggestedBinding,
    ) -> bool {
        // These are deliberately invalid profile/component bindings. Preserve
        // the runtime's suggestion result even if path interning itself fails.
        let (_, unknown) = self
            .api
            .path(c"/interaction_profiles/frico/nonexistent_controller");
        let (_, wrong_hand) = self.api.path(c"/user/hand/left/input/a/click");
        let (_, wrong_component) = self.api.path(c"/user/hand/left/input/select/click");
        let unknown_result = XrResult(self.api.suggest(unknown, &[left_x]));
        let hand_result = XrResult(self.api.suggest(
            pico4,
            &[ActionSuggestedBinding {
                binding: wrong_hand,
                ..left_x
            }],
        ));
        let component_result = XrResult(self.api.suggest(
            pico4,
            &[ActionSuggestedBinding {
                binding: wrong_component,
                ..left_x
            }],
        ));
        let checks = &mut report.negative_profile_checks;
        checks.unknown_profile_result = Some(unknown_result);
        checks.wrong_hand_component_result = Some(hand_result);
        checks.wrong_profile_component_result = Some(component_result);
        [unknown_result, hand_result, component_result]
            .into_iter()
            .all(|result| result.0 == ERROR_PATH_UNSUPPORTED)
    }

    fn negative_sequences(
        &mut self,
        report: &mut Report,
        actions: &Actions,
        pico4: Path,
        bindings: &[ActionSuggestedBinding],
    ) -> Check {
        if self.api.create_action_set(
            b"unattached_set",
            b"Unattached Set",
            &mut self.unattached_set,
        ) < SUCCESS
        {
            return Err("create_unattached_action_set_failed");
        }
        let checks = &mut report.negative_sequence_checks;
        let session = self.session;
        let left_x = actions.get(Input::LeftX);
        let left_hand = actions.hands[0];
        checks.sync_before_attach_result = Some(XrResult(self.api.sync(session, self.set)));
        checks.get_profile_before_attach_result =
            Some(XrResult(self.api.profile(session, left_hand).0));
        checks.get_state_before_attach_result =
            Some(XrResult(self.api.query_bool(session, left_x, 0).0));
        let attach_result = XrResult(self.api.attach(session, self.set));
        report.session.attach_action_sets_result = Some(attach_result);
        checks.attach_duplicate_result = Some(XrResult(self.api.attach(session, self.set)));
        checks.suggest_after_attach_result = Some(XrResult(self.api.suggest(pico4, bindings)));
        checks.sync_unfocused_result = Some(XrResult(self.api.sync(session, self.set)));
        let (result, state) = self.api.query_bool(session, left_x, 0);
        checks.unfocused_action_inactive = result >= SUCCESS && state.is_active == 0;
        let (result, _) = self
            .api
            .query_bool(session, actions.get(Input::TriggerValue), left_hand);
        checks.get_bool_on_float_result = Some(XrResult(result));

        self.advance_to_focus(&mut report.session, NEGATIVE_POLLS, false);
        if report.session.saw_focused {
            checks.sync_unattached_action_set_result =
                Some(XrResult(self.api.sync(session, self.unattached_set)));
        }

        let not_attached = Some(XrResult(ERROR_ACTIONSET_NOT_ATTACHED));
        let already_attached = Some(XrResult(ERROR_ACTIONSETS_ALREADY_ATTACHED));
        Ok(checks.sync_before_attach_result == not_attached
            && checks.get_profile_before_attach_result == not_attached
            && checks.get_state_before_attach_result == not_attached
            && attach_result.succeeded()
            && checks.attach_duplicate_result == already_attached
            && checks.suggest_after_attach_result == already_attached
            && checks.sync_unfocused_result == Some(XrResult(SESSION_NOT_FOCUSED))
            && checks.unfocused_action_inactive
            && checks.get_bool_on_float_result == Some(XrResult(ERROR_ACTION_TYPE_MISMATCH))
            && report.session.saw_focused
            && checks.sync_unattached_action_set_result == not_attached)
    }

    fn positive(&mut self, report: &mut Report, actions: &Actions) -> Check {
        let attach = XrResult(self.api.attach(self.session, self.set));
        report.session.attach_action_sets_result = Some(attach);
        if !attach.succeeded() {
            return Err("attach_action_sets_failed");
        }
        self.advance_to_focus(&mut report.session, POSITIVE_POLLS, true);
        if !report.session.saw_focused {
            return Err("session_did_not_reach_focused");
        }
        let sync = self.api.sync(self.session, self.set);
        report.session.sync_actions_result = Some(XrResult(sync));
        if sync != SUCCESS {
            return Err("sync_actions_did_not_succeed");
        }
        while let Some(event) = self.api.poll_event() {
            if matches!(event, Event::InteractionProfileChanged) {
                report.session.saw_interaction_profile_changed = true;
            }
        }

        let hands = [&mut report.hands.left, &mut report.hands.right];
        for (hand, path) in hands.into_iter().zip(actions.hands) {
            let (result, profile) = self.api.profile(self.session, path);
            hand.profile_queried = true;
            hand.profile_result = Some(XrResult(result));
            if result >= SUCCESS && profile != 0 {
                let (result, buffer) = self.api.path_string(profile);
                hand.current_interaction_profile =
                    resolve_profile(profile, (result >= SUCCESS).then_some(&buffer));
            }
        }
        self.local_space = self.api.reference_space(self.session);
        let time = self.api.locate_time();

        report.hands.left.primary_button = self.query_bool(actions.get(Input::LeftX), 0);
        report.hands.left.secondary_button = self.query_bool(actions.get(Input::LeftY), 0);
        report.hands.right.primary_button = self.query_bool(actions.get(Input::RightA), 0);
        report.hands.right.secondary_button = self.query_bool(actions.get(Input::RightB), 0);
        report.unbound_control_action = self.query_bool(actions.get(Input::Unbound), 0);
        for (hand_report, hand_path) in [&mut report.hands.left, &mut report.hands.right]
            .into_iter()
            .zip(actions.hands)
        {
            self.query_hand(hand_report, hand_path, actions, time);
        }
        if report.hands.left.queries_succeeded()
            && report.hands.right.queries_succeeded()
            && report
                .unbound_control_action
                .result
                .is_some_and(XrResult::succeeded)
            && !report.unbound_control_action.is_active
        {
            Ok(true)
        } else {
            Err("action_or_space_query_failed")
        }
    }

    fn query_bool(&self, action: Action, path: Path) -> BoolAction {
        let (result, state) = self.api.query_bool(self.session, action, path);
        BoolAction {
            queried: true,
            result: Some(XrResult(result)),
            is_active: result >= SUCCESS && state.is_active == 1,
            current_state: result >= SUCCESS && state.current == 1,
            changed_since_last_sync: result >= SUCCESS && state.changed_since_last_sync == 1,
        }
    }

    fn query_hand(&self, hand: &mut HandReport, path: Path, actions: &Actions, time: Time) {
        hand.menu_button = self.query_bool(actions.get(Input::Menu), path);
        hand.trigger_click = self.query_bool(actions.get(Input::TriggerClick), path);
        let (result, state) =
            self.api
                .query_float(self.session, actions.get(Input::TriggerValue), path);
        hand.trigger_value = FloatAction {
            queried: true,
            result: Some(XrResult(result)),
            is_active: result >= SUCCESS && state.is_active == 1,
            value_finite: result >= SUCCESS && state.current.is_finite(),
            value_in_unit_range: result >= SUCCESS && (0.0..=1.0).contains(&state.current),
            changed_since_last_sync: result >= SUCCESS && state.changed_since_last_sync == 1,
        };
        hand.grip_pose = self.query_pose(actions.get(Input::Grip), path, time);
        hand.aim_pose = self.query_pose(actions.get(Input::Aim), path, time);
    }

    fn query_pose(&self, action: Action, path: Path, time: Time) -> PoseAction {
        let (state_result, state) = self.api.query_pose(self.session, action, path);
        let (space_result, space) = self.api.create_action_space(self.session, action, path);
        let mut report = PoseAction {
            state_queried: true,
            state_result: Some(XrResult(state_result)),
            is_active: state_result >= SUCCESS && state.is_active == 1,
            space_created: space_result >= SUCCESS && !space.is_null(),
            ..PoseAction::default()
        };
        if report.space_created || space_result != SUCCESS {
            report.space_create_result = Some(XrResult(space_result));
        }
        if report.space_created {
            if !self.local_space.is_null() && time > 0 {
                let (result, location) = self.api.locate(space, self.local_space, time);
                report.located = true;
                report.locate_result = Some(XrResult(result));
                if result >= SUCCESS {
                    report.orientation_valid = location.flags & ORIENTATION_VALID != 0;
                    report.position_valid = location.flags & POSITION_VALID != 0;
                    report.orientation_tracked = location.flags & ORIENTATION_TRACKED != 0;
                    report.position_tracked = location.flags & POSITION_TRACKED != 0;
                    report.pose_math_valid = validate_pose_math(&location);
                }
            }
            self.runtime.destroy_space(space);
        }
        report
    }

    fn advance_to_focus(
        &mut self,
        report: &mut SessionReport,
        attempts: usize,
        record_profile_changes: bool,
    ) {
        for _ in 0..attempts {
            if report.final_state == SessionState::Focused {
                break;
            }
            while let Some(event) = self.api.poll_event() {
                match event {
                    Event::SessionState(state) => {
                        report.final_state = SessionState::from(state);
                        if report.final_state == SessionState::Ready && !self.session_begun {
                            report.saw_ready = true;
                            let result = XrResult(self.api.begin(self.session));
                            report.begin_session_result = Some(result);
                            self.session_begun = result.succeeded();
                        } else if report.final_state == SessionState::Focused {
                            report.saw_focused = true;
                        }
                    }
                    Event::InteractionProfileChanged if record_profile_changes => {
                        report.saw_interaction_profile_changed = true;
                    }
                    _ => {}
                }
            }
            if report.final_state != SessionState::Focused {
                std::thread::sleep(POLL_DELAY);
            }
        }
    }

    fn cleanup(&self, report: &mut SessionReport) {
        if !self.session.is_null() && self.session_begun && self.api.can_end_session() {
            if self.api.request_exit(self.session) {
                // Exit events must not overwrite the last observed check state.
                let mut exit_state = report.final_state;
                for _ in 0..EXIT_POLLS {
                    if exit_state == SessionState::Stopping {
                        break;
                    }
                    while let Some(event) = self.api.poll_event() {
                        if let Event::SessionState(state) = event {
                            exit_state = SessionState::from(state);
                        }
                    }
                    if exit_state != SessionState::Stopping {
                        std::thread::sleep(EXIT_POLL_DELAY);
                    }
                }
            }
            report.end_session_result = self.api.end(self.session).map(XrResult);
        }
        self.runtime.destroy_space(self.local_space);
        self.runtime.destroy_session(self.session);
        self.runtime.destroy_action_set(self.unattached_set);
        self.runtime.destroy_action_set(self.set);
    }
}
