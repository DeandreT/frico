// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use super::*;

#[test]
fn runtime_and_system_names_are_classified_without_exposing_raw_identity() {
    assert_eq!(
        classify_runtime(b"Monado(XRT) by Collabora et al 'v25.1.0'\0"),
        Identity::MonadoOpenxr
    );
    assert_eq!(
        classify_runtime(b"SteamVR/OpenXR\0"),
        Identity::OtherOrUnknown
    );
    assert_eq!(classify_runtime(&[b'A'; 16]), Identity::MissingOrMalformed);
    assert_eq!(
        classify_system(b"Monado: Simulated HMD\0"),
        Identity::SimulatedMonadoHmd
    );
    assert_eq!(
        classify_system(b"Monado: PICO 4\0"),
        Identity::Pico4MonadoHmd
    );
    assert_eq!(
        classify_system(b"Monado: PICO 4 Pro\0"),
        Identity::OtherOrUnknown
    );
}

#[test]
fn profile_tokens_are_allowlisted_and_null_is_distinct_from_unresolved() {
    assert_eq!(
        resolve_profile(1, Some(PICO4.to_bytes_with_nul())),
        Some(Profile::Pico4)
    );
    assert_eq!(
        resolve_profile(1, Some(WMR.to_bytes_with_nul())),
        Some(Profile::Wmr)
    );
    assert_eq!(
        resolve_profile(1, Some(SIMPLE.to_bytes_with_nul())),
        Some(Profile::Simple)
    );
    assert_eq!(
        resolve_profile(1, Some(b"/secret/device/SN12345\0")),
        Some(Profile::Other)
    );
    assert_eq!(resolve_profile(0, None), None);
    assert_eq!(resolve_profile(1, None), Some(Profile::Unresolved));
    assert_eq!(resolve_profile(1, Some(b"\0")), Some(Profile::Unresolved));
}

#[test]
fn pose_math_requires_valid_finite_normalized_and_bounded_components() {
    let mut location = abi::SpaceLocation {
        flags: abi::ORIENTATION_VALID | abi::POSITION_VALID,
        pose: abi::Pose {
            orientation: [0.0, 0.0, 0.0, 1.0],
            position: [0.2, 1.4, -0.3],
        },
        ..Default::default()
    };
    assert!(validate_pose_math(&location));

    location.flags = abi::ORIENTATION_VALID;
    assert!(!validate_pose_math(&location));
    location.flags |= abi::POSITION_VALID;
    location.pose.orientation[3] = 2.0;
    assert!(!validate_pose_math(&location));
    location.pose.orientation[3] = f32::NAN;
    assert!(!validate_pose_math(&location));
    location.pose.orientation[3] = 1.0;
    location.pose.position[2] = -1000.0;
    assert!(validate_pose_math(&location));
    location.pose.position[2] = 5000.0;
    assert!(!validate_pose_math(&location));
    location.pose.position[2] = f32::INFINITY;
    assert!(!validate_pose_math(&location));
}

#[test]
fn activation_separates_inactive_partial_simulated_and_non_simulated_profiles() {
    use Activation::*;
    let none = [None, None];
    let wmr = [Some(Profile::Wmr); 2];
    let pico4 = [Some(Profile::Pico4); 2];
    let partial = [Some(Profile::Pico4), None];
    assert_eq!(
        classify_activation(true, true, true, none, false),
        AcceptedBindingsNoActiveControllers
    );
    assert_eq!(
        classify_activation(true, true, true, wmr, true),
        EmulatedSimulatedFallbackActive
    );
    assert_eq!(
        classify_activation(true, true, true, wmr, false),
        AcceptedBindingsProfileReportedNoActiveInputs
    );
    assert_eq!(
        classify_activation(true, true, true, [Some(Profile::Unresolved), None], false),
        AcceptedBindingsProfileReportedNoActiveInputs
    );
    assert_eq!(
        classify_activation(true, true, true, pico4, true),
        EmulatedSimulatedPico4ProfileActive
    );
    assert_eq!(
        classify_activation(true, true, false, pico4, true),
        Pico4ProfileActiveNonSimulated
    );
    assert_eq!(
        classify_activation(true, true, false, partial, true),
        OtherOrPartialProfileActive
    );
    assert_eq!(
        classify_activation(false, true, true, none, false),
        PipelineIncomplete
    );
    assert_eq!(
        classify_activation(true, false, true, wmr, true),
        PipelineIncomplete
    );
}
