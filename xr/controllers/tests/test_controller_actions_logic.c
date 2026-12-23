// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Focused C11 regression harness for frico_xr_controller_actions.c decision,
// classification, allowlist, and pose-math logic (no OpenXR runtime needed).

#define FRICO_XR_CONTROLLERS_NO_MAIN
#include "../src/frico_xr_controller_actions.c"

static int g_failures = 0;

static void check_true(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_failures++;
    }
}

int main(void) {
    // 1. Runtime & system identity classification (never emits raw strings)
    check_true(
        strcmp(classify_runtime_identity("Monado(XRT) by Collabora et al 'v25.1.0'", 128), "monado_openxr") == 0,
        "monado runtime classified"
    );
    check_true(
        strcmp(classify_runtime_identity("SteamVR/OpenXR", 128), "other_or_unknown") == 0,
        "other runtime classified"
    );
    {
        char non_nul[16];
        memset(non_nul, 'A', sizeof(non_nul));
        check_true(
            strcmp(classify_runtime_identity(non_nul, sizeof(non_nul)), "missing_or_malformed") == 0,
            "non-NUL runtime rejected"
        );
    }
    check_true(
        strcmp(classify_system_identity("Monado: Simulated HMD", 256), "simulated_monado_hmd") == 0,
        "simulated HMD classified"
    );
    check_true(
        strcmp(classify_system_identity("Monado: PICO 4", 256), "pico4_monado_hmd") == 0,
        "pico4 HMD classified"
    );
    check_true(
        strcmp(classify_system_identity("Monado: PICO 4 Pro", 256), "other_or_unknown") == 0,
        "variant HMD not classified as pico4"
    );

    // 2. Interaction profile allowlist prevents raw path/serial smuggling
    check_true(
        strcmp(classify_interaction_profile_token(k_profile_pico4), k_profile_pico4) == 0,
        "pico4 profile allowlisted"
    );
    check_true(
        strcmp(classify_interaction_profile_token(k_profile_wmr), k_profile_wmr) == 0,
        "wmr profile allowlisted"
    );
    check_true(
        strcmp(classify_interaction_profile_token("/secret/device/SN12345"), "other_interaction_profile") == 0,
        "arbitrary path collapsed to other_interaction_profile"
    );
    check_true(classify_interaction_profile_token("") == NULL, "empty profile returns NULL");
    check_true(
        resolve_interaction_profile_token(false, false, "") == NULL,
        "confirmed XR_NULL_PATH returns NULL"
    );
    check_true(
        strcmp(resolve_interaction_profile_token(true, false, ""), k_profile_unresolved) == 0,
        "non-null path with failed xrPathToString never returns NULL"
    );
    check_true(
        strcmp(resolve_interaction_profile_token(true, true, ""), k_profile_unresolved) == 0,
        "non-null path with empty string never returns NULL"
    );
    check_true(
        strcmp(resolve_interaction_profile_token(true, true, k_profile_wmr), k_profile_wmr) == 0,
        "non-null valid wmr path resolves to wmr token"
    );

    // 3. Pose math validation (without emitting coordinates)
    {
        XrSpaceLocation loc;
        memset(&loc, 0, sizeof(loc));
        loc.locationFlags = XR_SPACE_LOCATION_ORIENTATION_VALID_BIT | XR_SPACE_LOCATION_POSITION_VALID_BIT;
        loc.pose.orientation.w = 1.0f;
        loc.pose.position.x = 0.2f;
        loc.pose.position.y = 1.4f;
        loc.pose.position.z = -0.3f;
        check_true(validate_pose_math(&loc), "valid unit quaternion + finite position passes");

        loc.locationFlags = XR_SPACE_LOCATION_ORIENTATION_VALID_BIT;
        check_true(!validate_pose_math(&loc), "missing position valid bit rejected");

        loc.locationFlags = XR_SPACE_LOCATION_ORIENTATION_VALID_BIT | XR_SPACE_LOCATION_POSITION_VALID_BIT;
        loc.pose.orientation.w = 2.0f;
        check_true(!validate_pose_math(&loc), "unnormalized quaternion rejected");

        loc.pose.orientation.w = NAN;
        check_true(!validate_pose_math(&loc), "NaN quaternion rejected");

        loc.pose.orientation.w = 1.0f;
        loc.pose.position.z = 5000.0f;
        check_true(!validate_pose_math(&loc), "out-of-bounds position rejected");
    }

    // 4. Activation classification separates accepted bindings, simulated fallback, and non-simulated
    check_true(
        strcmp(
            classify_controller_activation(true, true, true, NULL, NULL, false),
            "accepted_bindings_no_active_controllers"
        ) == 0,
        "pico4-only with no active controllers classified honestly"
    );
    check_true(
        strcmp(
            classify_controller_activation(true, true, true, k_profile_wmr, k_profile_wmr, true),
            "emulated_simulated_fallback_active"
        ) == 0,
        "wmr simulated fallback classified as emulated"
    );
    check_true(
        strcmp(
            classify_controller_activation(true, true, true, k_profile_wmr, k_profile_wmr, false),
            "accepted_bindings_profile_reported_no_active_inputs"
        ) == 0,
        "non-null profile with zero active actions never classified as active"
    );
    check_true(
        strcmp(
            classify_controller_activation(true, true, true, k_profile_unresolved, NULL, false),
            "accepted_bindings_profile_reported_no_active_inputs"
        ) == 0,
        "unresolved non-null profile never classified as confirmed no-controllers"
    );
    check_true(
        strcmp(
            classify_controller_activation(true, true, true, k_profile_pico4, k_profile_pico4, true),
            "emulated_simulated_pico4_profile_active"
        ) == 0,
        "simulated HMD never classified as non-simulated"
    );
    check_true(
        strcmp(
            classify_controller_activation(false, true, true, NULL, NULL, false),
            "pipeline_incomplete"
        ) == 0,
        "unaccepted bindings classified as incomplete"
    );

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d controller actions C logic test(s)\n", g_failures);
        return 1;
    }
    printf("PASS: all frico_xr_controller_actions C classification and pose-math tests succeeded\n");
    return 0;
}
