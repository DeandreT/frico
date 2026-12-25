// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Focused offline tests for the opt-in `foss-compose-user-services-v1` wire rules.

use artifact_integrity::curated_boot::{
    BOOT_USER_SERVICES_FILE_CONTENT, BootEvidenceError, FOSS_COMPOSE_USER_SERVICES_PROTOCOL,
    boot_context_sha256, boot_services_digest_sha256, boot_user_services_digest_sha256,
    verify_boot_evidence, verify_boot_services_evidence, verify_boot_user_services_evidence,
};
use artifact_integrity::digest::Sha256Digest;
use artifact_integrity::user_service_inputs::policy::{
    AGGREGATE_PAYLOAD_SHA256, SPEC_IDENTITY_SHA256,
};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn context(nonce: &str) -> Sha256Digest {
    boot_context_sha256(
        nonce,
        &Sha256Digest::of(b"volume"),
        &Sha256Digest::of(b"witness"),
    )
    .unwrap()
}

fn console(lines: &[(&str, String)]) -> String {
    let mut text = String::from("[    0.100000] Booting Linux\r\n");
    for (phase, value) in lines {
        text.push_str(&format!("FRICO_COMPOSE_BOOT {NONCE} {phase} {value}\r\n"));
    }
    text.push_str("[    9.000001] reboot: Power down\r\n");
    text
}

#[test]
fn user_services_digest_binds_context_services_payload_and_spec() {
    assert_eq!(
        FOSS_COMPOSE_USER_SERVICES_PROTOCOL,
        "foss-compose-user-services-v1"
    );
    assert_eq!(
        BOOT_USER_SERVICES_FILE_CONTENT,
        b"foss-compose-user-services-v1\n"
    );
    assert_eq!(
        AGGREGATE_PAYLOAD_SHA256,
        "c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140"
    );
    assert_eq!(
        SPEC_IDENTITY_SHA256,
        "582f7de2d20f87ac747f84d70f2c3fc09cbdd070cd2124c6fbbdbc9ff4d9f1cb"
    );
    let ctx = context(NONCE);
    let svc = boot_services_digest_sha256(&ctx);
    let preimage = format!(
        "foss-compose-user-services-v1\n{}\n{}\n{AGGREGATE_PAYLOAD_SHA256}\n{SPEC_IDENTITY_SHA256}\nuser-payload\nuser-account\nuser-pam-session\nuser-manager\nuser-cgroup-delegation\nuser-bus\nuser-service\n",
        ctx.to_hex(),
        svc.to_hex(),
    );
    assert_eq!(preimage.lines().count(), 12);
    let usr = boot_user_services_digest_sha256(&ctx);
    assert_eq!(usr, Sha256Digest::of(preimage.as_bytes()));
    assert_ne!(usr, svc);
    assert_ne!(usr, ctx);
    assert_ne!(
        usr,
        boot_user_services_digest_sha256(&context("fedcba9876543210fedcba9876543210"))
    );
}

#[test]
fn user_services_evidence_requires_exact_order_and_refuses_cross_mode() {
    let ctx = context(NONCE);
    let svc = boot_services_digest_sha256(&ctx).to_hex();
    let usr = boot_user_services_digest_sha256(&ctx).to_hex();
    let c = ctx.to_hex();
    let good = console(&[
        ("handoff", c.clone()),
        ("services", svc.clone()),
        ("user-services", usr.clone()),
        ("pass", c.clone()),
    ]);
    assert_eq!(
        verify_boot_user_services_evidence(NONCE, &ctx, good.as_bytes()),
        Ok(())
    );
    // Older modes never accept a user-services marker.
    assert_eq!(
        verify_boot_services_evidence(NONCE, &ctx, good.as_bytes()),
        Err(BootEvidenceError::InvalidEvidence)
    );
    assert_eq!(
        verify_boot_evidence(NONCE, &ctx, good.as_bytes()),
        Err(BootEvidenceError::InvalidEvidence)
    );
    // Downgrade: services-only evidence cannot satisfy user-services mode.
    let services_only = console(&[
        ("handoff", c.clone()),
        ("services", svc.clone()),
        ("pass", c.clone()),
    ]);
    assert_eq!(
        verify_boot_user_services_evidence(NONCE, &ctx, services_only.as_bytes()),
        Err(BootEvidenceError::InvalidEvidence)
    );
    let truncated = console(&[
        ("handoff", c.clone()),
        ("services", svc.clone()),
        ("user-services", usr.clone()),
    ]);
    assert_eq!(
        verify_boot_user_services_evidence(NONCE, &ctx, truncated.as_bytes()),
        Err(BootEvidenceError::Incomplete)
    );
    // Swapped, duplicated, misplaced, or substituted markers.
    let invalid = [
        vec![
            ("handoff", c.clone()),
            ("user-services", usr.clone()),
            ("services", svc.clone()),
            ("pass", c.clone()),
        ],
        vec![
            ("handoff", c.clone()),
            ("services", svc.clone()),
            ("user-services", usr.clone()),
            ("user-services", usr.clone()),
            ("pass", c.clone()),
        ],
        vec![
            ("handoff", c.clone()),
            ("services", svc.clone()),
            ("pass", c.clone()),
            ("user-services", usr.clone()),
        ],
        vec![
            ("user-services", usr.clone()),
            ("handoff", c.clone()),
            ("services", svc.clone()),
            ("pass", c.clone()),
        ],
        vec![
            ("handoff", c.clone()),
            ("services", svc.clone()),
            ("user-services", usr[..63].to_owned()),
            ("pass", c.clone()),
        ],
        vec![
            ("handoff", c.clone()),
            ("services", svc.clone()),
            ("user_services", usr.clone()),
            ("pass", c.clone()),
        ],
    ];
    for case in invalid {
        assert_eq!(
            verify_boot_user_services_evidence(NONCE, &ctx, console(&case).as_bytes()),
            Err(BootEvidenceError::InvalidEvidence),
            "{case:?}"
        );
    }
    // A services digest, the context, or another run's digest in the user slot.
    for wrong in [
        svc.clone(),
        c.clone(),
        boot_user_services_digest_sha256(&context("fedcba9876543210fedcba9876543210")).to_hex(),
    ] {
        let case = console(&[
            ("handoff", c.clone()),
            ("services", svc.clone()),
            ("user-services", wrong),
            ("pass", c.clone()),
        ]);
        assert_eq!(
            verify_boot_user_services_evidence(NONCE, &ctx, case.as_bytes()),
            Err(BootEvidenceError::ContextMismatch)
        );
    }
    // A guest refusal is reported and never promoted by a later pass.
    let failed = console(&[
        ("handoff", c.clone()),
        ("services", svc.clone()),
        ("fail", "usr_bus".to_owned()),
        ("pass", c.clone()),
    ]);
    assert_eq!(
        verify_boot_user_services_evidence(NONCE, &ctx, failed.as_bytes()),
        Err(BootEvidenceError::GuestFailed("usr_bus".to_owned()))
    );
    let unclean = good.replace("reboot: Power down", "Kernel panic");
    assert_eq!(
        verify_boot_user_services_evidence(NONCE, &ctx, unclean.as_bytes()),
        Err(BootEvidenceError::UncleanShutdown)
    );
}
