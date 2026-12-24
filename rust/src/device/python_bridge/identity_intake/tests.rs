// SPDX-License-Identifier: MIT

use serde_json::{Value, json};

use super::super::run;

fn request(inputs: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"operation": "classify_intake_identity", "inputs": inputs}))
        .expect("synthetic identity input")
}

#[test]
fn empty_intake_checks_capability_without_granting_identity() {
    let bytes = request(json!({"properties": {}, "dt_compatible": []}));
    let reply = serde_json::to_value(run(bytes.as_slice()).expect("supported intake op")).unwrap();
    assert_eq!(
        reply,
        json!({
            "protocol": "frico.assessment.bridge.v1",
            "result": {
                "schema": "frico.identity-intake.v1",
                "verdict": {
                    "status": "unverified_identity",
                    "allowed": false,
                    "matched_signals": [],
                    "reason": "missing_core"
                }
            }
        })
    );
}

#[test]
fn intake_request_rejects_extra_authority_and_oversize_evidence() {
    for input in [
        json!({"properties": {}, "dt_compatible": [], "root_fd": 3}),
        json!({"properties": {}, "dt_compatible": [], "adb": "/private/sentinel"}),
        json!({"properties": {"ro.serialno": "sentinel"}, "dt_compatible": []}),
        json!({"properties": {"ro.product.model": "界".repeat(161)}, "dt_compatible": []}),
        json!({"properties": {"ro.product.model": "PICO\n4"}, "dt_compatible": []}),
        json!({"properties": {}, "dt_compatible": vec!["pico,phoenix"; 13]}),
        json!({"properties": {}, "dt_compatible": ["a".repeat(97)]}),
    ] {
        let error = run(request(input).as_slice()).err().expect("must refuse");
        assert_eq!(error.code(), "INVALID_ASSESSMENT_REQUEST");
        assert!(!error.to_string().contains("sentinel"));
    }
    let mut oversized = request(json!({"properties": {}, "dt_compatible": []}));
    oversized.resize(super::REQUEST_LIMIT + 1, b' ');
    assert_eq!(
        run(oversized.as_slice()).err().expect("oversize").code(),
        "INVALID_ASSESSMENT_REQUEST"
    );
}
