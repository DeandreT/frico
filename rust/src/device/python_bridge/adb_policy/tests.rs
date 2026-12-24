// SPDX-License-Identifier: MIT

use serde_json::{Value, json};

use super::super::run;

fn envelope(evidence: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"operation": "evaluate_adb_policy", "inputs": evidence})).unwrap()
}

fn decision(evidence: Value) -> Value {
    let reply = run(envelope(evidence).as_slice()).expect("synthetic policy reply");
    let value = serde_json::to_value(reply).unwrap();
    assert_eq!(value["protocol"], "frico.assessment.bridge.v1");
    assert_eq!(value["result"]["schema"], "frico.adb-policy.v1");
    value["result"]["decision"].clone()
}

#[test]
fn environment_refuses_in_socket_host_port_order() {
    for (socket, remote, port, expected) in [
        (
            json!(null),
            false,
            json!(null),
            json!({"kind":"allow_environment"}),
        ),
        (
            json!({"loopback": false, "port": {"bits":17}}),
            true,
            json!({"bits":0}),
            json!({"kind":"stop","reason":"socket_endpoint"}),
        ),
        (
            json!({"loopback": true, "port": {"bits":17}}),
            true,
            json!({"bits":0}),
            json!({"kind":"stop","reason":"socket_port"}),
        ),
        (
            json!(null),
            true,
            json!({"bits":0}),
            json!({"kind":"stop","reason":"remote_host"}),
        ),
        (
            json!(null),
            false,
            json!({"bits":null}),
            json!({"kind":"stop","reason":"server_port"}),
        ),
    ] {
        assert_eq!(
            decision(
                json!({"step":"environment","socket":socket,"remote_host":remote,"server_port":port})
            ),
            expected
        );
    }
}

#[test]
fn selecting_checks_ambiguity_before_state_and_returns_only_index() {
    assert_eq!(
        decision(json!({
            "step":"select", "selection":{"mode":"single"},
            "rows":[[0,"non_usb","device"],[1,"listed_usb","device"]]
        })),
        json!({"kind":"target","index":1,"next":"recheck_state"})
    );
    assert_eq!(
        decision(json!({
            "step":"select", "selection":{"mode":"single"},
            "rows":[[0,"listed_usb","unauthorized"],[0,"unverified","device"]]
        })),
        json!({"kind":"stop","reason":"ambiguous_usb"})
    );
    assert_eq!(
        decision(json!({
            "step":"select", "selection":{"mode":"explicit","group":0},
            "rows":[[0,"non_usb","unauthorized"],[0,"unverified","device"]]
        })),
        json!({"kind":"stop","reason":"duplicate_explicit"})
    );
}

#[test]
fn physical_evidence_and_recheck_each_gate_the_next_action() {
    for (input, expected) in [
        (
            json!({"step":"devpath","evidence":"absent"}),
            json!({"kind":"query_host_features"}),
        ),
        (
            json!({"step":"devpath","evidence":"conflicts"}),
            json!({"kind":"stop","reason":"conflicting_devpath"}),
        ),
        (
            json!({"step":"host_features","libusb":true}),
            json!({"kind":"confirm_usb_serial"}),
        ),
        (
            json!({"step":"usb_confirmation","exact_match":false}),
            json!({"kind":"stop","reason":"unverified_usb"}),
        ),
        (
            json!({"step":"state_recheck","authorized":false}),
            json!({"kind":"stop","reason":"state_recheck"}),
        ),
        (
            json!({"step":"state_recheck","authorized":true}),
            json!({"kind":"verified"}),
        ),
    ] {
        assert_eq!(decision(input), expected);
    }
}

#[test]
fn policy_rejects_unbounded_or_extraneous_evidence() {
    for input in [
        json!({"step":"state_recheck","authorized":true,"fd":3}),
        json!({"step":"usb_confirmation","exact_match":true,"serial":"fixture"}),
        json!({"step":"environment","remote_host":false,"socket":{"loopback":true,"port":{"bits":16},"path":"fixture"}}),
        json!({"step":"select","selection":{"mode":"single"},"rows":[[1,"listed_usb","device"]]}),
        json!({"step":"select","selection":{"mode":"explicit","group":1},"rows":[[0,"listed_usb","device"],[0,"listed_usb","device"]]}),
        json!({"step":"select","selection":{"mode":"single"},"rows":vec![json!([0,"listed_usb","device"]); super::MAX_ROWS + 1]}),
    ] {
        let error = run(envelope(input).as_slice()).err().expect("must refuse");
        assert_eq!(error.code(), "INVALID_ASSESSMENT_REQUEST");
        assert!(!error.to_string().contains("fixture"));
    }
    let mut oversized = envelope(json!({"step":"state_recheck","authorized":true}));
    oversized.resize(super::REQUEST_LIMIT + 1, b' ');
    assert_eq!(
        run(oversized.as_slice()).err().expect("must refuse").code(),
        "INVALID_ASSESSMENT_REQUEST"
    );
}
