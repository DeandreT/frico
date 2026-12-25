// SPDX-License-Identifier: MIT

use serde_json::{Value, json};

use super::super::run;
use super::*;

fn request(inputs: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"operation": "evaluate_steam_launch", "inputs": inputs}))
        .expect("synthetic steam launch input")
}

fn candidate_service(path: &str, argument_status: &str, payload: Value, shebang: bool) -> Value {
    json!({
        "unit": "ok",
        "directives": {
            "status": "ok",
            "edges": [0, 0, 0],
            "exec": {"kind": "candidate", "path": path, "argument_status": argument_status}
        },
        "launcher": "matched",
        "payload": payload,
        "shebang": shebang
    })
}

fn satisfied_graph() -> Value {
    json!({
        "target_unit": "ok",
        "target": {"status": "ok", "edges": [WANTS, 0, 0], "exec": {"kind": "missing"}},
        "links": [
            {"kind": "link", "service": 0, "edge": "requires"},
            {"kind": "link", "service": 1, "edge": "requires"},
            {"kind": "link", "service": 2, "edge": "wants"}
        ],
        "services": [
            candidate_service("main", "ok", json!("ok_aarch64"), false),
            candidate_service("main", "ok", json!("ok_aarch64"), false),
            candidate_service("main", "ok", json!("ok_aarch64"), false)
        ],
        "vr_payloads": ["ok_aarch64", "ok_aarch64"],
        "client_binary": "ok_aarch64",
        "bootstrap": "not_observed"
    })
}

#[test]
fn folds_continuations_comments_and_exec_reset_across_batches() {
    let mut state = Directives::default();
    state.parse_document(
        Unit::Gamescope,
        "[Service]\nExecStart=/bin/sh\nExecStart=/bin/sh\n",
    );
    assert!(matches!(state.exec, Exec::Multiple));
    state.parse_document(
        Unit::Gamescope,
        "[Service]\nExecStart=\nExecStart=/bin/gamescope \\\r\n; ignored\r\n--backend=openvr -- --backend=drm\n",
    );
    assert!(matches!(
        state.exec,
        Exec::Candidate {
            path: PathChoice::Bin,
            argument_status: Status::Ok
        }
    ));
    assert_eq!(state.status, Status::Ok);
}

#[test]
fn retains_edges_before_a_directive_refusal() {
    let mut state = Directives::default();
    state.parse_document(
        Unit::Target,
        "[Unit]\nWants=unrelated.service gamescope-session.service\u{1c}steam.service ${dynamic}\nRequires=steamvr.service",
    );
    assert_eq!(state.status, Status::UnsupportedDependencySyntax);
    assert_eq!(state.edges, [WANTS, 0, WANTS]);
}

#[test]
fn refuses_wrappers_and_checks_alias_before_arguments() {
    assert!(matches!(
        command(2, "/usr/bin/env /usr/bin/steam -vrgamepadui"),
        Exec::UnsupportedLauncher
    ));
    let mut service = Service {
        unit: Status::Ok,
        directives: Directives {
            exec: command(2, "/usr/bin/steam"),
            ..Directives::default()
        },
        launcher: Launcher::WrongPath,
        payload: None,
        shebang: false,
    };
    assert_eq!(service.status().unwrap(), Status::UnsupportedLauncher);
    service.launcher = Launcher::Matched;
    assert_eq!(service.status().unwrap(), Status::MissingSteamVrUiArgument);
}

#[test]
fn verdict_distinguishes_satisfied_inconclusive_and_blocked_precedence() {
    let reply = serde_json::to_value(
        run(request(json!({"phase": "verdict", "graph": satisfied_graph()})).as_slice())
            .expect("satisfied graph"),
    )
    .unwrap();
    assert_eq!(
        reply,
        json!({
            "protocol": "frico.assessment.bridge.v1",
            "result": {
                "status": "static_launch_contract_satisfied",
                "passed": true,
                "runtime_verified": false,
                "inputs_executed": false,
                "issue": null,
                "target": {
                    "status": "ok",
                    "edges": {
                        "gamescope-session.service": ["requires", "wants"],
                        "steamvr.service": ["requires"],
                        "steam.service": ["wants"]
                    }
                },
                "services": {
                    "gamescope-session.service": "ok_aarch64",
                    "steamvr.service": "ok_aarch64",
                    "steam.service": "ok_aarch64"
                },
                "steamvr_binaries": {
                    "vrserver": "ok_aarch64",
                    "vrcompositor": "ok_aarch64"
                },
                "steam_client": "arm64_present"
            }
        })
    );

    // Unsupported-only findings (including shebang wrappers and bootstrap-only) are inconclusive.
    let mut inconclusive = satisfied_graph();
    inconclusive["services"][0] = candidate_service("main", "ok", json!("not_elf"), true);
    inconclusive["vr_payloads"][0] = json!("unsupported_payload_link");
    inconclusive["client_binary"] = json!("missing");
    inconclusive["bootstrap"] = json!("zstd_prefix");
    let reply = serde_json::to_value(
        run(request(json!({"phase": "verdict", "graph": inconclusive})).as_slice())
            .expect("inconclusive graph"),
    )
    .unwrap();
    assert_eq!(reply["result"]["status"], "inconclusive");
    assert_eq!(reply["result"]["passed"], false);
    assert_eq!(
        reply["result"]["services"]["gamescope-session.service"],
        "unsupported_launcher"
    );
    assert_eq!(reply["result"]["steam_client"], "bootstrap_only");

    // Any hard blocker overrides inconclusive findings, and invalid link stops later edges.
    let mut blocked = satisfied_graph();
    blocked["target"]["edges"] = json!([0, 0, 0]);
    blocked["links"] = json!([
        {"kind": "link", "service": 0, "edge": "wants"},
        {"kind": "invalid_link"},
        {"kind": "link", "service": 2, "edge": "wants"}
    ]);
    blocked["services"][1]["unit"] = json!("escaping_symlink");
    blocked["services"][1]["directives"] =
        json!({"status": "ok", "edges": [0, 0, 0], "exec": {"kind": "missing"}});
    blocked["services"][1]["launcher"] = json!("not_observed");
    blocked["services"][1]["payload"] = Value::Null;
    blocked["client_binary"] = json!("missing");
    blocked["bootstrap"] = json!("zstd_prefix");
    let reply = serde_json::to_value(
        run(request(json!({"phase": "verdict", "graph": blocked})).as_slice())
            .expect("blocked graph"),
    )
    .unwrap();
    assert_eq!(reply["result"]["status"], "blocked");
    assert_eq!(reply["result"]["passed"], false);
    assert_eq!(
        reply["result"]["target"]["status"],
        "invalid_dependency_link"
    );
    assert_eq!(
        reply["result"]["target"]["edges"],
        json!({
            "gamescope-session.service": ["wants"],
            "steamvr.service": [],
            "steam.service": []
        })
    );
    assert_eq!(
        reply["result"]["services"]["steamvr.service"],
        "escaping_symlink"
    );
}

#[test]
fn bridge_rejects_oversized_unknown_and_inconsistent_requests() {
    let mut bad_shebang = satisfied_graph();
    bad_shebang["services"][0]["shebang"] = json!(true);

    let mut missing_launcher = satisfied_graph();
    missing_launcher["services"][0]["launcher"] = json!("not_observed");

    let mut bad_bootstrap = satisfied_graph();
    bad_bootstrap["bootstrap"] = json!("zstd_prefix");

    let mut bad_target_unit = satisfied_graph();
    bad_target_unit["target_unit"] = json!("wrong_gamescope_backend");

    let mut too_many_links = satisfied_graph();
    too_many_links["links"] = Value::Array(vec![
        json!({"kind": "link", "service": 0, "edge": "wants"});
        37
    ]);

    for input in [
        json!({"phase": "directives", "unit": "target", "documents": [], "root_fd": 3}),
        json!({"phase": "directives", "unit": "target", "documents": ["[Unit]\n\0sentinel"]}),
        json!({"phase": "directives", "unit": "target", "documents": vec!["[Unit]\n"; 130]}),
        json!({"phase": "verdict", "graph": bad_shebang}),
        json!({"phase": "verdict", "graph": missing_launcher}),
        json!({"phase": "verdict", "graph": bad_bootstrap}),
        json!({"phase": "verdict", "graph": bad_target_unit}),
        json!({"phase": "verdict", "graph": too_many_links}),
    ] {
        let error = run(request(input).as_slice()).err().expect("must refuse");
        assert_eq!(error.code(), "INVALID_ASSESSMENT_REQUEST");
        assert!(!error.to_string().contains("sentinel"));
    }

    let mut oversized_verdict = request(json!({"phase": "verdict", "graph": satisfied_graph()}));
    oversized_verdict.resize(MAX_VERDICT_REQUEST + 1, b' ');
    assert_eq!(
        run(oversized_verdict.as_slice())
            .err()
            .expect("oversized verdict")
            .code(),
        "INVALID_ASSESSMENT_REQUEST"
    );
}
