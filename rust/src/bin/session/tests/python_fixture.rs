// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! A JSON adapter compiled only into the Rust test executable.

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Value, json};

use super::*;

#[derive(Deserialize)]
struct Request {
    root: PathBuf,
    env: Environment,
    uid: u32,
    machine: String,
    pid: u32,
    now: f64,
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Action {
    Inspect {
        char_nodes: BTreeMap<String, [u32; 2]>,
        forwarded: Vec<String>,
        blocked_services: bool,
    },
    Firmware,
    Services {
        fan: Option<BTreeMap<String, String>>,
        battery: Option<BTreeMap<String, String>>,
        failed: Option<String>,
    },
}

#[test]
#[ignore = "driven by the standalone Python fixture suite"]
fn run_python_fixture() {
    if std::env::var_os("STANDALONE_FIXTURE_REQUEST").is_none() {
        // A general nextest --run-ignored all does not drive this transport.
        return;
    }
    let request: Request = serde_json::from_reader(io::stdin().lock()).unwrap();
    let path = request.root.canonicalize().unwrap();
    assert_ne!(
        path,
        Path::new("/"),
        "fixture requests must not inspect the installed root"
    );
    let root = Root::open(&path).unwrap();
    let response = match request.action {
        Action::Inspect {
            char_nodes,
            forwarded,
            blocked_services,
        } => {
            let root = root.with_char_fixture(char_nodes);
            let report = inspect(
                &root,
                &request.env,
                Observations {
                    uid: request.uid,
                    machine: &request.machine,
                    pid: request.pid,
                    now: request.now,
                    service: if blocked_services {
                        services::Source::Blocked
                    } else {
                        services::Source::Fixture
                    },
                },
            );
            let launch = report.exec_spec().map(|mut command| {
                command.args(forwarded);
                let wrapper = command.get_program().to_str().unwrap();
                let argv: Vec<_> = std::iter::once(wrapper)
                    .chain(command.get_args().map(|arg| arg.to_str().unwrap()))
                    .collect();
                let env: BTreeMap<_, _> = command
                    .get_envs()
                    .map(|(key, value)| (key.to_str().unwrap(), value.unwrap().to_str().unwrap()))
                    .collect();
                json!({ "wrapper": wrapper, "argv": argv, "env": env })
            });
            let mut response = serde_json::to_value(report).unwrap();
            response["_fixture_exec"] = launch.unwrap_or(Value::Null);
            response
        }
        Action::Firmware => firmware::fixture_adreno(&root),
        Action::Services {
            fan,
            battery,
            failed,
        } => {
            let source = |props| failed.clone().map_or(Ok(props), Err);
            json!({
                "fan": services::Service::Fan.observe_fixture_properties(&root, source(fan)),
                "battery": services::Service::Battery.observe_fixture_properties(&root, source(battery))
            })
        }
    };
    println!("STANDALONE_FIXTURE_JSON={response}");
}
