// SPDX-License-Identifier: MIT
use super::*;
use serde_json::{Value, json};

const HEADER: &str = "Process 23 (vrcompositor) of user 1000 dumped core.";
const ARCH: &str = "ELF object binary architecture: AARCH64\n";
const HELPER: &str = "oc_fatal_error (libArcturusPerception.so + 0x1)";

fn message(caller: &str) -> String {
    format!(
        "{HEADER}\n\nModule example without build-id.\nStack trace of thread 45:\n\
        #0  0x0000000000000001 __pthread_kill_implementation (libc.so.6 + 0x1)\n\
        #1  0x0000000000000001 raise (libc.so.6 + 0x1)\n\
        #2  0x0000000000000001 abort (libc.so.6 + 0x1)\n\
        #3  0x0000000000000001 {caller}\n{ARCH}"
    )
}

fn row(message: &str) -> Value {
    json!({
        "MESSAGE_ID":"fc2e22bc6ee647b6b90729ab34a250b1", "_TRANSPORT":"journal",
        "_SYSTEMD_UNIT":"systemd-coredump@0-1-2.service",
        "COREDUMP_USER_UNIT":"steamvr.service", "COREDUMP_UID":"1000",
        "COREDUMP_SIGNAL":"6", "COREDUMP_COMM":"vrcompositor",
        "COREDUMP_EXE":"/opt/steamvr/bin/linuxarm64/vrcompositor",
        "COREDUMP_PID":"23", "MESSAGE":message
    })
}

fn line(row: Value) -> String {
    format!("{row}\n")
}

#[test]
fn stock_query_is_bounded_and_selective() {
    let args = query();
    assert_eq!(
        &args[..7],
        &[
            "/usr/bin/timeout",
            "-k",
            "1",
            "4",
            "/usr/bin/prlimit",
            "--as=268435456",
            "--"
        ]
    );
    assert!(args.contains(&"--boot") && args.contains(&"--all") && args.contains(&"--lines=16"));
    assert!(args.ends_with(&FILTERS));
    let fields = args
        .iter()
        .find_map(|s| s.strip_prefix("--output-fields="))
        .unwrap();
    assert_eq!(
        fields,
        "MESSAGE_ID,_TRANSPORT,_SYSTEMD_UNIT,COREDUMP_USER_UNIT,COREDUMP_UID,COREDUMP_SIGNAL,COREDUMP_COMM,COREDUMP_EXE,COREDUMP_PID,COREDUMP_TRUNCATED,MESSAGE"
    );
}

pub(crate) fn fixture() -> String {
    let mut cut = row(&message(HELPER));
    cut["COREDUMP_TRUNCATED"] = json!("1");
    let data = [
        row(HEADER),
        cut,
        row(&message(HELPER).replace("#1 ", "#9 ")),
        row(&message("n/a (libArcturusPerception.so + 0x1)")),
        row(&message("other (other.so + 0x1)")),
        row(&message(HELPER)),
    ]
    .map(line)
    .concat();
    summarize(data.as_bytes()).unwrap()
}

#[test]
fn intact_chain_and_adjacent_caller() {
    assert_eq!(fixture(), "6 1 1 1 1 2 3 1");
    let good = message(HELPER);
    for msg in [
        good.clone(),
        good.replace("oc_fatal_error", "oc_assert_failure")
            .replace("raise ", "__GI_raise "),
        good.replace("Module example", &format!("Module {}", "a".repeat(200_000))),
        good.replace("__pthread_kill_implementation", "pthread_kill")
            .replace("raise ", "gsignal "),
    ] {
        assert_eq!(record(line(row(&msg)).as_bytes()), Some(Perception));
    }
    for caller in [
        "other (libArcturusPerception.so + 0x1)",
        "oc_fatal_error (other.so + 0x1)",
        "oc_fatal_error_extra (libArcturusPerception.so + 0x1)",
    ] {
        assert_eq!(record(line(row(&message(caller))).as_bytes()), Some(Named));
    }
}

#[test]
fn no_inference_from_metadata_other_threads_or_later_frames() {
    let other = message("other (other.so + 0x1)");
    let later = format!("#4  0x0000000000000001 {HELPER}\n{ARCH}");
    let second = format!("\nStack trace of thread 56:\n#0  0x0000000000000001 {HELPER}\n{ARCH}");
    for msg in [
        other.replace(ARCH, &later),
        other.replace(ARCH, &second),
        other.replace("Module example", &format!("Module {HELPER}")),
    ] {
        assert_eq!(record(line(row(&msg)).as_bytes()), Some(Named));
    }
    let good = message(HELPER);
    for msg in [
        good.replace("#0 ", "#1 "), good.replace("#3 ", "#2 "), good.replace("#2 ", "#4 "),
        good.replace("abort ", "abort_extra "), good.replace("raise ", "n/a "),
        good.replace("libc.so.6", "other.so"), good.replace("23 (", "24 ("),
        good.replace(ARCH, ""), good.replace(ARCH, &second.replace("56:", "45:")),
        good.replace(ARCH, "#4  0x0000000000000001 abort (libc.so.6 + 0x1)\nELF object binary architecture: AARCH64\n"),
        good.replace("Stack trace", "Stack trace of thread 88:\n#0  0x0000000000000001 other (libc.so.6 + 0x1)\n\nStack trace"),
        good.replace("Module example", "FATAL ERROR: Expecting only to run on either SM8650 or SM8250 but got platform"),
        good.replace("0x0000000000000001", "0x1"),
    ] {
        assert!(!matches!(record(line(row(&msg)).as_bytes()), Some(Named | Perception)));
    }
}

#[test]
fn strict_victim_and_ambiguous_fields() {
    let good = row(&message(HELPER));
    for key in [
        "MESSAGE_ID",
        "_TRANSPORT",
        "COREDUMP_USER_UNIT",
        "COREDUMP_UID",
        "COREDUMP_SIGNAL",
        "COREDUMP_COMM",
        "COREDUMP_EXE",
    ] {
        let mut bad = good.clone();
        bad[key] = json!("other");
        assert_eq!(summarize(line(bad).as_bytes()), None);
    }
    for key in [
        "MESSAGE",
        "COREDUMP_PID",
        "COREDUMP_TRUNCATED",
        "_SYSTEMD_UNIT",
    ] {
        let mut bad = good.clone();
        bad[key] = json!([good[key], good[key]]);
        assert_eq!(record(line(bad).as_bytes()), Some(Ambiguous));
    }
    let duplicate = line(good.clone()).replacen('{', "{\"MESSAGE\":\"private\",", 1);
    assert_eq!(record(duplicate.as_bytes()), Some(Ambiguous));
    let mut missing = good;
    missing["MESSAGE"] = Value::Null;
    assert_eq!(record(line(missing.clone()).as_bytes()), Some(Truncated));
    missing.as_object_mut().unwrap().remove("MESSAGE");
    assert_eq!(record(line(missing).as_bytes()), Some(Missing));
}

#[test]
fn no_partial_results_on_overflow_or_bad_framing() {
    let one = line(row(&message(HELPER)));
    assert_eq!(summarize(b"").unwrap(), "0 0 0 0 0 0 0 0");
    assert_eq!(
        summarize(one.repeat(16).as_bytes()).unwrap(),
        "16 0 0 0 0 16 16 16"
    );
    assert!(summarize(one.repeat(17).as_bytes()).is_none());
    assert!(summarize(one.trim_end().as_bytes()).is_none());
    assert!(summarize(format!("{one}private\n").as_bytes()).is_none());
    assert!(summarize(&vec![b'\n'; LIMIT + 1]).is_none());
}

#[test]
fn first_thread_budget_and_elision() {
    let mut msg = message(HELPER).strip_suffix(ARCH).unwrap().to_owned();
    for i in 4..64 {
        msg.push_str(&format!(
            "#{i:<2} 0x0000000000000001 other (other.so + 0x1)\n"
        ));
    }
    msg.push_str(ARCH);
    assert_eq!(record(line(row(&msg)).as_bytes()), Some(Truncated));
    let long = message(HELPER).replace(
        "Module example",
        &format!("Module {}", "x".repeat(1024 * 1024)),
    );
    assert_eq!(record(line(row(&long)).as_bytes()), Some(Truncated));
    let cut = message(HELPER).replace(&format!("\n{ARCH}"), ARCH);
    assert_eq!(record(line(row(&cut)).as_bytes()), Some(Truncated));
    let binary = line(row(HEADER)).replace(
        &format!("\"{HEADER}\""),
        &format!("[{}0]", "1,".repeat(100_000)),
    );
    assert_eq!(record(binary.as_bytes()), Some(Ambiguous));
}
