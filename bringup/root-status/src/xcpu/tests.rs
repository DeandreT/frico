// SPDX-License-Identifier: MIT
use super::*;
use serde_json::{Value, json};

fn table() -> String {
    // Generate Phoenix proc_pid_limits columns, including padding and final LF.
    let mut text = String::new();
    for (label, soft, hard, units) in [
        ("Limit", "Soft Limit", "Hard Limit", "Units"),
        ("Max cpu time", "unlimited", "unlimited", "seconds"),
        ("Max file size", "123456", "123456", "bytes"),
        ("Max data size", "unlimited", "unlimited", "bytes"),
        ("Max stack size", "8388608", "unlimited", "bytes"),
        ("Max core file size", "0", "unlimited", "bytes"),
        ("Max resident set", "unlimited", "unlimited", "bytes"),
        ("Max processes", "1024", "1024", "processes"),
        ("Max open files", "1024", "4096", "files"),
        ("Max locked memory", "8388608", "8388608", "bytes"),
        ("Max address space", "unlimited", "unlimited", "bytes"),
        ("Max file locks", "unlimited", "unlimited", "locks"),
        ("Max pending signals", "1024", "1024", "signals"),
        ("Max msgqueue size", "819200", "819200", "bytes"),
        ("Max nice priority", "0", "0", ""),
        ("Max realtime priority", "0", "0", ""),
        ("Max realtime timeout", "1100000", "200000", "us"),
    ] {
        text.push_str(&format!("{label:25} {soft:20} {hard:20} {units:10}\n"));
    }
    text
}

fn row() -> Value {
    json!({
        "MESSAGE_ID":"fc2e22bc6ee647b6b90729ab34a250b1", "_TRANSPORT":"journal",
        "_SYSTEMD_UNIT":"systemd-coredump@0-17-0.service",
        "_EXE":"/usr/lib/systemd/systemd-coredump",
        "COREDUMP_USER_UNIT":"steamvr.service","COREDUMP_UID":"1000",
        "COREDUMP_SIGNAL":"24","COREDUMP_COMM":"vrcompositor",
        "COREDUMP_EXE":"/opt/steamvr/bin/linuxarm64/vrcompositor",
        "__MONOTONIC_TIMESTAMP":"1234000","COREDUMP_PROC_LIMITS":table()
    })
}

fn reply(row: Value) -> String {
    summarize(format!("{row}\n").as_bytes()).unwrap()
}

pub(crate) fn fixture() -> String {
    reply(row())
}

#[test]
fn only_selected_columns() {
    assert_eq!(fixture(), "1 1 1234000 unlimited/unlimited 1100000/200000");
    let mut r = row();
    r["COREDUMP_PROC_LIMITS"] =
        json!(table().replace("unlimited           ", "0                   "));
    assert_eq!(reply(r.clone()), "1 1 1234000 0/0 1100000/200000");
    r.as_object_mut().unwrap().remove("COREDUMP_PROC_LIMITS");
    assert_eq!(reply(r.clone()), "1 1 1234000 absent absent");
    r["COREDUMP_PROC_LIMITS"] = Value::Null;
    assert_eq!(reply(r.clone()), "1 1 1234000 unusable unusable");
    r["COREDUMP_PROC_LIMITS"] = json!(table().trim_end());
    assert_eq!(reply(r.clone()), "1 1 1234000 unusable unusable");
    r["COREDUMP_PROC_LIMITS"] = json!(table().split("Max realtime timeout").next().unwrap());
    assert_eq!(reply(r.clone()), "1 1 1234000 unlimited/unlimited absent");
    r["__MONOTONIC_TIMESTAMP"] = json!("private");
    r["COREDUMP_PROC_LIMITS"] = json!(table().replace("seconds", "minutes"));
    assert_eq!(reply(r.clone()), "1 1 unknown unusable 1100000/200000");
    r["COREDUMP_PROC_LIMITS"] = json!(format!("{}{}\n", table(), table().lines().last().unwrap()));
    assert_eq!(
        reply(r.clone()),
        "1 1 unknown unlimited/unlimited ambiguous"
    );
    for bad in [
        table().replace("1100000", "private"),
        table().replace("1100000", "-100000"),
        table().replace("us ", "ms "),
    ] {
        r["COREDUMP_PROC_LIMITS"] = json!(bad);
        assert_eq!(reply(r.clone()), "1 1 unknown unlimited/unlimited unusable");
    }
    assert_eq!(value("18446744073709551615"), None);
    assert_eq!(value("18446744073709551616"), None);
}

#[test]
fn provenance_and_ambiguity() {
    for key in FILTERS
        .iter()
        .map(|f| f.split_once('=').unwrap().0)
        .chain(["_SYSTEMD_UNIT", "_EXE"])
    {
        let mut r = row();
        r[key] = json!("private");
        assert_eq!(reply(r.clone()), "1 0");
        r.as_object_mut().unwrap().remove(key);
        assert_eq!(reply(r), "1 0");
    }
    let mut r = row();
    r["_SYSTEMD_UNIT"] = json!("systemd-coredump@private.service");
    assert_eq!(reply(r.clone()), "1 0");
    assert_eq!(
        summarize(format!("{r}\n{}\n", row()).as_bytes()).unwrap(),
        "2 1"
    );
    r = row();
    r["COREDUMP_PROC_LIMITS"] = json!([table(), table()]);
    assert_eq!(reply(r), "1 0");
    let duplicate = format!("{{\"COREDUMP_SIGNAL\":\"24\",{}\n", &row().to_string()[1..]);
    assert_eq!(summarize(duplicate.as_bytes()).unwrap(), "1 0");
}

#[test]
fn bounded_tail_and_fields() {
    let args = query();
    assert!(args.contains(&"--lines=8") && args.contains(&"--boot"));
    assert_eq!(
        args.iter()
            .find(|s| s.starts_with("--output-fields="))
            .unwrap(),
        &"--output-fields=MESSAGE_ID,_TRANSPORT,_SYSTEMD_UNIT,_EXE,COREDUMP_USER_UNIT,COREDUMP_UID,COREDUMP_SIGNAL,COREDUMP_COMM,COREDUMP_EXE,COREDUMP_PROC_LIMITS"
    );
    assert!(args.ends_with(&FILTERS));
    let line = format!("{}\n", row());
    assert_eq!(summarize(b"").unwrap(), "0 0");
    assert_eq!(summarize(line.repeat(8).as_bytes()).unwrap(), "8 8");
    assert!(summarize(line.repeat(9).as_bytes()).is_none());
    assert!(summarize(line.trim_end().as_bytes()).is_none());
    assert!(summarize(b"{\n").is_none());
    assert!(summarize(&vec![b'\n'; BYTES + 1]).is_none());
}
