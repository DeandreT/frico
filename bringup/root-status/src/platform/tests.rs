// SPDX-License-Identifier: MIT
use super::*;
use serde_json::json;

fn row(us: u64, suffix: &str) -> Value {
    json!({
        "_UID":"1000", "_SYSTEMD_USER_UNIT":"steamvr.service", "_TRANSPORT":"stdout",
        "__MONOTONIC_TIMESTAMP": us.to_string(), "MESSAGE":format!("{STEM} {suffix}"),
        "SYSLOG_IDENTIFIER":"vrserver", "_COMM":"vrserver", "_EXE":"/private/vrserver"
    })
}

fn tail(rows: &[Value]) -> String {
    let data: String = rows.iter().map(|r| format!("{r}\n")).collect();
    summarize(data.as_bytes()).unwrap()
}

#[test]
fn independent_properties() {
    let read = |bytes: &[u8]| property(Some(bytes), true);
    assert_eq!(read(b"pico,phoenix\0qcom,sm8250\0"), "phoenix/sm8250");
    assert_eq!(read(b"private\0pico,phoenix\0"), "other/phoenix");
    assert_eq!(read(b"linux,dummy-virt\0"), "virt");
    assert_eq!(property(Some(&b"PICO 4 (phoenix)\0"[..]), false), "pico4");
    assert_eq!(property(Some(&b"a\0b\0"[..]), false), "malformed");
    assert_eq!(property(None::<File>, true), "unavailable");
    assert_eq!(read(b""), "empty");
    for bad in [
        &b"a\0\0"[..],
        b"pico,phoenix",
        b"\xff\0",
        b"x\n\0",
        &[0; 4097],
    ] {
        assert_eq!(read(bad), "malformed");
    }
}

#[test]
fn separate_launches_and_journal_exe() {
    let mut a = row(14, "");
    a["_SYSTEMD_INVOCATION_ID"] = json!("first-private");
    a["_EXE"] = json!("/opt/steamvr/bin/linuxarm64/vrcompositor");
    a["MESSAGE"] = json!(format!("\x1b[1;31m❌ {STEM} pico,phoenix\x1b[0m").into_bytes());
    let mut b = row(33, "qcom,sm8250");
    b["_SYSTEMD_INVOCATION_ID"] = json!("next-private");
    assert_eq!(
        tail(&[b, row(20, "private"), a, row(30, "")]),
        "tail 4 0 4 empty/other/phoenix/sm8250 14/phoenix/vrcompositor 33/sm8250/unknown"
    );
    for (name, kind) in [
        ("qcom,kona-mtp", "kona-mtp"),
        ("valve,deckard", "deckard"),
        ("qcom,sm8650", "sm8650"),
        ("linux,dummy-virt", "virt"),
        ("SM8250", "bare8250"),
        ("pico,phoenix/private", "other"),
        ("pico,phoenix\tprivate", "malformed"),
    ] {
        assert_eq!(fatal(&format!("{STEM} {name}")), Some(kind));
    }
}

#[test]
fn exact_sentence_or_plain_model() {
    let ending = ". Maybe a new device to be added to the supported list?";
    for (model, expected) in [
        ("PICO 4 (phoenix)", "pico4"),
        ("linux,dummy-virt", "virt"),
        ("", "empty"),
        ("private", "other"),
    ] {
        for end in ["", ending] {
            let mut r = row(7, "");
            r["MESSAGE"] = json!(format!("\x1b[31m❌ {STEM} {model}{end}\x1b[0m").into_bytes());
            assert_eq!(
                tail(&[r]),
                format!("tail 1 0 1 {expected} 7/{expected}/unknown 7/{expected}/unknown")
            );
        }
    }
    for extra in [
        ". Maybe",
        &ending[..ending.len() - 1],
        &format!(" {ending}"),
        &format!("{ending} "),
        &format!("{ending}{ending}"),
        &format!("{ending}private"),
        &format!("private{ending}"),
    ] {
        assert!(matches!(
            fatal(&format!("{STEM} PICO 4 (phoenix){extra}")),
            Some("other" | "malformed")
        ));
    }
}

#[test]
fn never_assemble_a_split_sentence() {
    let mut continuation = row(2, "");
    continuation["MESSAGE"] = json!(ENDING);
    assert_eq!(
        tail(&[row(1, "PICO 4 (phoenix)"), continuation.clone()]),
        "tail 2 0 1 pico4 1/pico4/unknown 1/pico4/unknown"
    );
    continuation["MESSAGE"] = json!(&ENDING[7..]);
    assert_eq!(
        tail(&[row(1, "PICO 4 (phoenix). Maybe"), continuation]),
        "tail 2 0 1 other 1/other/unknown 1/other/unknown"
    );
    let mut split = row(1, &format!("PICO 4 (phoenix){ENDING}"));
    split["_LINE_BREAK"] = json!("nul");
    assert_eq!(
        tail(&[split, row(2, &format!("PICO 4 (phoenix)\n{ENDING}"))]),
        "tail 2 2 0 ? ? ?"
    );
}

#[test]
fn stripped_and_colored_empty_require_exact_stem() {
    let mut stripped = row(1, "");
    stripped["MESSAGE"] = json!(STEM);
    let mut colored = row(2, "");
    colored["MESSAGE"] = json!(format!("\x1b[31m❌ {STEM}\x1b[0m").into_bytes());
    assert_eq!(
        tail(&[stripped, colored, row(3, "")]),
        "tail 3 0 3 empty 1/empty/unknown 3/empty/unknown"
    );
    for text in [
        STEM[..STEM.len() - 1].to_owned(),
        format!("{STEM}pico,phoenix"),
        format!("{STEM}s"),
        format!("{STEM}: qcom,sm8250"),
        format!("{STEM}\tqcom,sm8250"),
        format!("{STEM}\x1b[0"),
    ] {
        assert_eq!(fatal(&text), None);
    }
}

#[test]
fn reject_foreign_or_incomplete_records() {
    for (field, value) in [
        ("_UID", json!("0")),
        ("_TRANSPORT", json!("journal")),
        ("_SYSTEMD_USER_UNIT", json!("steamvr-logs.service")),
        ("_LINE_BREAK", json!("line-max")),
        ("__MONOTONIC_TIMESTAMP", json!("-1")),
        ("MESSAGE", Value::Null),
        ("MESSAGE", json!([255])),
        ("MESSAGE", json!([256])),
        ("MESSAGE", json!(["private", "private"])),
        ("MESSAGE", json!(format!("private {STEM} pico,phoenix"))),
        ("MESSAGE", json!(format!("{STEM} pico,phoenix\nprivate"))),
        ("MESSAGE", json!(format!("{STEM} pico,phoenix\x1b["))),
        ("MESSAGE", json!(format!("{STEM} {}", "a".repeat(4096)))),
    ] {
        let mut bad = row(1, "pico,phoenix");
        bad[field] = value;
        assert_eq!(tail(&[bad]), "tail 1 1 0 ? ? ?");
    }
    assert_eq!(summarize(b"{\n"), None);
    assert_eq!(summarize(row(1, "private").to_string().as_bytes()), None);
    assert_eq!(tail(&[]), "tail 0 0 0 ? ? ?");
    let mut benign = row(1, "");
    benign["MESSAGE"] = json!("ordinary");
    assert_eq!(tail(&vec![benign; 512]), "limited 512 0 0 ? ? ?");
}
