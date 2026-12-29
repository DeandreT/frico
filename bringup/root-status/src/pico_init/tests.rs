// SPDX-License-Identifier: MIT
use super::*;
use serde_json::json;

const BOOT: &str = "1234567890abcdef1234567890abcdef";
const OPEN: [&str; 8] = [
    "begin",
    "compositor=ready",
    "instance-list=valid bytes=31 tokens=2",
    "instance=ok",
    "device-list=empty bytes=1 tokens=0",
    "device=ok",
    "output=selected adapters=3",
    "end=opened",
];

fn rows(messages: &[&str], attempt: u32) -> String {
    messages
        .iter()
        .map(|s| {
            format!(
                "{}\n",
                json!({
                    "_BOOT_ID":BOOT,"_UID":"1000","_SYSTEMD_USER_UNIT":UNIT,"_TRANSPORT":"stdout",
                    "_EXE":"/usr/bin/python3.12","_STREAM_ID":format!("{attempt:032x}"),
                    "_SYSTEMD_INVOCATION_ID":format!("{:032x}",attempt+100),
                    "__MONOTONIC_TIMESTAMP":"100","MESSAGE":format!("{PREFIX} {s}"),
                })
            )
        })
        .collect()
}

fn read(text: &str) -> Result<String> {
    summarize(text.as_bytes(), BOOT)
}

pub(crate) fn paired() -> String {
    read(
        &rows(&OPEN, 1)
            .replace("device=ok", "device=unsupported")
            .replace("end=opened", "end=open-failed"),
    )
    .unwrap()
}

#[test]
fn opened_partial_and_real_failures() {
    let missing_output = rows(&OPEN[..6], 1) + &rows(&["end=opened"], 1);
    assert_eq!(
        read(&missing_output).unwrap(),
        "partial ready valid/31/2 ok empty/1/0 ok ? ? opened"
    );
    assert_eq!(
        read(&missing_output.replace("device=ok", "device=failed")),
        Err(BAD)
    );
    assert_eq!(
        read(&rows(&OPEN, 1)).unwrap(),
        "complete ready valid/31/2 ok empty/1/0 ok selected/3 ? opened"
    );
    assert_eq!(
        paired(),
        "complete ready valid/31/2 ok empty/1/0 unsupported selected/3 ? open-failed"
    );
    for n in 1..8 {
        assert!(read(&rows(&OPEN[..n], 1)).unwrap().starts_with("partial "));
    }
    for (stage, outcome) in [
        ("enumeration=failed", "enumeration-failed"),
        ("graphics=absent", "graphics-absent"),
        ("selection=absent", "selection-absent"),
    ] {
        let mut events = OPEN[..4].to_vec();
        events.extend([stage, "end=open-failed"]);
        assert_eq!(
            read(&rows(&events, 1)).unwrap(),
            format!("complete ready valid/31/2 ok ? ? ? {outcome} open-failed")
        );
    }
    for (events, expected) in [
        (
            vec!["begin", "end=init-failed"],
            "complete ? ? ? ? ? ? ? init-failed",
        ),
        (
            vec!["begin", "compositor=missing-method", "end=open-failed"],
            "complete missing-method ? ? ? ? ? ? open-failed",
        ),
        (
            vec![
                "begin",
                "compositor=ready",
                "loader=failed",
                "end=open-failed",
            ],
            "complete ready ? ? ? ? ? loader-failed open-failed",
        ),
        (
            vec![
                "begin",
                "compositor=ready",
                "observation=unavailable",
                "end=opened",
            ],
            "partial ready ? ? ? ? ? unavailable opened",
        ),
    ] {
        assert_eq!(read(&rows(&events, 1)).unwrap(), expected);
    }
}

#[test]
fn classification_is_not_creation() {
    let normal = rows(&OPEN, 1);
    let replace = |s: &str| normal.replace("valid bytes=31 tokens=2", s);
    for (s, expected) in [
        ("valid bytes=8 tokens=1", "valid/8/1"),
        ("bad-token bytes=2 tokens=0", "bad-token/2/0"),
        ("bad-length bytes=1 tokens=0", "bad-length/1/0"),
    ] {
        let reply = read(&replace(s).replace("output=selected", "output=unavailable")).unwrap();
        assert!(reply.contains(expected) && reply.ends_with(" opened"));
    }
    for s in [
        "valid bytes=06 tokens=1",
        "valid bytes=6 tokens=1",
        "valid bytes=4097 tokens=1",
        "empty bytes=1 tokens=1",
        "bad-token bytes=1 tokens=0",
        "oversize bytes=4294967296 tokens=0",
        "absent bytes=0 tokens=0",
        "bad-length bytes=10 tokens=0",
        "valid bytes=31 tokens=2 private",
    ] {
        assert_eq!(read(&replace(s)), Err(BAD), "{s}");
    }
    for s in ["absent bytes=0 tokens=0", "oversize bytes=4097 tokens=0"] {
        let early = rows(
            &[
                "begin",
                "compositor=ready",
                &format!("instance-list={s}"),
                "end=open-failed",
            ],
            1,
        );
        assert!(read(&early).unwrap().starts_with("complete ready "));
    }
}

#[test]
fn invocation_and_stream_boundaries() {
    let noise = rows(&["begin"], 1).replace("PICO_INIT_V1 begin", "ordinary");
    assert_eq!(read(&(noise.repeat(56) + &rows(&OPEN, 1))), Err(AMBIGUOUS));
    assert_eq!(
        read(&(noise.repeat(56) + &rows(&OPEN, 2))).unwrap(),
        read(&rows(&OPEN, 2)).unwrap()
    );
    let first = rows(&OPEN, 1);
    let later = rows(&OPEN[..2], 2);
    assert_eq!(
        read(&(first.clone() + &later)).unwrap(),
        "partial ready ? ? ? ? ? ? ?"
    );
    assert_eq!(read(&(first.clone() + &later + &first)), Err(AMBIGUOUS));
    assert_eq!(
        read(&(first.clone() + &rows(&OPEN[1..], 2))),
        Err(AMBIGUOUS)
    );
    assert_eq!(read(&(later.clone() + &later)), Err(AMBIGUOUS));
    assert_eq!(
        read(&(first + &rows(&["begin"], 2).replace("PICO_INIT_V1 begin", "ordinary text")))
            .unwrap(),
        "missing"
    );
    let begin = rows(&["begin"], 1);
    let next = rows(&["compositor=ready"], 1);
    assert_eq!(
        read(&(begin.clone() + &next.replace(&format!("{:032x}", 1), &format!("{:032x}", 2)))),
        Err(AMBIGUOUS)
    );
    assert_eq!(
        read(&(begin.clone() + &next.replace("\"100\"", "\"99\""))),
        Err(AMBIGUOUS)
    );
    assert_eq!(read(&begin.repeat(65)), Err(BAD));
    assert_eq!(read("").unwrap(), "missing");
}

#[test]
fn no_untrusted_or_split_records() {
    let text = rows(&OPEN, 1);
    for (from, to) in [
        (BOOT, "foreign"),
        ("1000", "1001"),
        (UNIT, "steamvr.service"),
        ("stdout", "journal"),
        ("_SYSTEMD_INVOCATION_ID", "missing"),
        ("_STREAM_ID", "missing"),
        ("/usr/bin/python3.12", "/usr/bin/other"),
        ("\"MESSAGE\":", "\"_LINE_BREAK\":\"line-max\",\"MESSAGE\":"),
        ("\"MESSAGE\":", "\"MESSAGE\":\"private\",\"MESSAGE\":"),
        ("\"PICO_INIT_V1 begin\"", "null"),
        ("\"PICO_INIT_V1 begin\"", "[1,2]"),
        ("instance=ok", "device=ok"),
        ("output=selected adapters=3", "output=other adapters=1"),
        ("end=opened", "end=init-failed"),
        ("begin", "x PICO_INIT_V1 begin"),
    ] {
        assert!(read(&text.replace(from, to)).is_err(), "{from}");
    }
    assert_eq!(read(text.trim_end()), Err(BAD));
    let split = rows(&["begin"], 1)
        .replace("PICO_INIT_V1 begin", "noise")
        .replace("\"MESSAGE\":", "\"_LINE_BREAK\":\"nul\",\"MESSAGE\":");
    assert_eq!(read(&(split + &text)), Err(AMBIGUOUS));
}
