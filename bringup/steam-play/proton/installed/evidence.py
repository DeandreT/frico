# SPDX-License-Identifier: MIT
"""Only derived evidence leaves the disposable guest."""

from collections.abc import Iterable, Mapping, Sequence
import io
import os
from pathlib import Path
import re
import signal

from placement import require
from seat_swap import STAGES, check_present, record


class Stable:
    def __init__(self, active: float) -> None:
        self.end = active + 900
        self.start: float | None = None
        self.pair: frozenset[tuple[int, int]] | None = None
        self.generation: object = None

    def sample(
        self, now: float, generation: object, paint: bool, pair: set[tuple[int, int]]
    ) -> bool:
        require(now <= self.end, "readiness deadline")
        require(self.generation in (None, generation), "changed generation")
        self.generation = generation
        if self.start is not None:
            require(paint and self.pair == pair, "interrupted sharing")
        elif paint and len(pair) == 2:
            self.start, self.pair = now, frozenset(pair)
        return self.start is not None and now - self.start >= 90


RETURNS = (
    "VERIFY-RETURN",
    "ENTRY-RETURN",
    "BOOTSTRAP-RETURN",
    "BOOTSTRAP-DRAIN-RETURN",
    "APPLICATION-RETURN",
    "APPLICATION-DRAIN-RETURN",
    "INNER-RETURN",
    "SEAT-RETURN",
    "APP-RETURN",
    "WRAPPER-EXIT",
)

# Fixed order on the serial link. Only the two explicit skips and wrapper
# wait timeout have special producer records. Silence never implies a skip.
STAGE_LABELS = {"?": "unknown", "!": "invalid", "S": "skipped", "T": "wait-timeout"}
_STATUS = (
    r"(?:0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5]|-(?:[1-9]|[1-5][0-9]|6[0-4]))"
)
_SPECIAL = {"ENTRY-RETURN": "S", "SEAT-RETURN": "S", "WRAPPER-EXIT": "T"}
STAGE_PATTERN = " ".join(
    rf"(?:{_STATUS}|[?!{_SPECIAL.get(key, '')}])" for key in RETURNS
).encode()

# Milliseconds avoid rounding a second time when the host subtracts the stamps.
_TIME = rb"(?:0|[1-9][0-9]{0,14}|[?!*~])"
VERIFY_PATTERN = rb"[CT] " + _TIME + rb" " + _TIME + rb" [YN?!*~] [YN?!*~]"
VERIFY_LABELS = {
    "?": "unknown",
    "!": "malformed",
    "*": "ambiguous",
    "~": "truncated",
    "Y": "attempted",
    "N": "absent",
}
_COMMAND = "pressure-vessel/bin/pv-verify"
_SEND = re.compile(r"timeout: sending signal (TERM|KILL) to command '([^'\n]+)'\n")


def verifier_summary(text: str, expired: bool) -> str:
    """Only a complete, ordered verifier interval can establish absence."""
    stamps: dict[str, str] = {}
    signals: dict[str, str] = {}
    conflict = False
    truncated = expired or bool(text and not text.endswith("\n"))
    for line in io.StringIO(text):
        for key, suffix in (("VERIFY-START", ""), ("VERIFY-RETURN", " " + _STATUS)):
            if key not in line:
                continue
            match = re.fullmatch(
                rf"([0-9]{{1,12}})\.([0-9]{{1,3}}) {key}{suffix}\n", line
            )
            value = "!" if line.endswith("\n") else "~"
            if match:
                value = str(int(match[1] + match[2].ljust(3, "0")))
            if key == "VERIFY-START" and "VERIFY-RETURN" in stamps:
                value = "*"
            stamps[key] = "*" if key in stamps else value

        if "timeout:" not in line or _COMMAND not in line:
            continue
        match = _SEND.fullmatch(line)
        if match:
            if match[2] != _COMMAND:
                continue
            name = match[1]
            if (
                not stamps.get("VERIFY-START", "").isdigit()
                or "VERIFY-RETURN" in stamps
            ):
                conflict = True
            if name == "TERM" and "KILL" in signals:
                conflict = True
            signals[name] = "*" if name in signals else "Y"
        else:
            for name in ("TERM", "KILL"):
                if name in line or ("TERM" not in line and "KILL" not in line):
                    signals[name] = (
                        "*"
                        if name in signals
                        else ("!" if line.endswith("\n") else "~")
                    )

    missing = "~" if truncated else "?"
    start = stamps.get("VERIFY-START", missing)
    end = stamps.get("VERIFY-RETURN", missing)
    paired = start.isdigit() and end.isdigit()
    if paired and int(start) > int(end):
        end = "*"
    if conflict or "*" in (start, end):
        signals = {"TERM": "*", "KILL": "*"}
    default = "N" if paired and not truncated else missing
    return " ".join(
        (
            "T" if truncated else "C",
            start,
            end,
            signals.get("TERM", default),
            signals.get("KILL", default),
        )
    )


def stage_fields(tokens: list[str]) -> dict[str, str]:
    fields = dict(zip(RETURNS, tokens, strict=True))
    verify = fields["VERIFY-RETURN"]
    if verify not in ("?", "!", "0") and fields["ENTRY-RETURN"] not in ("?", "S"):
        fields["ENTRY-RETURN"] = "!"
    if fields["ENTRY-RETURN"] == "S":
        nested = (
            "BOOTSTRAP-RETURN",
            "BOOTSTRAP-DRAIN-RETURN",
            "APPLICATION-RETURN",
            "APPLICATION-DRAIN-RETURN",
            "INNER-RETURN",
            "WRAPPER-EXIT",
        )
        if (
            verify == "0"
            or fields["SEAT-RETURN"] != "S"
            or any(fields[key] != "?" for key in nested)
        ):
            fields["ENTRY-RETURN"] = "!"
    return fields


def stage_summary(text: str, results: Mapping[str, int | bool | None]) -> str:
    """Cross-check parsed returns against complete, unique producer records."""
    values: dict[str, str] = {}
    started: set[str] = set()

    def record_stage(key: str, value: str) -> None:
        values[key] = "!" if key in values else value

    for line in text.splitlines(keepends=True):
        stamp, _, event = line[:81].removesuffix("\n").partition(" ")
        key, _, value = event.partition(" ")
        valid = (
            line.endswith("\n")
            and len(line) <= 80
            and re.fullmatch(r"[0-9]{1,12}\.[0-9]{1,3}", stamp)
        )
        if key in ("ENTRY-ATTEMPT", "SEAT-START"):
            started.add(key.split("-")[0] + "-RETURN")
        elif key in RETURNS:
            if not valid:
                token = "!"
            elif key == "WRAPPER-EXIT" and value == "unknown: wait timed out":
                token = "T"
            elif re.fullmatch(_STATUS, value) and value == str(results[key]):
                token = value
            else:
                token = "!"
            record_stage(key, token)
        elif key == "ENTRY-SKIPPED":
            token = "S" if valid and value == "SEAT-SKIPPED" else "!"
            record_stage("ENTRY-RETURN", token)
            record_stage("SEAT-RETURN", token)
        elif key == "SEAT-SKIPPED":
            record_stage("SEAT-RETURN", "S" if valid and event == key else "!")
    for key in started:
        if values.get(key) == "S":
            values[key] = "!"
    return " ".join(values.get(key, "?") for key in RETURNS)


def unavailable(surface: str, value: str) -> bool:
    # seat_swap reports the class for composition, but str(exc) for drawables.
    if surface == "full":
        return bool(re.fullmatch(r"unavailable [A-Za-z][A-Za-z0-9_]{0,63}", value))
    if value in ("unavailable XID changed", "unavailable incorrect RGB extent"):
        return True
    command = re.fullmatch(
        r"unavailable Command ('?)\['/usr/bin/python3(?:\.[0-9]{1,2})?', "
        rf"'seat_pixels\.py', '{surface}'\]\1 (.+)",
        value,
    )
    if not command:
        return False
    quoted, reason = bool(command[1]), command[2]
    status = re.fullmatch(r"returned non-zero exit status ([1-9][0-9]{0,2})\.", reason)
    if status:
        return int(status[1]) <= 255
    if not quoted:
        return False
    timeout = re.fullmatch(
        r"timed out after ([0-9](?:\.[0-9]{1,20})?(?:e-[0-9]{2})?) seconds", reason
    )
    if timeout:
        return 0 < float(timeout[1]) <= 8
    return bool(
        re.fullmatch(r"died with <Signals\.SIG[A-Z0-9]{1,12}: [1-9][0-9]?>\.", reason)
    )


def samples(lines: Iterable[str]) -> str:
    """Phase, attempt, then window/pixmap/full. Pixel matches do not prove focus."""
    slots = ["?"] * 18
    seen: set[int] = set()
    for line in lines:
        match = re.fullmatch(
            r"\d{1,12}\.\d{1,3} (first|second) ([0-2]) (window|pixmap|full) (.*)",
            line[:512],
        )
        if not match:
            continue
        phase, attempt, surface, value = match.groups()
        index = (9 if phase == "second" else 0) + 3 * int(attempt)
        index += ("window", "pixmap", "full").index(surface)
        if index in seen or len(line) > 512:
            slots[index] = "?"
            seen.add(index)
            continue
        seen.add(index)
        if unavailable(surface, value):
            slots[index] = "U"
            continue
        score = re.fullmatch(
            r"(None|b'[0-9]{1,10}') match (True|False) changed (-1|[0-9]{1,6}) duplicate (True|False)",
            value,
        )
        if not score or (surface != "full" and score[1] == "None"):
            continue
        changed = int(score[3])
        if changed > 480000 or (
            phase == "second" and score[2] == "True" and changed != 120000
        ):
            continue
        if (score[4] == "True") != (changed == 0):
            continue
        slots[index] = "M" if score[2] == "True" else "D"
    return "".join(slots)


def wine_exits(lines: Iterable[str]) -> dict[str, bool | None]:
    # Correlate the executable load with the exiting Wine thread. Do not infer
    # a Windows exit code from a Linux pidfd, helper or wrapper.
    loaded, exits = {}, {}
    for line in lines:
        m = re.match(r"^(?:\d+\.\d+:)?((?:[0-9a-f]+:){1,2})trace:", line, re.IGNORECASE)
        if not m:
            continue
        image = re.search(r"Loaded .*\\(steam|swap12)\.exe\b", line, re.IGNORECASE)
        if image:
            loaded.setdefault(image[1].lower(), []).append(m[1])
        code = re.search(r"exit_code (\S+?)[, ]+process_exiting 1\b", line)
        if code:
            token = code[1]
            zero = bool(re.fullmatch(r"(?:0x)?0+", token))
            known = zero or bool(
                re.fullmatch(r"(?:0x[0-9a-fA-F]{1,8}|[1-9][0-9]{0,9})", token)
            )
            exits.setdefault(m[1], []).append(zero if known else None)
    result: dict[str, bool | None] = {}
    for name in ("steam", "swap12"):
        ids = loaded.get(name, [])
        statuses = exits.get(ids[0], []) if len(ids) == 1 else []
        result[name] = statuses[0] if len(statuses) == 1 else None
    return result


MARKERS = (
    "SEAT-PIXELS-PASS",
    "SWAP12-CHILD-EXITED",
    "INNER-COMPLETED True",
    "BOOTSTRAP-DRAINED",
    "D3D12-DRAINED",
)
GATES = (
    "within-invocation",
    "application-zero",
    *RETURNS,
    *MARKERS,
    "renderer-pair",
    "no-timeout-message",
    "steam-zero",
    "swap12-zero",
)


def outcomes(text: str) -> dict[str, int | bool | None]:
    rows = text.splitlines()
    results: dict[str, int | bool | None] = {}
    for name in RETURNS:
        codes = re.findall(rf"^[\d.]+ {name} (-?\d+)$", text, re.MULTILINE)
        results[name] = (
            int(codes[0]) if len(codes) == 1 and len(codes[0]) <= 4 else None
        )
    for tag in MARKERS:
        results[tag] = sum(row == tag or row.endswith(" " + tag) for row in rows) == 1
    results["renderer"] = rows.count("PACKAGED-VKD3D-PROTON") == 2
    results["timeout"] = "timeout: sending signal" in text
    return results


def gate_summary(
    expired: bool,
    app_rc: int | None,
    results: Mapping[str, int | bool | None],
    wine: Mapping[str, bool | None],
) -> str:
    """Describe the original predicates independently of short-circuiting."""
    checks = (
        not expired,
        app_rc == 0,
        *(results[key] == 0 for key in RETURNS),
        *(results[key] for key in MARKERS),
        results["renderer"],
        not results["timeout"],
        wine["steam"],
        wine["swap12"],
    )
    return "".join("1" if passed else "0" for passed in checks)


class Progress:
    """The check being attempted; only fixed labels cross the console."""

    step = "initial-state"


PROGRESS_PATTERN = (
    rb"initial-state|placement|readiness|environment|launch|collect|parse|"
    rb"post-state|foreground|graphics|snapshot|identity|helper|"
    rb"[AB]-ack-(?:missing|duplicate|time)|"
    rb"[AB]-(?:runtime|seat)-(?:missing|duplicate|time|before-previous|late|adapter)|"
    rb"receipt-(?:run|alias|[AB]-(?:stat|present|ack))|invocation-timeout|acceptance|passed"
)


def reported(text: str, progress: Progress | None = None) -> str:
    """Check ordering in addition to each reader's own run-tag checks."""
    last_ack = 0
    adapter: str | None = None
    progress = progress or Progress()
    for phase, (name, ack) in enumerate(STAGES, 1):
        label = "AB"[phase - 1]
        ends = re.findall(rf"^([\d.]+) ack {ack}$", text, re.MULTILINE)
        progress.step = label + ("-ack-duplicate" if ends else "-ack-missing")
        require(len(ends) == 1, "missing acknowledgment")
        progress.step = label + "-ack-time"
        end = float(ends[0])
        for reader in ("runtime", "seat"):
            hits = re.findall(
                rf"^([\d.]+) {reader} PRESENT fence={phase} wrong=0 "
                r"adapter=(llvmpipe|lavapipe)$",
                text,
                re.MULTILINE,
            )
            prefix = f"{label}-{reader}-"
            progress.step = prefix + ("duplicate" if hits else "missing")
            require(len(hits) == 1, "reader order")
            progress.step = prefix + "time"
            stamp = float(hits[0][0])
            progress.step = prefix + "before-previous"
            require(last_ack <= stamp, "reader order")
            progress.step = prefix + "late"
            require(stamp < end, "reader order")
            progress.step = prefix + "adapter"
            require(adapter in (None, hits[0][1]), "adapter changed")
            adapter = hits[0][1]
        last_ack = end
    assert isinstance(adapter, str)
    return adapter


def receipts(drive: Path, adapter: str, progress: Progress | None = None) -> None:
    progress = progress or Progress()
    progress.step = "receipt-run"
    run = record(drive / "seat.run")
    ids = set()
    for phase, (name, ack) in enumerate(STAGES):
        prefix = "receipt-" + "AB"[phase] + "-"
        path = drive / (name + ".present")
        progress.step = prefix + "stat"
        ids.add(path.stat().st_ino)
        progress.step = prefix + "present"
        require(
            check_present(drive, phase, run, adapter.encode(), "readback")
            == adapter.encode(),
            "receipt mismatch",
        )
        progress.step = prefix + "ack"
        require(record(drive / ack) == b"", "acknowledgment")
    progress.step = "receipt-alias"
    require(len(ids) == 2, "receipt alias")


def accepted(
    app_rc: int | None,
    results: Mapping[str, int | bool | None],
    wine: Mapping[str, bool | None],
) -> bool:
    return (
        app_rc == 0
        and all(results[key] == 0 for key in RETURNS)
        and all(
            value
            for key, value in results.items()
            if key not in RETURNS and key != "timeout"
        )
        and not results["timeout"]
        and wine == {"swap12": True, "steam": True}
    )


STOP_STEPS = (
    "done",
    "command",
    "helper",
    "wait",
    "unit",
    "pids",
    "cgroup",
    "journal",
    "other",
)
STOP_GATES = (
    "cmd-time",
    "cmd-zero",
    "helper-zero",
    "drain-time",
    "no-survivors",
    "cgroup-known",
    "cgroup-empty",
    "no-restarts",
    "inactive",
    "dead",
    "result-success",
    "main-pid-zero",
    "main-exited",
    "main-status-zero",
    "stop-post",
)
STOP_INFO_PATTERN = (
    rb"(?:" + b"|".join(name.encode() for name in STOP_STEPS) + rb") "
    rb"(?:zero|timeout|nonzero|signal|\?) "
    rb"(?:zero|exited|sigterm|sigkill|signal|other|missed|pre-gone|alive|absent|\?) "
    rb"(?:ok|missing|duplicate|timeout-kill|timeout|sigterm|sigkill|signal|exit-code|other|\?) "
    rb"[01?]{%d}" % len(STOP_GATES)
)


def stop_command_state(rc: int | None, late: bool | None) -> str:
    if late is None or rc is None:
        return "?"
    if late:
        return "timeout"
    if rc == 0:
        return "zero"
    return "nonzero" if rc > 0 else "signal"


def stop_helper_state(has_helper: bool, wait: int | None, observed: str | None) -> str:
    if not has_helper:
        return "absent"
    if wait is None:
        if observed in ("missed", "pre-gone", "alive"):
            return observed
        return "?"
    if wait < 0:
        return "other"
    if wait == 0:
        return "zero"
    if os.WIFEXITED(wait):
        return "exited"
    if os.WIFSIGNALED(wait):
        sig = os.WTERMSIG(wait)
        if sig == signal.SIGTERM:
            return "sigterm"
        if sig == signal.SIGKILL:
            return "sigkill"
        return "signal"
    return "other"


def stop_post_state(post: Sequence[str] | None) -> str:
    if post is None:
        return "?"
    if not post:
        return "missing"
    if len(post) > 1:
        return "duplicate"
    if post[0] == "SWAP_STOP success exited 0":
        return "ok"
    parts = post[0].split()
    if not parts or parts[0] != "SWAP_STOP" or len(parts) > 4:
        return "other"
    result = parts[1] if len(parts) > 1 else ""
    code = parts[2] if len(parts) > 2 else ""
    status = parts[3] if len(parts) > 3 else ""
    if result == "timeout":
        return (
            "timeout-kill"
            if code == "killed" and status in ("KILL", "9")
            else "timeout"
        )
    if code == "killed" and status in ("TERM", "15"):
        return "sigterm"
    if code == "killed" and status in ("KILL", "9"):
        return "sigkill"
    if code in ("killed", "dumped") or result in (
        "signal",
        "core-dump",
        "oom-kill",
        "watchdog",
    ):
        return "signal"
    if (code == "exited" and status != "0") or result == "exit-code":
        return "exit-code"
    return "other"


def stop_info_summary(
    step: str,
    *,
    cmd_rc: int | None = None,
    cmd_late: bool | None = None,
    has_helper: bool = False,
    helper_wait: int | None = None,
    helper_observed: str | None = None,
    drain_late: bool | None = None,
    remaining: int | None = None,
    cgroup_known: bool | None = None,
    cgroup_empty: bool | None = None,
    unit: Mapping[str, str] | None = None,
    post: Sequence[str] | None = None,
) -> str:
    """Summarize every stop and drain predicate independently of short-circuiting."""
    helper_unreached = (
        has_helper
        and helper_wait is None
        and (helper_observed is None or (helper_observed == "alive" and step != "done"))
    )
    checks: tuple[bool | None, ...] = (
        None if cmd_late is None else not cmd_late,
        None if cmd_rc is None else cmd_rc == 0,
        None if helper_unreached else helper_wait == 0,
        None if drain_late is None else not drain_late,
        None if remaining is None else remaining == 0,
        cgroup_known,
        cgroup_empty,
        None if unit is None else unit.get("NRestarts") == "0",
        None if unit is None else unit.get("ActiveState") == "inactive",
        None if unit is None else unit.get("SubState") == "dead",
        None if unit is None else unit.get("Result") == "success",
        None if unit is None else unit.get("MainPID") == "0",
        None if unit is None else unit.get("ExecMainCode") == "1",
        None if unit is None else unit.get("ExecMainStatus") == "0",
        None if post is None else list(post) == ["SWAP_STOP success exited 0"],
    )
    bits = "".join(
        "?" if state is None else ("1" if state else "0") for state in checks
    )
    return " ".join(
        (
            step if step in STOP_STEPS else "other",
            stop_command_state(cmd_rc, cmd_late),
            stop_helper_state(has_helper, helper_wait, helper_observed),
            stop_post_state(post),
            bits,
        )
    )
