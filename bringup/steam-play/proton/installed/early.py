# SPDX-License-Identifier: MIT
"""Generate a diagnostic copy of PID 1 and reduce its early console records."""

from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

BASE = "e8becc77caecc99ec6d93554d07b59dd306d991b"
SITES = (
    ("probe", "    if let Err(err) = read(&mut digest)"),
    ("enable", "        // fsverity_enable_arg:"),
    ("remeasure", "        read(&mut digest)?;"),
    ("digest", "    require(\n        digest.algorithm"),
    ("control", "    let ctl = File::open"),
    ("allocate", "    // SAFETY: LOOP_CTL_GET_FREE"),
    ("device", "    let device = File::open"),
    ("attach", "    // SAFETY: LOOP_SET_FD"),
)


def generate(dest: Path) -> None:
    """Only insert best-effort writes before operations, never between ioctl and errno."""
    dest.mkdir(mode=0o700)
    (dest / "src").mkdir()
    for name in (
        "Cargo.toml",
        "Cargo.lock",
        "src/main.rs",
        "src/transport.rs",
        "src/battery.rs",
        "src/storage.rs",
    ):
        text = subprocess.check_output(
            ["git", "show", f"{BASE}:bringup/full/{name}"],
            cwd=Path(__file__).parent,
            text=True,
        )
        if name == "src/storage.rs":
            for stage, anchor in SITES:
                if text.count(anchor) != 1:
                    raise ValueError("ambiguous probe site")
                indent = anchor[: len(anchor) - len(anchor.lstrip())]
                write = "let _ = std::io::Write::write_all(&mut io::stderr(), "
                text = text.replace(
                    anchor, f'{indent}{write}b"FRICO_EARLY {stage}\\n");\n' + anchor
                )
        (dest / name).write_text(text)


_STAMP = re.compile(rb"\[ *([0-9]{1,10}\.[0-9]{6})\] ")
_OP = re.compile(
    rb"\b(?:req_op:(READ|WRITE|FLUSH)\([0-9]+\)"
    rb"|op 0x[0-9a-f]+:\((READ|WRITE|FLUSH)\)"
    rb"|opcode (?:0|0x[0-9a-f]+) \((READ|WRITE|FLUSH)\))(?= |$)",
    re.IGNORECASE,
)


def storage_fields(line: bytes) -> tuple[str, str]:
    """Only extract fixed operation labels and an unambiguous printk prefix."""
    if not line.endswith(b"\n") or len(line) > 1024:
        return "unknown", "unknown"
    row = line.removesuffix(b"\n").removesuffix(b"\r")
    stamp = _STAMP.match(row)
    if b"\r" in row or b"\n" in row or _STAMP.search(row, 1):
        return "unknown", "unknown"
    body = row[stamp.end() :] if stamp else row
    if not body.lower().startswith(
        (
            b"nvme ",
            b"i/o error, dev ",
            b"blk_update_request:",
            b"buffer i/o error",
            b"ext4-fs",
            b"jbd2:",
            b"aborting journal on device ",
            b"loop",
        )
    ):
        return "unknown", "unknown"
    ops = {
        value.lower()
        for match in _OP.finditer(body)
        for value in match.groups()
        if value
    }
    op = str(ops.pop(), "ascii") if len(ops) == 1 else "unknown"
    return op, str(stamp[1], "ascii") if stamp else "unknown"


class Trace:
    """A stage is an entry, never proof that its syscall completed."""

    def __init__(self) -> None:
        self.steps: list[str] = []
        self.stop: str | int | None = None
        self.invalid = False
        self.events: Counter[str] = Counter()
        self.boundary = "unknown"
        self.storage: dict[tuple[str, str], tuple[str, str]] = {}

    def read(self, line: bytes, tag: str | None, elapsed: float) -> None:
        row = line.rstrip(b"\r\n")
        if self.stop is not None and (
            b"FRICO_EARLY" in row or tag in ("tree", "measure")
        ):
            self.invalid = True
        if b"FRICO_EARLY" in row:
            allowed = {b"FRICO_EARLY " + name.encode(): name for name, _ in SITES}
            if row not in allowed or len(self.steps) >= 10:
                self.invalid = True
            else:
                self.steps.append(allowed[row])
                print("early-entry", allowed[row], round(elapsed, 3), flush=True)
        if tag in ("tree", "measure"):
            self.steps.append(tag)
        if b"phoenix-root: stopped:" in row:
            prefix = b"phoenix-root: stopped: "
            if (
                self.stop is not None
                or not row.startswith(prefix)
                or not row[len(prefix) :]
                or row.count(b"phoenix-root: stopped:") != 1
            ):
                self.invalid = True
            else:
                errno = re.search(rb" \(os error ([1-9]\d{0,3})\)$", row)
                self.stop = (
                    "digest-mismatch"
                    if row == prefix + b"Frame verity digest"
                    else int(errno[1])
                    if errno
                    else "other"
                )
                print("early-stop", self.stop, round(elapsed, 3), flush=True)
        if tag in (
            "poweroff",
            "panic",
            "reboot",
            "home",
            "bind",
            "state-unmount-start",
            "detach",
            "left",
        ):
            self.events[tag] += 1
        for key, pattern in (
            ("nvme-timeout", rb"nvme.*time(?:out|d out)"),
            ("nvme-reset", rb"nvme.*reset"),
            ("io-error", rb"I/O error"),
            ("journal-abort", rb"abort.*journal|journal.*abort"),
            ("loop-busy", rb"loop.*busy|busy.*loop"),
        ):
            if re.search(pattern, row, re.IGNORECASE):
                self.events[key] += 1
                op, kernel = storage_fields(line)
                point = f"host={elapsed:.3f} kernel={kernel} after={self.boundary}"
                first, _ = self.storage.get((key, op), (point, point))
                self.storage[key, op] = first, point

        # Last observed console marker only. Never infer the current guest stage.
        if line.endswith(b"\n"):
            if tag in (
                "tree",
                "measure",
                "home",
                "bind",
                "state-unmount-start",
                "detach",
                "reboot",
            ):
                self.boundary = tag
            elif row == b"LOGIN_GATE_PASSED":
                self.boundary = "gate"
            elif re.fullmatch(
                rb"OBS \d+\.\d{3} qualified flags 9 paint True stable \d+\.\d+", row
            ):
                self.boundary = "qualified"
            elif re.fullmatch(rb"OBS \d+\.\d{3} invocation-timeout (True|False)", row):
                self.boundary = "collected"
            elif row == b"SEAT_FINISH":
                self.boundary = "finish"

    def report(self) -> bool:
        expected = [
            "probe",
            "tree",
            "enable",
            "remeasure",
            "digest",
            "control",
            "allocate",
            "device",
            "attach",
            "measure",
        ]
        ordered = not self.invalid and self.steps == expected[: len(self.steps)]
        stage = self.steps[-1] if ordered and self.steps else "unknown"
        print(
            "early", stage, "stop", self.stop, "events", dict(self.events), flush=True
        )
        for (key, op), (first, last) in self.storage.items():
            print("storage", key, op, "first", first, "last", last, flush=True)
        return ordered and self.steps == expected and self.stop is None


def failure(where: str, exc: BaseException) -> None:
    kind = (
        "timeout"
        if isinstance(exc, TimeoutError)
        else "io"
        if isinstance(exc, OSError)
        else "reply"
        if isinstance(exc, (ValueError, KeyError))
        else "other"
    )
    print(
        "transport",
        where,
        kind,
        exc.errno if isinstance(exc, OSError) else None,
        flush=True,
    )


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
