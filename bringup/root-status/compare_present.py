# SPDX-License-Identifier: MIT
"""Exercise the optional Blood consumer against the two pure PRESENT2 references."""

from itertools import combinations, product
from pathlib import Path
import random
import subprocess
import sys
import tempfile

from status_observations import PollSlot, present_poll

HERE = Path(__file__).resolve().parent
VERSION = 0xA2 << 56
CLOSED = 1 << 55
EQUAL = 3 << 11 | 1 << 17 | 1 << 20
POLL = 15 | 1 << 18 | 1 << 20
MIXED = EQUAL | POLL | 1 << 19 | 1 << 16 | 1 << 15


def words() -> list[int]:
    # Valid starting points keep mutations close to actual decision boundaries.
    bases = [0, 1, 5, 3, 11, 19, 1 << 11, EQUAL, POLL, MIXED, MIXED | 7 << 8]
    reasons = [0, 1 << 21, 1 << 53, 1 << 42, 1 << 43, 1 << 44]
    seeds = {
        VERSION | base | reason | (CLOSED if reason else 0)
        for base, reason in product(bases, reasons)
    }
    cases = seeds | {w ^ (1 << bit) for w in seeds for bit in range(64)}
    for a, b in combinations(range(21), 2):
        cases.add(VERSION | (MIXED ^ (1 << a) ^ (1 << b)))
    for shift, mask in product([8, 24, 27, 30, 33, 36, 39], range(8)):
        cases.add(VERSION | MIXED | mask << shift)
    rng = random.Random(1453)
    for _ in range(512):
        cases.add(VERSION | rng.getrandbits(21))
        cases.add(VERSION | MIXED | rng.getrandbits(18) << 24)
    return sorted(cases)


def run(binary: Path, lines: list[str]) -> list[str]:
    output = subprocess.run(
        [binary],
        input="".join(line + "\n" for line in lines),
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return output.stdout.splitlines()


def rust(cases: list[int]) -> list[str]:
    # Compile the checkout's constants and pure functions verbatim. Exclude
    # the capture entry point and its filesystem dependencies.
    source = (HERE / "src/present/poll.rs").read_text()
    constants = source[
        source.index("const VERSION:") : source.index("pub(crate) fn snapshot(")
    ]
    functions = source[source.index("fn threshold(") :]
    driver = """
fn main() {
    for line in std::io::stdin().lines() {
        println!("{}", classify(line.unwrap().parse().unwrap()));
    }
}
"""
    with tempfile.TemporaryDirectory() as scratch:
        binary = Path(scratch) / "reference"
        subprocess.run(
            [
                "rustc",
                "+nightly",
                "--edition=2024",
                "-Zthreads=4",
                "-Clink-arg=-fuse-ld=mold",
                "-",
                "-o",
                binary,
            ],
            input=constants + functions + driver,
            text=True,
            check=True,
            timeout=60,
        )
        return run(binary, [str(w) for w in cases])


def payloads(projections: list[str]) -> list[str]:
    slots = sorted(set(projections) | {"missing", "unstable", "unknown"})
    texts = {f"{s} missing" for s in slots} | {f"lost {s}" for s in slots}
    texts.update(f"{s} {t}" for s, t in zip(slots, reversed(slots), strict=True))
    good = "observed/unknown/wait-returned-counter-read-switch-policy-equal-poll-rt-other/10/50/?/10/50/90"
    texts.add(f"observed/time/wait-zero/?/?/?/?/?/? {good}")
    texts.update(
        [
            "",
            "missing",
            "missing  lost",
            " lost",
            "lost missing ",
            "lost lost lost",
            "lost/time invalid",
            "unknown/waits missing",
            "invalid unknown/reads",
        ]
    )
    for bad in [
        "",
        "private",
        "wait-wait",
        "returned-wait",
        "wait-counter",
        "wait-error",
        "wait-returned-zero-timeout",
        "wait-returned-error-timeout",
        "wait-returned-cpu50",
        "read",
        "counter-broken",
        "counter-read-equal",
        "counter-read-policy-equal-other",
        "poll-other",
        "switch",
        "rt",
        "wait-returned-poll",
        "wait-",
    ]:
        texts.add(f"missing observed/time/{bad}/?/?/?/?/?/?")
    prefix, budget, names, windows = good.split("/", 3)
    flags = names.split("-")
    for index, name in enumerate(flags):
        for replacement in ([], [name, name]):
            changed = flags[:index] + replacement + flags[index + 1 :]
            texts.add(f"{prefix}/{budget}/{'-'.join(changed)}/{windows} missing")
    for index, value in product(range(3, 9), ["", "0", "?", "010", "91", "90"]):
        fields = list[str](good.split("/"))
        fields[index] = value
        texts.add("unknown " + "/".join(fields))
    for slot in slots:
        if slot.startswith("observed/"):
            for budget in ("time", "reads", "waits"):
                texts.add(f"observed/{budget}/{slot.split('/', 2)[2]} unstable")
            texts.add(f"lost {slot[:-1]}")
    return sorted(texts)


def evidence(slot: PollSlot) -> str:
    if slot["state"] != "observed":
        return "-"
    fields = [slot["first_wait"] or "?", slot["first_counter"] or "?", slot["budget"]]
    for window in (slot["equal"], slot["poll"], slot["mixed"]):
        if window is None:
            raise ValueError("missing observed window")
        for ms in (window["other_ms"], window["rt_ms"]):
            fields.append("?" if ms is None else str(ms))
    return "/".join(fields)


def python(text: str) -> str:
    try:
        pair = present_poll(text)
    except ValueError:
        return "reject"
    return f"{text}|{evidence(pair['first'])}|{evidence(pair['replacement'])}"


def compare(binary: Path, inputs: list[str], expected: list[str]) -> None:
    results = run(binary, inputs)
    for case, want, got in zip(inputs, expected, results, strict=True):
        if want != got:
            raise SystemExit(f"{case!r}: expected {want!r}, got {got!r}")


def main(binary: Path) -> None:
    cases = words()
    claims = rust(cases)
    compare(binary, [f"W{w}" for w in cases], claims)
    # A newly incompatible Rust emission must not pass as a shared rejection.
    for claim in set(claims):
        present_poll(f"{claim} missing")
    texts = payloads(claims)
    expected = [python(t) for t in texts]
    compare(binary, ["T" + t for t in texts], expected)
    rejected = expected.count("reject")
    print(
        f"Matched {len(cases)} Rust words and {len(texts)} Python payloads ({rejected} rejected)"
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
