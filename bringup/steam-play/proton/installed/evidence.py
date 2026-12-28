# SPDX-License-Identifier: MIT
"""Only derived evidence leaves the disposable guest."""
import re
from pathlib import Path

from placement import require
from seat_swap import STAGES, check_present, record


class Stable:
    def __init__(self, active):
        self.end = active + 900
        self.start = self.pair = self.generation = None

    def sample(self, now, generation, paint, pair):
        require(now <= self.end, "readiness deadline")
        require(self.generation in (None, generation), "changed generation")
        self.generation = generation
        if self.start is not None:
            require(paint and self.pair == pair, "interrupted sharing")
        elif paint and len(pair) == 2:
            self.start, self.pair = now, frozenset(pair)
        return self.start is not None and now - self.start >= 90


RETURNS = ("VERIFY-RETURN", "ENTRY-RETURN", "BOOTSTRAP-RETURN", "BOOTSTRAP-DRAIN-RETURN",
           "APPLICATION-RETURN", "APPLICATION-DRAIN-RETURN", "INNER-RETURN", "SEAT-RETURN",
           "APP-RETURN", "WRAPPER-EXIT")


def wine_exits(lines):
    # Correlate the executable load with the exiting Wine thread. Do not infer
    # a Windows exit code from a Linux pidfd, helper or wrapper.
    loaded, exits = {}, {}
    for line in lines:
        m = re.match(r"^(?:\d+\.\d+:)?((?:[0-9a-f]+:){1,2})trace:", line, re.I)
        if not m:
            continue
        image = re.search(r"Loaded .*\\(steam|swap12)\.exe\b", line, re.I)
        if image:
            loaded.setdefault(image[1].lower(), []).append(m[1])
        code = re.search(r"exit_code (\S+?)[, ]+process_exiting 1\b", line)
        if code:
            exits.setdefault(m[1], []).append(bool(re.fullmatch(r"(?:0x)?0+", code[1])))
    return {name: len(loaded.get(name, [])) == 1 and exits.get(loaded[name][0]) == [True]
            for name in ("steam", "swap12")}


def outcomes(text):
    rows = text.splitlines()
    results = {}
    for name in RETURNS:
        codes = re.findall(rf"^[\d.]+ {name} (-?\d+)$", text, re.M)
        results[name] = int(codes[0]) if len(codes) == 1 else None
    for tag in ("SEAT-PIXELS-PASS", "SWAP12-CHILD-EXITED", "INNER-COMPLETED True",
                "BOOTSTRAP-DRAINED", "D3D12-DRAINED"):
        results[tag] = sum(row == tag or row.endswith(" " + tag) for row in rows) == 1
    results["renderer"] = rows.count("PACKAGED-VKD3D-PROTON") == 2
    results["timeout"] = "timeout: sending signal" in text
    return results


def reported(text):
    """Check ordering in addition to each reader's own run-tag checks."""
    last_ack = 0
    adapter = None
    for phase, (name, ack) in enumerate(STAGES, 1):
        ends = re.findall(rf"^([\d.]+) ack {ack}$", text, re.M)
        require(len(ends) == 1, "missing acknowledgment")
        end = float(ends[0])
        for reader in ("runtime", "seat"):
            hits = re.findall(rf"^([\d.]+) {reader} PRESENT fence={phase} wrong=0 "
                              r"adapter=(llvmpipe|lavapipe)$", text, re.M)
            require(len(hits) == 1 and last_ack <= float(hits[0][0]) < end, "reader order")
            require(adapter in (None, hits[0][1]), "adapter changed")
            adapter = hits[0][1]
        last_ack = end
    return adapter


def receipts(drive: Path, adapter):
    run = record(drive / "seat.run")
    ids = set()
    for phase, (name, ack) in enumerate(STAGES):
        path = drive / (name + ".present")
        ids.add(path.stat().st_ino)
        require(check_present(drive, phase, run, adapter.encode(), "readback") == adapter.encode(),
                "receipt mismatch")
        require(record(drive / ack) == b"", "acknowledgment")
    require(len(ids) == 2, "receipt alias")


def accepted(app_rc, results, wine):
    return (app_rc == 0 and all(results[key] == 0 for key in RETURNS)
            and all(value for key, value in results.items() if key not in RETURNS and key != "timeout")
            and not results["timeout"] and wine == {"swap12": True, "steam": True})
