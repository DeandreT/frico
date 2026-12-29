# SPDX-License-Identifier: MIT
"""Host checks for the full installed fixture. Keep QMP and storage separate."""

from decimal import Decimal
import re
import sys

import displayless


def refusal_pattern() -> bytes:
    # Build from the pinned client on the host. Root never imports user files.
    return (
        displayless.FAILURE.replace(
            "STOP (", "STOP (layout|verifier-pin|verifier|entry|", 1
        )
        + "\n"
    ).encode("ascii")


STAMP = rb"((?:0|[1-9][0-9]{0,6})\.[0-9]{6})"
SAMPLES = {
    b"verifier",
    b"entry-request",
    b"inner-namespace",
    b"host-bind",
    b"shared-home",
    b"client",
}
RESERVED = re.compile(
    rb"(?<![a-zA-Z0-9_])(?:CONTROL_|BUS_(?:QUERY|READY|INACTIVE)|RUNTIME_READY|"
    rb"FRICO_STATE_|PROOF_|UNEXPECTED_|PLACEMENT_|QUALIFIED_PLACEMENT|"
    rb"PLACED |FULL\s+[0-9]|STOP\s+(?:[a-z-]+ [a-z-]+ map=|entry unproven)|DISCOVERY\s+frame|Restarting system)"
)


def serial_errors(data: bytes, count: int) -> list[str]:
    errors = []
    expected = [
        b"CONTROL_READY",
        b"BUS_QUERY RuntimeDirectorySize",
        b"BUS_QUERY RuntimeDirectoryInodesMax",
        b"BUS_READY",
        b"RUNTIME_READY 1",
        b"FRICO_STATE_BINDS",
        b"FRICO_STATE_LOOP",
        b"PLACEMENT_START",
        *[
            b"PLACED " + name
            for name in (
                b"SteamLinuxRuntime_4-arm64",
                b"sw",
                b"discover",
                b"displayless.py",
                b"seat.py",
                b"evidence.py",
                b"pixels.py",
            )
        ],
        f"QUALIFIED_PLACEMENT {count}".encode(),
        b"FULL isolated",
        b"FULL outer-exit",
        b"FULL drain",
        b"FULL discovery",
        b"FULL isolated-after",
        b"CONTROL_JOB success",
        *[
            b"CONTROL_UNIT " + name + b" active"
            for name in (
                b"dbus.socket",
                b"dbus.service",
                b"systemd-logind.service",
                b"home.mount",
                b"steamos-create-homedir.service",
                b"user-runtime-dir@1000.service",
                b"displayless.service",
            )
        ],
        b"CONTROL_END",
        b"kernel reboot",
    ]
    records = []
    samples = set()
    previous = start = finish = end = None
    for line in data.splitlines():
        if match := re.fullmatch(rb"FULL " + STAMP + rb" (.+)", line):
            now = Decimal(match[1].decode())
            if now <= 0 or (previous is not None and now < previous):
                errors.append("observer-clock")
            previous = now
            body = match[2]
            if body in SAMPLES:
                if (
                    body in samples
                    or not records
                    or records[-1] != b"FULL isolated"
                    or (body == b"verifier" and samples)
                ):
                    errors.append("sample-order")
                samples.add(body)
            elif body == b"isolated":
                start = now
                records.append(b"FULL isolated")
            elif result := re.fullmatch(
                rb"outer-exit (0|-?[1-9][0-9]{0,2}) seconds " + STAMP, body
            ):
                # The observer starts the passive drain even after a failed exit.
                if result[1] != b"0":
                    errors.append("outer-exit")
                duration = Decimal(result[2].decode())
                if start is None or now - start != duration or not 0 < duration <= 720:
                    errors.append("outer")
                finish = now
                records.append(b"FULL outer-exit")
            elif drain := re.fullmatch(rb"drain (0|[1-9][0-9]*) " + STAMP, body):
                if drain[1] != b"0":
                    errors.append("drain-holders")
                duration = Decimal(drain[2].decode())
                if finish is None or now - finish != duration or duration > 60:
                    errors.append("drain")
                records.append(b"FULL drain")
            elif body == (displayless.SUCCESS + "1").encode():
                records.append(b"FULL discovery")
            elif body == b"isolated-after 1":
                records.append(b"FULL isolated-after")
            else:
                errors.append("observer-record")
        elif match := re.fullmatch(rb"CONTROL_END ([0-9]{1,7}\.[0-9]{1,9})", line):
            end = Decimal(match[1].decode())
            if (
                previous is None
                or start is None
                or previous > end
                or end - start > 1240
            ):
                errors.append("controller-clock")
            records.append(b"CONTROL_END")
        elif match := re.fullmatch(
            rb"\[\s*" + STAMP + rb"\] reboot: Restarting system", line
        ):
            if end is None or not 0 <= Decimal(match[1].decode()) - end <= 180:
                errors.append("reboot-time")
            records.append(b"kernel reboot")
        elif re.match(rb"\s*(?:FULL|STOP|DISCOVERY)(?:\s|$)", line) or RESERVED.search(
            line
        ):
            if line not in expected or line.startswith(b"FULL "):
                errors.append("unexpected-record")
            records.append(line)
    if records != expected:
        errors.append("serial-order")
    return errors


if __name__ == "__main__":
    sys.stdout.buffer.write(refusal_pattern())
