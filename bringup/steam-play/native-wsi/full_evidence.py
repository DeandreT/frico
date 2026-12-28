# SPDX-License-Identifier: MIT
"""Host checks for the full installed fixture. Keep QMP and storage separate."""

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
        f"QUALIFIED_PLACEMENT {count}".encode(),
        b"isolated",
        b"outer-exit",
        b"drain",
        (displayless.SUCCESS + "1").encode(),
        b"isolated-after 1",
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
        b"reboot",
    ]
    records = []
    samples = set()
    end = None
    for line in data.splitlines():
        if match := re.fullmatch(rb"FULL (\d+\.\d+) (.+)", line):
            body = match[2]
            if body in {
                b"verifier",
                b"entry",
                b"inner-namespace",
                b"host-bind",
                b"shared-home",
                b"client",
            }:
                if body in samples or not records or records[-1] != b"isolated":
                    errors.append("sample-order")
                samples.add(body)
                continue
            if result := re.fullmatch(rb"outer-exit (-?\d+) seconds (\d+\.\d+)", body):
                if result[1] != b"0" or float(result[2]) > 720:
                    errors.append("outer")
                body = b"outer-exit"
            elif drain := re.fullmatch(rb"drain (\d+) (\d+\.\d+)", body):
                if drain[1] != b"0" or float(drain[2]) > 60:
                    errors.append("drain")
                body = b"drain"
            records.append(body)
        elif match := re.fullmatch(rb"CONTROL_END (\d+\.\d+)", line):
            end = float(match[1])
            records.append(b"CONTROL_END")
        elif match := re.fullmatch(
            rb"\[\s*(\d+\.\d+)\] reboot: Restarting system", line
        ):
            if end is None or not 0 <= float(match[1]) - end <= 180:
                errors.append("reboot-time")
            records.append(b"reboot")
        elif re.search(
            rb"CONTROL_|BUS_(?:QUERY|READY|INACTIVE)|RUNTIME_READY|FRICO_STATE_|PROOF_|UNEXPECTED_|PLACEMENT|FULL |Restarting system",
            line,
        ):
            records.append(line)
    if records != expected:
        errors.append("serial-order")
    return errors


if __name__ == "__main__":
    sys.stdout.buffer.write(refusal_pattern())
