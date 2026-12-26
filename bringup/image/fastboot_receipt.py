# SPDX-License-Identifier: MIT
"""Interpret one captured, unsparsed Fastboot boot-partition operation offline."""

from dataclasses import dataclass
import re
from typing import Literal

type Stage = Literal["unknown", "download", "write"]
type Outcome = Literal[
    "accepted", "remote_failed", "timeout", "link_loss", "missing", "unconfirmed"
]


@dataclass(frozen=True)
class Receipt:
    stage: Stage
    last_ack: Stage
    outcome: Outcome
    client_status: int | None
    timed_out: bool
    remote_reason: str | None
    info: tuple[tuple[Stage, str], ...]


# Only return fixed diagnostic vocabulary. A device can put arbitrary data,
# including identifiers or apparent client output, in INFO and FAIL messages.
_SAFE = {
    b"Checking image",
    b"Download refused by device",
    b"not allowed",
    b"unknown command",
    b"not supported",
    b"partition does not exist",
    b"Flashing is not allowed in Lock State",
    b"Invalid boot image",
    b"Permission denied",
}


def _message(value: bytes) -> str:
    return value.decode("ascii") if value in _SAFE else "[redacted]"


def parse(
    output: bytes, client_status: int | None, *, timed_out: bool = False
) -> Receipt:
    """Parse merged stdout/stderr in emission order, never a wrapper's status."""
    stage: Stage = "unknown"
    ack: Stage = "unknown"
    info: list[tuple[Stage, str]] = []
    reason = None
    pending = finished = lost = invalid = False
    for raw in output.split(b"\n"):
        line = raw.removesuffix(b"\r").strip(b" \t")
        if not line:
            continue
        if finished or reason is not None or lost:
            # The client may append a generic error after a failure.
            invalid = True
            continue
        label = re.match(
            rb"^(Sending 'boot' \(\d+ KB\)|Writing 'boot')(?:[ \t]+|$)", line
        )
        if label:
            stage = "download" if line.startswith(b"Sending") else "write"
            if pending or ack != ("unknown" if stage == "download" else "download"):
                invalid = True
            pending = True
            line = line[label.end() :]
            if not line:
                continue
        if line.startswith(b"(bootloader) "):
            info.append((stage, _message(line[13:])))
        elif line.startswith(b"FAILED (remote:"):
            match = re.fullmatch(rb"FAILED \(remote: '(.*)'\)", line)
            reason = _message(match[1]) if match else "[redacted]"
            # Match the denial grammar only. Neither the authority name nor
            # the trailing device text belongs in the receipt.
            if (
                match
                and not invalid
                and pending
                and stage == "write"
                and ack == "download"
                and re.fullmatch(
                    rb"CmdFlash is not allowed without [a-z]+ authority for [!-~][ -~]*",
                    match[1],
                )
            ):
                reason = "flash_authorization_required"
        elif line.startswith(
            (
                b"FAILED (Status read failed",
                b"FAILED (Write to device failed",
                b"FAILED (Device disconnected",
            )
        ):
            lost = True
        elif pending and re.fullmatch(rb"OKAY[ \t]+\[[ \t]*\d+\.\d+s\]", line):
            if not invalid:
                ack = stage
            pending = False
        elif re.fullmatch(rb"Finished\. Total time: \d+\.\d+s", line):
            finished = True
        else:
            invalid = True

    outcome: Outcome = "unconfirmed"
    if reason is not None:
        outcome = "remote_failed"
    elif timed_out:
        outcome = "timeout"
    elif lost:
        outcome = "link_loss"
    elif not output.strip():
        outcome = "missing"
    elif finished and ack == "write" and not invalid and client_status == 0:
        outcome = "accepted"
    return Receipt(stage, ack, outcome, client_status, timed_out, reason, tuple(info))
