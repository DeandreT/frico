# SPDX-License-Identifier: MIT
"""Host serial acceptance for the reduced overlay, independent of QMP reset."""

import re

EXPECTED = (
    b"CONTROL_READY",
    b"BUS_QUERY RuntimeDirectorySize",
    b"BUS_QUERY RuntimeDirectoryInodesMax",
    b"BUS_READY",
    b"RUNTIME_READY 1",
    b"FRICO_STATE_BINDS",
    b"FRICO_STATE_LOOP",
    b"PROOF_REJECT 73",
    b"CONTROL_JOB failed",
    b"CONTROL_UNIT dbus.socket active",
    b"CONTROL_UNIT dbus.service active",
    b"CONTROL_UNIT systemd-logind.service active",
    b"CONTROL_UNIT home.mount active",
    b"CONTROL_UNIT steamos-create-homedir.service active",
    b"CONTROL_UNIT user-runtime-dir@1000.service active",
    b"CONTROL_UNIT displayless.service inactive",
    b"PROOF_AUDIT no-session no-workload no-marker",
    b"Restarting system",
)
TOKEN = re.compile(
    rb"CONTROL_|BUS_(?:QUERY|READY|INACTIVE)|RUNTIME_READY|FRICO_STATE_|PROOF_|UNEXPECTED_"
)


def accepted(console: bytes) -> bool:
    events = []
    for line in console.splitlines():
        if b"Restarting system" in line:
            if not re.fullmatch(
                rb"(?:\[\s*\d+\.\d+\] )?(?:reboot: )?Restarting system", line
            ):
                return False
            events.append(b"Restarting system")
        elif TOKEN.search(line):
            events.append(line)
    return tuple(events) == EXPECTED
