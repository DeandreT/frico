#!/bin/bash
# SPDX-License-Identifier: MIT
# Guest-only. Source before the observer's first user-manager inspection.
echo SEAT_OBSERVE
if ! IFS= read -r -s -t 300 reply </dev/ttyAMA0 || [[ $reply != SEAT_LOGIN_OK ]]; then
    echo LOGIN_GATE_FAILED
    echo SEAT_FINISH
    # Reserved for the disposable seat's OnFailure handler.
    exit 78
fi
echo LOGIN_GATE_PASSED
