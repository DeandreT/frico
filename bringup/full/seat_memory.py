# SPDX-License-Identifier: MIT
"""Pure checks for the offline same-login memory observer."""

from collections.abc import Mapping
from collections.abc import Set as AbstractSet

Object = tuple[int, int]  # (st_dev, st_ino), private to the observer


def shared_pair(
    client: AbstractSet[Object], helper: AbstractSet[Object]
) -> set[Object]:
    """Consider matching mappings only. The helper may hold additional files."""
    common = set(client & helper)
    return common if len(common) == 2 else set()


def cohort(
    key: Object,
    original_pair: AbstractSet[Object],
    first_generation: AbstractSet[Object],
    interrupted: AbstractSet[Object],
) -> str:
    if key in interrupted:
        return "ambiguous"
    if key in original_pair:
        return "original-pair"
    return "first-other" if key in first_generation else "new"


def drained(
    command_status: int,
    unit: Mapping[str, str],
    *,
    helper_status: int | None,
    remaining: int,
    cgroup_empty: bool,
) -> bool:
    """Require positive exit evidence before permitting a replacement."""
    expected = {
        "MainPID": "0",
        "ExecMainCode": "1",  # CLD_EXITED
        "ExecMainStatus": "0",
        "Result": "success",
        "ActiveState": "inactive",
        "SubState": "dead",
    }
    return (
        command_status == 0
        and helper_status == 0
        and remaining == 0
        and cgroup_empty
        and all(unit.get(k) == v for k, v in expected.items())
    )
