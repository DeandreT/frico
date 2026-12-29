# SPDX-License-Identifier: MIT
"""Join the locked journal, guarded predictor input and aim dispatch by query."""

Rows = list[list[int]]
Observation = tuple[int, int, int, int]


def check(ok: bool, label: str) -> None:
    if not ok:
        raise ValueError(label)


def provenance(
    events: Rows, recovery: Rows, dispatch: Rows, count: int
) -> dict[int, Observation]:
    check(len(events) == len(recovery), "recovery inventory")
    commits = {}
    selected: dict[int, int] = {}
    pending = [False, False]
    proven = [0, 0]
    anchors: list[dict[int, int]] = [{}, {}]
    for event, (serial, stamp) in zip(events, recovery, strict=True):
        i, gen, frame, q, h, sample, _, state = event[:8]
        check(i == serial and stamp >= -1, "recovery record")
        if q < 0:
            if frame and event[8] and event[9]:
                if event[16]:
                    anchors[h][frame] = gen
                else:
                    pending[h] = True
                    proven[h] = -1
                    anchors[h].clear()
            if pending[h] and stamp > 0:
                check(
                    stamp in anchors[h] and anchors[h][stamp] < gen and sample > stamp,
                    "unconsumed optical correction",
                )
                pending[h] = False
                proven[h] = stamp
            if pending[h]:
                check(stamp == -1 and state & 6 == 4, "published position during loss")
            check(stamp == proven[h], "recovery stamp changed without a miss")
            commits[gen, h] = stamp
        else:
            check(stamp == commits.get((gen, h), 0), "locked recovery mismatch")
            selected[q] = stamp
    check(len(selected) == len(dispatch) == count, "dispatch inventory")
    result = {}
    for i, (q, guarded, handled, flags) in enumerate(dispatch):
        check(i == q and q in selected and handled in (0, 1), "aim dispatch")
        result[q] = selected[q], guarded, handled, flags
    return result


def classify(
    locked: int,
    observed: Observation,
    request: int,
    sample: int,
    state: int,
    flags: int,
    callback: int,
) -> str:
    recovery, guarded, handled, recorded = observed
    stale = recovery != 0 and (
        sample <= recovery or not 0 <= request - sample <= 25_000_000
    )
    expected = locked
    if stale:
        # Keep optical state and kStill. All other statuses become kFallback.
        expected = (locked & 24) | 4 | (64 if locked >> 5 else 0)
    check(state == expected, "guarded state")
    check(guarded == (-1 if stale else recovery), "guarded exposure")
    check(recorded == flags and callback >= request, "aim join")
    if guarded < 0:
        check(bool(handled) and state & 6 == 4, "loss placement")
        check(flags == (25 if state & 1 else 0), "loss flags")
        return "orientation-only" if flags else "handled-invalid"
    check(handled == (state & 3 == 3), "aim handling")
    if not handled:
        check(not flags, "placeholder flags")
        return "inferred placeholder"
    check(flags == (31 if state & 4 else 63), "placed flags")
    return "handled inferred" if flags == 31 else "handled tracked"


def controls() -> None:
    events = [
        [0, 1, 100, -1, 0, 99, 99, 5, 1, 1, 1, 0, -1, -1, 0, 0, 0, 1],
        [1, 2, 140, -1, 0, 139, 139, 5, 1, 1, 1, 0, 1, -1, 1, 0, 1, 1],
        [2, 3, 0, -1, 0, 141, 141, 43],
        [3, 3, 0, 0, 0, 141, 141, 43],
    ]
    dispatch = [[0, 140, 1, 63]]
    stamps = [[0, -1], [1, -1], [2, 140], [3, 140]]
    assert provenance(events, stamps, dispatch, 1)[0] == (140, 140, 1, 63)
    later = [4, 4, 180, -1, 0, 179, 179, 43, 1, 1, 1, 0, 1, -1, 1, 0, 1, 1]
    for changed in (0, 180):
        try:
            provenance(events + [later], stamps + [[4, changed]], dispatch, 1)
        except ValueError:
            continue
        raise AssertionError(changed)
    for i, stamp in enumerate((0, 140, 139, -1)):
        changed_stamps = [r.copy() for r in stamps]
        changed_stamps[i][1] = stamp
        try:
            provenance(events, changed_stamps, dispatch, 1)
        except ValueError:
            continue
        raise AssertionError(i)
    for locked in (5, 69):
        for age in (-1, 0, 25_000_000, 25_000_001):
            stale = age < 0 or age > 25_000_000
            args = (
                locked,
                (-1, -1, 1, 0 if stale else 25),
                100 + age,
                100,
                locked - stale,
                0 if stale else 25,
                101 + age,
            )
            assert classify(*args) == (
                "handled-invalid" if stale else "orientation-only"
            )
            for field, changed in (
                (1, (locked, (-1, -1, 0, args[5]), *args[2:])),
                (4, (*args[:4], 7, *args[5:])),
            ):
                try:
                    classify(*changed)
                except ValueError:
                    continue
                raise AssertionError(field)
    for state, obs, label in (
        (4, (0, 0, 0, 0), "inferred placeholder"),
        (7, (0, 0, 1, 31), "handled inferred"),
        (3, (99, 99, 1, 63), "handled tracked"),
    ):
        assert classify(state, obs, 101, 100, state, obs[-1], 102) == label
    assert classify(35, (99, -1, 1, 0), 99, 100, 68, 0, 101) == "handled-invalid"
    print("Matched selection, guarded dispatch and SDK status controls passed")
