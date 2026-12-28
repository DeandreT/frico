# SPDX-License-Identifier: MIT
"""Compose the #1116 diagnostic in scratch; leave #1074 and its pins intact."""

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TREE = "57eaa2f385cd92b82b3b226fa54f8ca46ca98a4d6da8a128c66925488dbafd96"
PROVIDER = "9614a90fd016289adbd21dfba7e2c1da57345e594a851c218bc2f358b1c41fca"
LAYOUT = {
    "valid": 0,
    "t_ns": 8,
    "T_WM": 16,
    "v": 80,
    "a_lin": 104,
    "omega": 128,
    "ang_acc": 152,
    "status": 176,
    "is_3dof": 180,
    "has_position": 181,
    "still": 182,
    "imu_only_steps": 184,
    "optical_state": 188,
    "t_unpredicted_ns": 192,
    "T_WM_unpredicted": 208,
    "v_unpredicted": 272,
    "startup_seconds": 296,
    "recovery_ns": 304,
}
ABI = (
    """
#include <cstddef>
namespace pico4::ctrack {
static_assert(sizeof(OutputPose) == 320 && alignof(OutputPose) == 16);
"""
    + "".join(
        f"static_assert(offsetof(OutputPose, {k}) == {v});\n" for k, v in LAYOUT.items()
    )
    + "}\n"
)


def verify(pico: Path) -> None:
    digest = hashlib.sha256()
    for f in sorted(pico.glob("pico4_ctrack*")):
        data = f.read_bytes()
        if f.name == "pico4_ctrack_imu.hpp":
            if not data.endswith(ABI.encode()):
                raise ValueError("missing shared layout checks")
            data = data[: -len(ABI.encode())]
        digest.update(f.name.encode() + b"\0" + hashlib.sha256(data).digest())
    if digest.hexdigest() != TREE:
        raise ValueError("unexpected corrected tracker")


def correct(pico: Path) -> None:
    delta = (
        (HERE / "optical_validity.patch")
        .read_bytes()
        .split(b"--- a/ovrd_driver.cpp")[0]
    )
    subprocess.run(
        ["patch", "--batch", "--fuzz=0", "-p1"], cwd=pico, input=delta, check=True
    )
    with (pico / "pico4_ctrack_imu.hpp").open("a") as f:
        f.write(ABI)
    verify(pico)


def provider(path: Path) -> None:
    if hashlib.sha256(path.read_bytes()).hexdigest() != PROVIDER:
        raise ValueError("unexpected post-cleanup provider")
    delta = (
        (HERE / "optical_validity.patch")
        .read_bytes()
        .split(b"+++ b/ovrd_driver.cpp\n")[1]
    )
    subprocess.run(["patch", "--batch", "--fuzz=0", str(path)], input=delta, check=True)


def pin(path: Path) -> tuple[int, str, str]:
    size, sha, build = path.read_text().split()
    return int(size), sha, build


def edit(path: Path, *pairs: tuple[str, str]) -> None:
    text = path.read_text()
    for old, new in pairs:
        if text.count(old) != 1:
            raise ValueError((path, old))
        text = text.replace(old, new)
    path.write_text(text)


def compose(tests: Path) -> None:
    edit(
        tests / "observe.cpp",
        (
            "This exact by-value input is the locked copy.",
            "This is the guarded predictor input.",
        ),
        (
            "r.sample = o.t_unpredicted_ns;",
            """r.sample = o.t_unpredicted_ns;
    if (r.device) dispatch[r.sequence].recovery = o.recovery_ns;""",
        ),
        (
            "assert(depth == 4 && ok == (r.valid && r.placed));",
            """assert(depth == 4);
    dispatch[i].handled = ok;
    dispatch[i].flags = ok ? int(out->relation_flags) : 0;""",
        ),
        (
            "    export_locked();",
            """    export_locked();
    for (unsigned i = 0; i < count; ++i)
        printf("DISPATCH %u %ld %d %d\\n", i, dispatch[i].recovery, dispatch[i].handled, dispatch[i].flags);""",
        ),
    )


def prepare(out: Path) -> None:
    import frame_runner

    frame_runner.prepare(out)
    for name in ("matched_observer.py", "matched_checks.py", "optical_validity.patch"):
        shutil.copyfile(HERE / name, out / name)
    # Apply the corrected header before compiling *any* consuming translation unit.
    edit(
        out / "frame_elapsed.py",
        (
            "        verify_tree(pico)\n\n",
            "        verify_tree(pico)\n        from matched_observer import correct\n        correct(pico)\n\n",
        ),
        (
            "        verify_tree(pico)\n        for cpp",
            "        from matched_observer import verify\n        verify(pico)\n        for cpp",
        ),
        (
            "    source += (\n",
            """    anchor = "        _stabilize_bindings_generator("
    assert source.count(anchor) == 1
    source = source.replace(anchor, '        from matched_observer import provider, pin\\n        provider(monado_dir / "src/xrt/state_trackers/steamvr_drv/ovrd_driver.cpp")\\n' + anchor)
    source += (
""",
        ),
        (
            "verify(candidate, COMBINED_PIN)",
            'verify(candidate, pin(root / "corrected.pin"))',
        ),
        (
            "    build(Path(sys.argv[1])",
            '    assert sys.argv[2:] == ["--combined"]\n    build(Path(sys.argv[1])',
        ),
    )
    edit(
        out / "frame_optical.sh",
        (
            'verify(Path("../driver_monado.so"), COMBINED_PIN)',
            'from matched_observer import pin\nverify(Path("../driver_monado.so"), pin(Path("../corrected.pin")))',
        ),
    )
    for name in ("frame_moving.sh", "frame_optical.sh"):
        edit(out / name, ("235p;242p", "238p;245p"))
    edit(
        out / "frame_return.sh",
        (
            "./controls\n",
            """./controls
mkdir sdk/util
for name in u_logging u_pretty_print u_debug; do
    tar -xOf "$archive" "$prefix/xrt/auxiliary/util/$name.h" >"sdk/util/$name.h"
done
c++ -std=c++17 -Isrc -isystem sdk -isystem /usr/include/eigen3 -c fixture/tests/observe.cpp -o observer-check.o
rm observer-check.o
""",
        ),
    )
    edit(
        out / "frame_runner.py",
        (
            "from frame_elapsed import verify_tree",
            "from matched_observer import verify as verify_tree",
        ),
        (
            'if __name__ == "__main__":',
            """    from matched_observer import compose as match
    match(tests)

if __name__ == "__main__":""",
        ),
    )
    edit(
        out / "frame_runner.inc",
        (
            "struct LockedEvent {",
            """struct Dispatch { long recovery; int handled, flags; };
[[maybe_unused]] static Dispatch dispatch[32768];
struct LockedEvent {
    long recovery;""",
        ),
        (
            "e.generation = generation;",
            "e.generation = generation;\n    e.recovery = o.recovery_ns;",
        ),
        (
            '        printf("LOCK ',
            '        printf("REC %ld %ld\\n", i, e.recovery);\n        printf("LOCK ',
        ),
    )
    edit(
        out / "frame_optical_score.py",
        (
            "    if valid and placed:",
            """    if flags == 25:
        require(valid and not placed and three and not startup, "orientation-only state")
        for a in (3, 16):
            require(abs(math.hypot(*values[a:a+4])-1) <= 1e-5, "orientation quaternion")
    elif valid and placed:""",
        ),
    )
    edit(
        out / "frame_runner_score.py",
        (
            "import frame_optical_score as parent",
            "import frame_optical_score as parent\nimport matched_checks as match",
        ),
        (
            "    recovery_query = -1",
            """    dispatch = match.provenance(rows(text, "LOCK"), rows(text, "REC"), rows(text, "DISPATCH"), len(queries))
    recovery_query = -1""",
        ),
        ("selected == [h, s, fields[2], state]", "selected[:3] == [h, s, fields[2]]"),
        ('struct.pack("<q", counter)', 'struct.pack("<qq", counter, dispatch[i][2])'),
        (
            "        last_gen[h] = gen",
            """        kind = match.classify(selected[3], dispatch[i], q, s, state, flags, cb)
        if dispatch[i][1] < 0 and (on, valid, result) != (1, 0, 201):
            fail.add("loss SDK state")
        counts[h][kind] += 1
        if dispatch[i][0] and s:
            counts[h]["guarded stale"] += not 0 <= q-s <= 25*MS
            counts[h]["callback stale"] += cb-s > 25*MS
        last_gen[h] = gen""",
        ),
        ('("placed", flags)', '("placed", flags & 2)'),
        ('c[phase + " held"] += bool(flags)', 'c[phase + " held"] += bool(flags & 2)'),
        ('c[phase + " inferred"] += flags == 0', 'c[phase + " " + kind] += 1'),
        (
            "        if not h and DARK <= t < RETURN and grant:",
            """        if not h and DARK <= t < RETURN and miss and gen < miss:
            c["selected before miss"] += 1
        if not h and DARK <= t < RETURN and grant:""",
        ),
        (
            "    text = path.read_text()",
            "    match.controls()\n    text = path.read_text()",
        ),
    )
    edit(
        out / "frame_runner_cases.py",
        (
            "    loss = 0",
            """    loss = 0
    recovery = [0, 0]
    anchor = zero + 4196 * MS + 24""",
        ),
        (
            "        events.append(",
            """        if not h and q < 0:
            if frame and stats[1] and not stats[8]:
                recovery[h] = -1
            if not frame and n == 1050:
                recovery[h] = anchor
        if recovery[h] < 0:
            state = 69
        log.append(f"REC {len(events)} {recovery[h]}")
        events.append(""",
        ),
        ("        six = bool(state & 1)", "        six = state == 43"),
        (
            '        if fault == "role"',
            """        guarded = recovery[h]
        if guarded and (source <= guarded or not 0 <= request-source <= 25*MS):
            guarded, state, valid = -1, 76 if six else 68, False
        flags = 25 if state == 69 else 63 if state == 43 else 0
        handled = int(bool(flags) or guarded < 0)
        log.append(f"DISPATCH {seq} {guarded} {handled} {flags}")
        if fault == "loss grant" and not h and n == 500:
            assert flags == 25
            valid = True
        if fault == "role" """.rstrip(),
        ),
        (
            """                63 if six else 0,
                int(six),
                int(six),
                0,
                int(six),
                int(six),""",
            """                flags,
                state & 1,
                (state >> 1) & 1,
                (state >> 2) & 1,
                (state >> 3) & 3,
                state >> 5,""",
        ),
        (
            "    frames, picks = journal",
            """    log.extend("LOCK " + " ".join(map(str, row)) for row in events)
    frames, picks = journal""",
        ),
        (
            "    return failures",
            """    assert len(raw) == 24 + 352 * len(queries)
    return failures""",
        ),
        (
            '        assert example("peer")',
            """        assert example("loss grant") == expected | {"loss SDK state", "causal"}
        assert example("peer")""",
        ),
    )
    edit(
        out / "frame_callback_score.inc",
        ("int64_t counter;", "int64_t counter, handled;"),
        ("sizeof(Selection) == 344", "sizeof(Selection) == 352"),
        (
            "        ++d.inferred;",
            """        if (s.handled)
            return c.state == 1 && c.result == 201 && !r.valid && !r.placed;
        ++d.inferred;""",
        ),
        ("const bool held = r.flags &&", "const bool held = (r.flags & 2) &&"),
        ("unsigned invalid = 0;", "unsigned invalid = 0, orientation = 0;"),
        (
            "    if (!r.flags) {",
            (HERE / "matched_orientation.inc").read_text() + "    if (!r.flags) {",
        ),
        (
            'printf("role=%d invalid=%u\\n", role, d.invalid);',
            'printf("role=%d invalid=%u orientation=%u\\n", role, d.invalid, d.orientation);',
        ),
    )
    edit(
        out / "frame_return.cpp",
        (
            "    Delivery stream;",
            (HERE / "matched_faults.inc").read_text() + "    Delivery stream;",
        ),
    )


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
