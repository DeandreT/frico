# SPDX-License-Identifier: MIT
"""Compose a separate fixture in a new disposable directory."""

from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = "d3cf80989ff2f43b578930100ced7c27bc8fa74b"


def adapt(path: Path, pairs: list[tuple[str, str]]) -> None:
    text = path.read_text()
    for old, new in pairs:
        if old not in text:
            raise ValueError(f"{path.name}: missing {old!r}")
        text = text.replace(old, new)
    path.write_text(text)


def instrument(src: Path) -> None:
    from frame_elapsed import verify_tree

    verify_tree(src)
    # Inline accessors add no storage or virtual methods. The observation
    # executable supplies both weak references; absent hooks fail closed.
    adapt(
        src / "pico4_ctrack_engine.hpp",
        [
            (
                "private:\n\tstruct HandState",
                """\
    bool fixture_lock(int h) const { return hands_[h].locked; }
    int fixture_window(int h) const { return hands_[h].fusion.window_size(); }
private:
\tstruct HandState""",
            ),
        ],
    )
    adapt(
        src / "pico4_ctrack_runner.cpp",
        [
            (
                "Runner::Runner(",
                """\
extern "C" __attribute__((weak)) void fixture_commit(const void *, long, const OutputPose *,
                                                     const HandFrameStats *, int, int, int, int, int, int);
extern "C" __attribute__((weak)) void fixture_select(const void *, int, long, const OutputPose *);
Runner::Runner(""",
            ),
            (
                "o = out_[hand];",
                """o = out_[hand];
        if (!fixture_select) __builtin_trap();
        fixture_select(this, hand, t_ns, &o);""",
            ),
            (
                "stats_.last[h] = s[h];\n\t\t}",
                """stats_.last[h] = s[h];
\t\t}
        if (!fixture_commit) __builtin_trap();
        fixture_commit(this, frame_t_ns, out_, s, tracker_.fixture_lock(0), tracker_.fixture_lock(1),
                       tracker_.fixture_window(0), tracker_.fixture_window(1),
                       tracker_.tracked(kLeft), tracker_.tracked(kRight));""",
            ),
        ],
    )


def prepare(out: Path) -> None:
    out.mkdir(mode=0o700)
    repo = HERE.parents[2]
    for name in (
        subprocess.check_output(
            ["git", "-C", repo, "ls-tree", "--name-only", BASE + ":xr/driver/tests"]
        )
        .decode()
        .splitlines()
    ):
        if name.startswith("frame_") or name == "ctrack_direct.cpp":
            data = subprocess.check_output(
                ["git", "-C", repo, "show", BASE + ":xr/driver/tests/" + name]
            )
            (out / name).write_bytes(data)
    # The caller owns ../src. Keep both quoted includes inside this fixture.
    lifecycle = "frico_openvr_lifecycle.cpp"
    (out / lifecycle).write_bytes(
        subprocess.check_output(
            ["git", "-C", repo, "show", BASE + ":xr/driver/src/" + lifecycle]
        )
    )
    adapt(
        out / "frame_elapsed_provider.cpp",
        [(f'#include "../src/{lifecycle}"', f'#include "{lifecycle}"')],
    )
    for path in HERE.glob("frame_runner*"):
        shutil.copyfile(path, out / path.name)
    subprocess.run(
        ["patch", "--batch", "--fuzz=0", "-p1", "-i", "frame_runner.patch"],
        cwd=out,
        check=True,
    )
    for name in ("moving", "compose", "optical"):
        adapt(
            out / f"frame_{name}.sh",
            [('repo=$(git -C "$here" rev-parse --show-toplevel)', f"repo={repo}")],
        )
    adapt(
        out / "frame_return.sh",
        [
            (
                "./controls\n",
                """./controls
PYTHONPATH="$here:$repo/xr/driver:$repo/system/src:$repo/src:$repo/vm" \\
    python3 -B "$here/frame_runner.py" instrument src
for part in blob init solve engine runner; do
    c++ "${flags[@]}" -c "src/pico4_ctrack_$part.cpp"
done
c++ "${flags[@]}" -Ifixture/tests "$here/frame_runner_native.cpp" ./*.o \\
    -pthread -Wl,--gc-sections -lcjson -o runner
./runner >locked
python3 -B "$here/frame_runner_score.py" --controls locked
""",
            )
        ],
    )
    # Only the second (calibration-observed) build gains the probes.
    adapt(
        out / "frame_elapsed.py",
        [
            (
                "        instrument(pico4_dst)",
                """        instrument(pico4_dst)
        from frame_runner import instrument as locked
        locked(pico4_dst)""",
            )
        ],
    )
    adapt(out / "frame_calibrate.py", [("1024", "4096")])
    adapt(
        out / "frame_clock_replay.py",
        [
            ("1025", "4097"),
            ("== 251", "== 1181"),
            ("== 502", "== 2362"),
            ("== 200,", "== 944,"),
            ("(200, 100, 25, 25)", "(944, 472, 118, 118)"),
            ("range(50)", "range(236)"),
        ],
    )
    adapt(
        out / "frame_optical_score.py",
        [
            ("len(rows) == 500", "len(rows) == 2360"),
            ("n == 250:", "n == 1180:"),
            ("range(50)", "range(236)"),
            ("len(frames) == 25", "len(frames) == 118"),
            ("range(25)", "range(118)"),
            ("range(251)", "range(1181)"),
            ("[25, len(seen)", "[118, len(seen)"),
            ("len(timeout), 251, 251", "len(timeout), 1181, 1181"),
            ("1000 * h + 250\n", "1000 * h + 1180\n"),
            (
                "(25, 200, 251, 25, 251) and heads >= 25",
                "(118, 944, 1181, 118, 1181) and heads >= 118",
            ),
        ],
    )
    score = out / "frame_optical_score.py"
    # The caller records attribution failures and continues independent joins.
    adapt(
        score,
        [
            (
                """    if valid or s:
        require(
            s in lookup and lookup[s][0] == h and lookup[s][3] <= enter and p >= s,
            "wrong decoded source",
        )
""",
                "",
            ),
            ("Sets 0..24 solved", "Sets 0..117 solved"),
        ],
    )
    # Keep the inherited lifecycle, counter, transport and timeline checks.
    prefix = score.read_text().split('    print("Max ns skew/IMU/LED"')[0]
    score.write_text(
        prefix
        + """
    print("Max ns skew/IMU/LED", skew, imu, led)
    for h in (0,1):
        print("Hand", h, "init/tracked/accepted sets", acquisition[h], tracked[h], accepted[h])
        print("Sample 101 source/ingress ns", [v-origin for v in records[200+h][5:7]])
    return (text, origin, lookup, queries, strict, lifecycle, not errors,
            skew <= 2*MS and imu <= 25*MS and led <= 40*MS,
            len(seen) == 118 and not (missing or dropped or timeout))
"""
    )
    adapt(out / "frame_stopped.py", [("result.25", "result.118")])
    # The augmented ELF cannot have the previous calibration-only identity.
    # A separate reviewed pin is required for its private staging copy.
    optical = out / "frame_optical.sh"
    text = optical.read_text()
    start = text.index('verify(Path("../observed.so"), (')
    stop = text.index("lib = Path", start)
    optical.write_text(
        text[:start]
        + """\
size, sha, build_id = Path("../runner.pin").read_text().split()
verify(Path("../observed.so"), (int(size), sha, build_id))
"""
        + text[stop:]
    )
    adapt(
        optical,
        [
            ("frame_optical_score.py", "frame_runner_score.py"),
            ("result.25", "result.118"),
            (
                "    if [[ $2 == run && -s result.118 ]]; then\n"
                + '        python3 -IB "$here/frame_clock_replay.py" result.118\n    fi\n',
                "",
            ),
        ],
    )
    adapt(
        out / "frame_live.cpp",
        [
            ("int sets = 25;", "int sets = 118;"),
            ("n <= 250", "n <= 1180"),
            ("poses, 3);", "poses, i >= 25 && i < 101 ? 2 : 3);"),
            (
                "assert(actual == raster",
                """auto expected = models;
                if (time >= 1000000000L && time < 4040000000L)
                    expected[0].normal.fill(Vec3::Zero());
                assert(actual == raster""",
            ),
            ("slot / 2], models, time)", "slot / 2], expected, time)"),
            ("r.request - zero < 1000000000", "r.request - zero < 4720000000L"),
            ('argv[2], "25"', 'argv[2], "118"'),
            ("    images(rig, models);", ""),
            (
                "Delivery hands[2];",
                """Delivery hands[2];
        assert(fread(&hands[0].recovery, 8, 1, stdin) == 1);""",
            ),
        ],
    )
    # Coverage comes from the phase-specific reader. Keep all native SDK
    # inventory, conversion, signed replay and callback-time truth checks.
    adapt(
        out / "frame_callback_score.inc",
        [
            ("1000 * h + 250", "1000 * h + 1180"),
            ("effective >= 1000000000", "effective >= 4720000000L"),
            ("ok &= coverage(d, role - 1, report);", "ok &= d.truth.count > 0;"),
            (
                "struct Delivery {",
                """struct Delivery {
    long recovery = -1, previous = 0;
    Pose prior;
    unsigned invalid = 0;""",
            ),
            (
                "    if (!r.flags) {",
                """    const bool held = r.flags && (r.flags != 63 || r.three || r.optical != 1 ||
                                  (r.status != 0 && r.status != 1));
    d.held += held;
    d.invalid += !r.pose_valid;
    if (!r.flags) {""",
            ),
            (
                "    const double identity[]",
                """    if (!r.pose_valid)
        return true;
    const double identity[]""",
            ),
            ("c.state != 3 || c.result != 200 ||", "c.state != 3 ||"),
            (
                "    d.conversion.add(got, expected, true);",
                """    d.conversion.add(got, expected, true);
    if (!h && c.query == d.recovery) {
        auto x = reference(h, c.entry - zero);
        auto target = aim_truth(Pose(Quat(x.R), x.position), xyz[h]);
        target.t += height;
        printf("first residual %.6f mm %.6f deg\\n", (got.t-target.t).norm()*1000,
               got.q.angularDistance(target.q)*180/pi);
        if (d.previous)
            printf("previous valid interval %ld ns, change %.6f mm %.6f deg\\n",
                   c.entry-d.previous, (got.t-d.prior.t).norm()*1000,
                   got.q.angularDistance(d.prior.q)*180/pi);
        else
            puts("previous valid pose unavailable");
    }
    d.previous = c.entry;
    d.prior = got;""",
            ),
            (
                """    if (r.flags != 63 || r.three || r.optical != 1 || (r.status != 0 && r.status != 1)) {
        ++d.held;
        return true;
    }""",
                """    if (held || c.result != 200)
        return true;""",
            ),
            (
                'd.conversion.report(role - 1, "callback conversion");',
                'printf("role=%d invalid=%u\\n", role, d.invalid);\n            d.conversion.report(role - 1, "callback conversion");',
            ),
        ],
    )
    adapt(
        out / "frame_return.cpp",
        [
            (
                "    auto actual = score(clean, diag, true);",
                """
    Delivery stream;
    stream.recovery = clean.calls[0][970].cb.query;
    for (const auto &event : clean.calls[0])
        assert(check_callback(event.cb, event.selected, origin, arms, stream));
    assert(stream.invalid == 790 && stream.held == 310 && stream.inferred == 480);
    assert(stream.truth.count == 310 && !stream.truth.misses && !stream.conversion.misses);
    auto held = clean.calls[0][180];
    held.cb.state = 3;
    held.selected.row.pose_valid = 1;
    held.cb.pose[0] += .001;
    assert(check_callback(held.cb, held.selected, origin, arms, stream));
    assert(stream.conversion.misses == 1 && stream.truth.count == 310);
    auto actual = score(clean, diag, true);""",
            )
        ],
    )
    adapt(
        out / "frame_compose.sh",
        [
            (
                'cp "$here/frame_live.cpp" fixture/tests/native.cpp',
                (
                    'cp "$here/frame_live.cpp" fixture/tests/native.cpp\n'
                    'python3 -B "$here/frame_runner.py" compose fixture/tests'
                ),
            ),
        ],
    )


def compose(tests: Path) -> None:
    shutil.copyfile(HERE / "frame_runner.inc", tests / "frame_runner.inc")
    adapt(
        tests / "observe.cpp",
        [
            ("[251]", "[1181]"),
            ("[25]", "[118]"),
            ("solved < 25", "solved < 118"),
            ("images < 25", "images < 118"),
            ("sets==25", "sets==118"),
            ("n==250", "n==1180"),
            (
                '#include "frame_pair.inc"',
                '#include "frame_pair.inc"\n#include "frame_runner.inc"',
            ),
            (
                "void export_age(void) {",
                "void export_age(void) {\n    export_locked();",
            ),
        ],
    )
    adapt(
        tests / "transport.c",
        [
            ("251", "1181"),
            ("[25]", "[118]"),
            ("slots[200]", "slots[944]"),
            ("sets == 25", "sets == 118"),
            ("samples[250]", "samples[1180]"),
            ("samples[249]", "samples[1179]"),
            ("masks[50]", "masks[236]"),
            ("i<25;", "i<118;"),
            ("i < 50;", "i < 236;"),
        ],
    )
    adapt(tests / "guest.sh", [("sets=25", "sets=118")])
    adapt(
        tests / "build.sh",
        [
            (
                "589c45b3a45ca23e8ced451cd6254fd5a2ff3e822470258e0969dde264af1ef5  tree/driver_monado.so",
                "$(awk '{print $2}' ../runner.pin)  tree/driver_monado.so",
            ),
            (
                "nm -D --defined-only tree/init >exports",
                """\
nm -D --defined-only tree/init >exports
for hook in fixture_commit fixture_select; do
    grep -q " T $hook$" exports
    nm -D tree/driver_monado.so | grep -w "w $hook$"
done""",
            ),
        ],
    )


if __name__ == "__main__":
    {"prepare": prepare, "compose": compose, "instrument": instrument}[sys.argv[1]](
        Path(sys.argv[2])
    )
