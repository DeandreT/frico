# SPDX-License-Identifier: MIT
"""Apply only to the launcher's disposable, instrumented a7886717 copy."""

from pathlib import Path


def change(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise ValueError(old)
    return text.replace(old, new)


header = Path("pico4_ctrack_imu.hpp")
source = Path("pico4_ctrack_imu.cpp")
h = header.read_text()
c = source.read_text()
args = "update(Vec3 &p, Vec3 &v, Quat &q, double s, bool rate_flag"
h = change(h, args + ");", args + ", double position_dt = 0.002);")
c = change(c, args + ")", args + ", double position_dt)")
c = change(
    c,
    "q_ref_ = q;\n\t}",
    "q_ref_ = q;\n\t\tposition_dt = 0.002; // original initialization, including resets\n\t}",
)
c = change(c, "x_[iv] * 0.002", "x_[iv] * position_dt")

# Consume the predecessor on entry, even when validation returns early.
# Only a successful moving 6DoF call can supply the next predecessor.
h = change(
    h,
    "class HighFreqSmoother\n",
    """struct PositionHistory
{
    int64_t previous = -1;
    int64_t take() {
        const auto t = previous;
        previous = -1;
        return t;
    }
    static double step(int64_t prior, int64_t now);
};

class HighFreqSmoother
""",
)
c = change(
    c,
    "bool\nHighFreqSmoother::update",
    """double
PositionHistory::step(int64_t prior, int64_t now)
{
    if (prior < 0 || now <= prior) return 0;
    const auto ns = now - prior;
    return ns <= std::llround(kHighRateMaxDt * 1e9) ? double(ns) * 1e-9 : 0;
}

bool
HighFreqSmoother::update""",
)
h = change(
    h,
    "HighFreqSmoother hfkf_;",
    "HighFreqSmoother hfkf_;\n\tPositionHistory position_history_;",
)
entry = "ControllerFusion::add_imu(const ImuSample &raw, const Pose *T_WH_at_sample)\n{"
c = change(c, entry, entry + "\n\tconst auto prior = position_history_.take();")
h = change(
    h, "PoseInfo &out, bool six_dof);", "PoseInfo &out, bool six_dof, int64_t prior);"
)
c = change(c, "sample_output(s, c, out, six);", "sample_output(s, c, out, six, prior);")
c = change(
    c, "PoseInfo &out, bool six)\n{", "PoseInfo &out, bool six, int64_t prior)\n{"
)
c = change(
    c,
    "if (!hfkf_.update(p, v, q, gain, params_.rate_flag)) {",
    """const auto dt = six ? PositionHistory::step(prior, pose.t_ns) : 0.002;
        if (!hfkf_.update(p, v, q, gain, params_.rate_flag, dt)) {""",
)
c = change(
    c,
    "pose.T_WM = Pose(q, p);",
    "if (six) position_history_.previous = pose.t_ns;\n\t\tpose.T_WM = Pose(q, p);",
)

# Observation only: record the actual chosen transition after initialization.
c = change(
    c,
    "Quat dq = q_ref_.conjugate() * q;",
    """::timing::current->step = position_dt;
    Quat dq = q_ref_.conjugate() * q;""",
)
c = change(
    c,
    "const auto dt = six ?",
    "::timing::current->six = six;\n\t\tconst auto dt = six ?",
)
header.write_text(h)
source.write_text(c)
