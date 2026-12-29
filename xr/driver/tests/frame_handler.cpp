// SPDX-License-Identifier: MIT
// Exercise the same SDK virtual method, pairing and post-close export.
#define CALLBACK_CONTROLS
#define FRICO_UNLOAD_CONTROL
#include "driver_callbacks.cpp"
#include "native.cpp"
static thread_local Reading *awaiting;
static thread_local int pending;
#include "frame_pair.inc"
#include <xrt/xrt_defines.h>

// Pinned helper with just the members it accesses. The PICO controllers
// alias the HMD origin; the SteamVR provider supplies zero global offset.
namespace pinned {
struct xrt_tracking_origin {
    int type;
    xrt_pose initial_offset;
};
struct xrt_device {
    xrt_tracking_origin *tracking_origin;
};
constexpr int XRT_TRACKING_TYPE_NONE = 0;
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#include "origin.inc"
#undef ARRAY_SIZE
static float height() {
    xrt_tracking_origin shared{};
    shared.initial_offset.orientation.w = 1;
    xrt_device head{&shared}, left{&shared}, right{&shared};
    xrt_vec3 offset{};
    u_builder_setup_tracking_origins(&head, nullptr, &left, &right, nullptr, &offset);
    auto p = shared.initial_offset.position;
    assert(!p.x && p.y == 1.6f && !p.z);
    return p.y;
}
static void math_quat_invert(const xrt_quat *q, xrt_quat *out) { *out = {-q->x, -q->y, -q->z, q->w}; }
static void math_quat_rotate_derivative(const xrt_quat *q, const xrt_vec3 *v, xrt_vec3 *out) {
    Eigen::Quaternionf l(q->w, q->x, q->y, q->z), m(0, v->x, v->y, v->z);
    auto r = l * m * l.conjugate();
    *out = {r.x(), r.y(), r.z()};
}
#include "apply.inc"
} // namespace pinned

enum Fault {
    Clean,
    Role,
    Index,
    Order,
    Missing,
    Time,
    Offset,
    Sign,
    Frozen,
    FrozenBoth,
    NoLever,
    DoubleLever,
    WrongLever,
    Origin,
    Transform,
    WorldRate,
    Delay,
    AllHeld,
    Inferred,
    Repeated,
    Late
};

static void dispatch(Host &host, int index, int h, int n, const Levers &lever, Fault fault,
                     std::vector<Selection> &queries) {
    vr::DriverPose_t p{};
    p.result = vr::TrackingResult_Uninitialized;
    if (n < 0) {
        control_time = origin + 1000000;
        host.TrackedDevicePoseUpdated(index, p, sizeof p);
        return;
    }
    const bool bad = n == 180 && !h;
    bool tail = n == 250;
    const long sample = origin + n * tick + h * 250000;
    const long request = sample + 2000000;
    control_time = request + 100000 + (bad && fault == Delay ? 24000000 : 0);
    auto t = stimulus(h, request);
    OutputPose o{};
    o.T_WM = t.pose;
    auto a = convert(o, h, lever);
    Selection s{};
    auto &r = s.row;
    r.sequence = queries.size();
    r.hand = h;
    r.device = h + 1;
    r.request = request;
    r.enter = request + 1000;
    r.leave = request + 5000;
    r.sample = sample;
    r.stamp = sample + 41000000;
    r.valid = r.placed = r.optical = r.status = 1;
    r.three = n == 70 || fault == AllHeld;
    r.flags = r.three ? 31 : 63;
    r.model[3] = r.unpredicted[3] = 1;
    if (fault == Inferred)
        r.flags = r.valid = r.placed = 0;
    s.counter = h * 1000 + n;
    const auto x = reference(h, request - origin);
    Vec3 v(-x.velocity.y(), x.velocity.x(), x.velocity.z());
    Vec3 w = x.R * x.omega;
    Vec3 world(-w.y(), w.x(), w.z());
    r.aim[3] = float(a.q.w());
    for (int k = 0; k < 3; ++k) {
        r.aim[k] = float(a.t[k]);
        r.aim[4 + k] = float(a.q.vec()[k]);
        returned_linear[k] = float(v[k]);
        returned_angular[k] = float(world[k]);
    }
    if (bad) {
        if (fault == Frozen || fault == FrozenBoth)
            a = aim_truth(stimulus(h, origin).pose, lever[h]);
        if (fault == FrozenBoth) {
            r.aim[3] = float(a.q.w());
            for (int k = 0; k < 3; ++k) {
                r.aim[k] = float(a.t[k]);
                r.aim[k + 4] = float(a.q.vec()[k]);
            }
        }
        if (fault == NoLever)
            a.t -= a.q * lever[h];
        if (fault == DoubleLever)
            a.t += a.q * lever[h];
        if (fault == WrongLever)
            a = aim_truth(t.pose, lever[1 - h]);
        if (fault == Sign)
            a = aim_truth(stimulus(h, 2 * r.stamp - request).pose, lever[h]);
        if (fault == Offset)
            p.poseTimeOffset = -.0001;
        if (fault == Transform)
            p.vecDriverFromHeadTranslation[2] = .02;
    }
    auto q = a.q.cast<float>().normalized();
    xrt_space_relation rel{};
    rel.relation_flags = static_cast<xrt_space_relation_flags>(r.three ? 31 : 63);
    rel.pose.orientation = {q.x(), q.y(), q.z(), q.w()};
    rel.pose.position = {float(a.t.x()), float(a.t.y()), float(a.t.z())};
    if (!(bad && fault == Origin))
        rel.pose.position.y += pinned::height();
    rel.linear_velocity = {float(v.x()), float(v.y()), float(v.z())};
    rel.angular_velocity = {float(world.x()), float(world.y()), float(world.z())};
    p.qWorldFromDriverRotation.w = p.qDriverFromHeadRotation.w = 1;
    p.result = vr::TrackingResult_Running_OK;
    p.poseIsValid = p.deviceIsConnected = true;
    pinned::apply_pose(&rel, &p);
    if (bad && fault == WorldRate)
        std::copy_n(world.data(), 3, p.vecAngularVelocity);
    awaiting = &r;
    pending = h + 1;
    if (fault == Late && tail)
        trace->streams[index].closed = 1;
    host.TrackedDevicePoseUpdated(index, p, sizeof p);
    assert(!pending && !awaiting && r.callback_ns == control_time);
    auto &c = callbacks[index][trace->streams[index].count - 1];
    if (bad) {
        if (fault == Role)
            c.role = 2;
        if (fault == Index)
            c.index = 3 - index;
        if (fault == Order)
            --c.ordinal;
        if (fault == Time)
            ++r.callback_ns;
        if (fault == Missing)
            c.query = -1;
    }
    if (fault == Repeated && !tail)
        r.sample = origin + start;
    queries.push_back(s);
}

static bool exercise(const Levers &xyz, const Levers &lever, Fault fault) {
    static Trace data;
    trace = &data;
    Host host(nullptr);
    matched = controllers = 0;
    std::vector<Selection> queries;
    for (int index : {1, 2}) {
        // Reverse registration order to expose assumptions that index == role.
        const int h = 2 - index;
        auto &stream = trace->streams[index];
        stream.count = stream.completed = stream.closed = stream.late = stream.role = 0;
        assert(frico_lifecycle_registered(nullptr, h ? "PICO 4 right controller" : "PICO 4 left controller",
                                          2, &stream));
        int32_t role = h + 1;
        vr::PropertyWrite_t write{};
        write.prop = vr::Prop_ControllerRoleHint_Int32;
        write.writeType = vr::PropertyWrite_Set;
        write.unTag = vr::k_unInt32PropertyTag;
        write.pvBuffer = &role;
        write.unBufferSize = sizeof role;
        record_role(index + 1, write);
        dispatch(host, index, h, -1, lever, fault, queries);
        for (int n = 70; n <= 250; n += 10)
            dispatch(host, index, h, n, lever, fault, queries);
        assert(stream.late == unsigned(fault == Late));
    }
    assert(!trace->error && matched == queries.size());
    char storage[65536]{};
    FILE *f = fmemopen(storage, sizeof storage, "w+");
    assert(f);
    export_callbacks(f);
    long length = ftell(f);
    assert(length > 0 && length < long(sizeof storage) && !fclose(f));
    if (fault == Clean) {
        FILE *out = fopen("generated", "wb");
        assert(out && fwrite(queries.data(), sizeof(Selection), queries.size(), out) == queries.size());
        assert(fwrite(storage, 1, length, out) == size_t(length) && !fclose(out));
    }
    f = fmemopen(storage, length, "r");
    assert(f);
    Delivery hands[2];
    bool ok = score_callbacks(f, queries, origin, xyz, hands, false);
    assert(!fclose(f));
    if (fault == Clean)
        for (const auto &d : hands) {
            assert(d.disconnected == 1 && d.held == 1 && d.tail == 1 && d.truth.count == 17);
            assert(d.lever_speed > 0 && d.derivative_error > 0 && d.max_delay == 100000);
        }
    if (fault == Delay)
        assert(hands[0].stale == 1);
    if (fault == FrozenBoth)
        assert(hands[0].truth.misses && !hands[0].conversion.misses);
    if (fault == Late)
        assert(hands[0].late == 1 && hands[1].late == 1);
    if (fault == AllHeld)
        assert(!hands[0].truth.count && !hands[1].truth.count);
    return ok;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    fs::path path = fs::path(argv[1]) / "lever-arm.json";
    auto xyz = read_xyz(path);
    Levers lever;
    std::string error;
    assert(load_lever_arms(path, lever, error));
    transforms(lever, xyz);
    assert(exercise(xyz, lever, Clean));
    for (auto fault : {Role,      Index,      Order,   Missing,     Time,       Offset, Sign,
                       Frozen,    FrozenBoth, NoLever, DoubleLever, WrongLever, Origin, Transform,
                       WorldRate, Delay,      AllHeld, Inferred,    Repeated,   Late}) {
        if (exercise(xyz, lever, fault)) {
            fprintf(stderr, "Unexpected acceptance of fault %d\n", int(fault));
            return 1;
        }
    }
    puts("Composed OpenVR handler, scalar round trip, effective truth and rejection controls passed");
}
