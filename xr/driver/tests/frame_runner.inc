// SPDX-License-Identifier: MIT
// One Runner per child. Both hooks run inside its existing mutex. No IO,
// allocation, extra clock reads or secondary locks on the measured path.
struct LockedEvent {
    long generation, frame, query, hand, source, stamp, state;
    long body, before, after, init, method, camera, locked, bodies, accepted, tracked;
};
static LockedEvent journal[2 * 4096 + 32768];
static long used_events, generation;
static const void *runner_identity;

static void append_locked(const void *runner, long frame, long query, int hand, const OutputPose &o,
                          const HandFrameStats *f, int locked, int bodies, int tracked) {
    if (!runner_identity)
        runner_identity = runner;
    assert(runner_identity == runner && used_events < long(sizeof journal / sizeof *journal));
    auto &e = journal[used_events++];
    e.generation = generation;
    e.frame = frame;
    e.query = query;
    e.hand = hand;
    e.source = o.t_unpredicted_ns;
    e.stamp = o.t_ns;
    e.state = o.valid | (o.has_position << 1) | (o.is_3dof << 2) |
              (o.optical_state << 3) | (int(o.status) << 5);
    e.tracked = tracked;
    if (f) {
        e.body = f->has_body;
        e.before = f->tracked_before;
        e.after = f->tracked_after;
        e.init = f->init;
        e.method = f->method;
        e.camera = f->init_camera;
        e.locked = locked;
        e.bodies = bodies;
        e.accepted = f->accepted;
    }
}
extern "C" void fixture_commit(const void *runner, long frame, const OutputPose *o,
                               const HandFrameStats *s, int l, int r, int nl, int nr, int tl, int tr) {
    ++generation;
    for (int h : {0, 1})
        append_locked(runner, frame, -1, h, o[h], frame ? &s[h] : nullptr, h ? r : l, h ? nr : nl,
                      h ? tr : tl);
}
extern "C" void fixture_select(const void *runner, int h, long request, const OutputPose *o) {
    assert(current && current->hand == h && current->request == request);
    append_locked(runner, 0, current->sequence, h, *o, nullptr, 0, 0, -1);
}
static void export_locked() {
    for (long i = 0; i < used_events; ++i) {
        const auto &e = journal[i];
        printf("LOCK %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld\n",
               i, e.generation, e.frame, e.query, e.hand, e.source, e.stamp, e.state,
               e.body, e.before, e.after, e.init, e.method, e.camera, e.locked, e.bodies, e.accepted, e.tracked);
    }
    printf("LOCKEND %ld %ld\n", used_events, generation);
}
