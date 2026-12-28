// SPDX-License-Identifier: MIT
// Included by the measured observer and the native handler controls.
static thread_local double returned_linear[3], returned_angular[3];
static unsigned matched;
extern "C" void pair_callback(Callback *c) {
    c->query = -1;
    if (!pending)
        return;
    assert(c->role == pending && awaiting && !awaiting->callback);
    c->query = awaiting->sequence;
    awaiting->callback = c->role;
    awaiting->callback_ns = c->entry;
    awaiting->connected = c->state & 1;
    awaiting->pose_valid = (c->state >> 1) & 1;
    awaiting->result = c->result;
    if (awaiting->flags) {
        memcpy(c->returned_linear, returned_linear, sizeof(returned_linear));
        memcpy(c->returned_angular, returned_angular, sizeof(returned_angular));
    }
    awaiting = nullptr;
    pending = 0;
    __atomic_fetch_add(&matched, 1, __ATOMIC_RELAXED);
}
